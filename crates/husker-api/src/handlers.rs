//! HTTP request handlers for the husker API.

use std::collections::HashMap;
use std::path::{Component, Path as StdPath};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket};
use axum::http::{HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use tracing::{debug, info, warn};

use husker_core::{
    AgentError, BootKind, CommitVmImageRequest, CoreError, CreateHostGroupRequest,
    CreatePoolRequest, CreateSecretRequest, CreateServiceRequest, CreateSnapshotRequest,
    CreateVolumeRequest, DiagnosticsReport, ExecStreamEvent, ExportImageRequest, ExportImageResult,
    HostGroupRecord, HuskerCore, ImageRecord, ImportImageRequest, PoolRecord,
    RestoreSnapshotRequest, RotateSecretRequest, SecretMetadata, ServiceRecord, ShellEvent,
    SnapshotRecord, VmExpirationRecord, VmLifecycleState, VmRecord, VolumeRecord,
};
use husker_vmm::VmmBackend;

use crate::SharedCore;
use crate::dto::*;
use crate::errors::{
    ErrorResponse, Failure, error_response, error_response_with_hint, map_agent_connect_error,
    map_error,
};
use crate::extract::{Json, Path, Query, WebSocketUpgrade};
use crate::{ApiPolicy, metrics};

/// Default agent-readiness wait for exec when the caller does not specify one.
pub(crate) const DEFAULT_EXEC_CONNECT_TIMEOUT_SECS: u64 = 30;
/// Upper bound so a caller cannot pin an exec connection open indefinitely.
pub const MAX_EXEC_CONNECT_TIMEOUT_SECS: u64 = 600;

/// Resolve the agent-connect timeout of a request that talks to the guest:
/// boot-mode-aware default when unset (UEFI/cloud VMs boot far slower than
/// microVMs), clamped to `[1, MAX_EXEC_CONNECT_TIMEOUT_SECS]` otherwise.
///
/// Firmware-booted guests ("uefi", "efi" and "macos") wait as long as the
/// core readiness default for their boot mode, since all of them run a full OS
/// first boot before the agent starts.
pub fn resolve_exec_connect_timeout(requested: Option<u64>, boot_kind: BootKind) -> Duration {
    let default = if boot_kind.uses_firmware() {
        husker_core::default_ready_timeout(boot_kind).as_secs()
    } else {
        DEFAULT_EXEC_CONNECT_TIMEOUT_SECS
    };
    let secs = requested
        .unwrap_or(default)
        .clamp(1, MAX_EXEC_CONNECT_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Connect to the guest agent of `name`, waiting for it to come up for as
/// long as the request allows: the caller's `connect_timeout_secs` when given,
/// otherwise the default for the VM's boot mode.
///
/// Every route that talks to the agent connects through here, so a file copy,
/// a shell or a guest-info query issued right after `create` waits for a
/// slow-booting guest exactly as `exec` does, and a client has the same
/// override on each of them.
pub(crate) async fn agent_connection<B: VmmBackend + 'static>(
    core: &SharedCore<B>,
    name: &str,
    requested_timeout: Option<u64>,
) -> Result<husker_core::AgentConnection<B::VsockStream>, Failure> {
    let vm = core.get_vm(name).map_err(map_error)?;
    let timeout = resolve_exec_connect_timeout(requested_timeout, vm.boot_mode);
    core.agent_connect_ready(name, timeout)
        .await
        .map_err(map_agent_connect_error)
}

/// Resolve the exec execution bound: the daemon default when unset, the
/// caller's value clamped to `[1, exec_timeout_max_secs]` otherwise.
pub(crate) fn resolve_exec_run_timeout(requested: Option<u64>, policy: &ApiPolicy) -> Duration {
    let secs = requested
        .unwrap_or(policy.exec_timeout_secs)
        .clamp(1, policy.exec_timeout_max_secs.max(1));
    Duration::from_secs(secs)
}

pub(crate) fn normalize_guest_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut out: Vec<&str> = Vec::new();
    for comp in StdPath::new(path).components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => out.push(seg.to_str()?),
            Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Prefix(_) => return None,
        }
    }
    Some(format!("/{}", out.join("/")))
}

pub(crate) fn is_allowed_guest_path(path: &str, allowlist: &[String]) -> bool {
    let Some(normalized) = normalize_guest_path(path) else {
        return false;
    };
    if allowlist.is_empty() {
        return true;
    }
    allowlist.iter().any(|prefix| {
        let Some(p) = normalize_guest_path(prefix) else {
            return false;
        };
        normalized == p || normalized.starts_with(&(p + "/"))
    })
}

/// Check whether a host path is permitted by the mount allowlist.
///
/// Unlike guest-path gating, an empty allowlist DENIES all mounts. This is the
/// safe default: operators must explicitly opt in to which host directories may
/// be shared with guests.
pub(crate) fn is_allowed_host_path(path: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    // Reuse normalize_guest_path: host paths are also absolute Unix paths and
    // the same normalisation (strip CurDir, reject ParentDir) applies.
    let Some(normalized) = normalize_guest_path(path) else {
        return false;
    };
    allowlist.iter().any(|prefix| {
        let Some(p) = normalize_guest_path(prefix) else {
            return false;
        };
        normalized == p || normalized.starts_with(&(p + "/"))
    })
}

/// The program name a command string refers to: the last path component, or
/// the whole string when it carries no `/`.
fn program_name(command: &str) -> &str {
    command.rsplit('/').next().unwrap_or(command)
}

/// Whether a denylist entry and a request's command name the same program.
///
/// Two paths must be equal. When either side is a bare name the program names
/// are compared, so `rm` covers `/bin/rm`, `/usr/bin/rm` and `./rm` as well as
/// a PATH-resolved `rm`, and `/bin/rm` covers a bare `rm`. A deny is read
/// broadly because every spelling of a banned program has to be caught.
fn same_program(entry: &str, command: &str) -> bool {
    if entry.contains('/') && command.contains('/') {
        entry == command
    } else {
        program_name(entry) == program_name(command)
    }
}

/// Whether the execution policy admits `command` as a request's program.
///
/// The denylist is matched by program ([`same_program`]); the allowlist is
/// matched on the command exactly as written, so an allow for `echo` does not
/// admit `/tmp/evil/echo`, and an operator who wants a shell by path lists the
/// path. Neither list sees through an interpreter: a request whose command is
/// `sh` runs whatever its arguments say, so the allowlist is the control and
/// the denylist a guard against mistakes.
pub(crate) fn exec_command_allowed(command: &str, policy: &ApiPolicy) -> bool {
    if policy
        .exec_denylist
        .iter()
        .any(|entry| same_program(entry, command))
    {
        return false;
    }
    if policy.exec_allowlist.is_empty() {
        return true;
    }
    policy.exec_allowlist.iter().any(|c| c == command)
}

pub(crate) fn exec_env_allowed(env: &HashMap<String, String>, policy: &ApiPolicy) -> bool {
    if policy.exec_env_allowlist.is_empty() {
        return true;
    }
    env.keys()
        .all(|k| policy.exec_env_allowlist.iter().any(|allowed| allowed == k))
}

// ── Handlers ──────────────────────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/v1/health",
    tag = "health",
    responses(
        (status = 200, description = "Service health status", body = HealthResponse)
    )
)]
pub(crate) async fn health<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Json<HealthResponse> {
    // The store counts the fleet itself, so the probe costs the same on a
    // thousand VMs as on none. When it cannot answer, the counts are withheld
    // rather than zeroed: a monitor must tell an unreadable store from an
    // idle daemon.
    let vms = match core.vm_counts() {
        Ok(counts) => Some(VmCounts {
            total: counts.total,
            running: counts.running,
        }),
        Err(error) => {
            warn!(error = %error, "health probe could not count VMs in the state store");
            None
        }
    };
    let mut checks = HashMap::new();
    checks.insert(
        "state_db".into(),
        if vms.is_some() {
            "ok".into()
        } else {
            "degraded".into()
        },
    );
    // Probe the VMM backend rather than mirroring the state DB: on Linux both
    // Firecracker and QEMU require /dev/kvm, so its absence means this daemon
    // cannot actually boot a VM even though the DB is fine. (VZ on macOS has no
    // equivalent cheap probe; it is available on supported hardware.)
    let vmm_ok = {
        #[cfg(target_os = "linux")]
        {
            std::fs::metadata("/dev/kvm").is_ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    };
    checks.insert(
        "vmm_backend".into(),
        if vmm_ok {
            "ok".into()
        } else {
            "degraded".into()
        },
    );
    #[cfg(feature = "linux-net")]
    checks.insert("network_backend".into(), "ok".into());
    #[cfg(not(feature = "linux-net"))]
    checks.insert("network_backend".into(), "n/a".into());
    let backend = core.backend_kind();
    let base = core.backend_capabilities();
    let capabilities = DaemonCapabilities {
        fork: base.fork,
        snapshot: base.snapshot,
        oci_import: cfg!(target_os = "linux"),
        port_forward: true,
        bridged_net: cfg!(feature = "linux-net"),
        fork_network: base.fork && cfg!(feature = "linux-net"),
        images: 1,
    };
    // Overall status reflects the subsystem checks rather than being hard-coded
    // "ok", so an orchestrator polling `.status` sees a degraded subsystem.
    let status = if checks.values().any(|v| v == "degraded") {
        "degraded"
    } else {
        "ok"
    };
    Json(HealthResponse {
        status: status.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        vms,
        checks,
        uptime_seconds: metrics().start.elapsed().as_secs(),
        backend: backend.to_string(),
        capabilities,
        agent: core.embedded_agent_sha256().map(|sha256| EmbeddedAgent {
            sha256: sha256.to_owned(),
            protocol: husker_agent_proto::PROTOCOL_VERSION,
        }),
    })
}

#[utoipa::path(
    get,
    path = "/v1/profiles",
    tag = "profiles",
    responses(
        (status = 200, description = "Named VM presets configured in the daemon", body = ProfilesResponse)
    )
)]
pub(crate) async fn list_profiles<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Json<ProfilesResponse> {
    Json(ProfilesResponse {
        profiles: core.profiles().clone(),
    })
}

/// Bound on the diagnostics probe so a wedged filesystem never strands a
/// `/v1/metrics` scrape or a `/v1/diagnostics` request. Well above the normal
/// probe cost (milliseconds), below Prometheus's default scrape timeout.
const DIAGNOSTICS_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[utoipa::path(
    get,
    path = "/v1/diagnostics",
    tag = "health",
    responses(
        (status = 200, description = "Host diagnostic checks (reflink, free space, backend)", body = DiagnosticsReport)
    )
)]
/// GET /v1/diagnostics - host-side health checks (reflink, free space, backend).
pub(crate) async fn diagnostics<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Json<DiagnosticsReport> {
    // build_diagnostics does blocking fs IO (the reflink probe); run it off the
    // async executor under a timeout. Served from a short-TTL cache shared with
    // /v1/metrics.
    let probe = core.clone();
    let report = match tokio::time::timeout(
        DIAGNOSTICS_PROBE_TIMEOUT,
        tokio::task::spawn_blocking(move || probe.diagnostics()),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "diagnostics probe task panicked");
            DiagnosticsReport { checks: Vec::new() }
        }
        Err(_) => {
            tracing::error!("diagnostics probe timed out");
            DiagnosticsReport { checks: Vec::new() }
        }
    };
    Json(report)
}

#[utoipa::path(
    get,
    path = "/v1/metrics",
    tag = "health",
    responses(
        (status = 200, description = "Prometheus metrics", content_type = "text/plain")
    )
)]
pub(crate) async fn metrics_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> String {
    // Keep fleet totals independent of host sampling and guest liveness checks.
    let stats = core.vm_fleet_stats().unwrap_or_default();
    let services = core.list_services().unwrap_or_default();

    let m = metrics();
    let mut out = format!(
        "# TYPE husker_api_requests_total counter\n\
husker_api_requests_total {}\n\
# TYPE husker_api_errors_total counter\n\
husker_api_errors_total {}\n\
# TYPE husker_api_rate_limited_total counter\n\
husker_api_rate_limited_total {}\n\
# TYPE husker_exec_total counter\n\
husker_exec_total {}\n\
# TYPE husker_file_reads_total counter\n\
husker_file_reads_total {}\n\
# TYPE husker_file_writes_total counter\n\
husker_file_writes_total {}\n\
# TYPE husker_shell_sessions_total counter\n\
husker_shell_sessions_total {}\n\
# TYPE husker_vms_total gauge\n\
husker_vms_total {}\n\
# TYPE husker_vms_running gauge\n\
husker_vms_running {}\n\
# TYPE husker_api_uptime_seconds gauge\n\
husker_api_uptime_seconds {}\n",
        m.requests_total.load(Ordering::Relaxed),
        m.errors_total.load(Ordering::Relaxed),
        m.rate_limited_total.load(Ordering::Relaxed),
        m.exec_total.load(Ordering::Relaxed),
        m.file_reads_total.load(Ordering::Relaxed),
        m.file_writes_total.load(Ordering::Relaxed),
        m.shell_sessions_total.load(Ordering::Relaxed),
        stats.total,
        stats.running,
        m.start.elapsed().as_secs(),
    );

    // Build info and per-state gauges.
    out.push_str(&format!(
        "# TYPE husker_build_info gauge\n\
husker_build_info{{version=\"{}\"}} 1\n\
# TYPE husker_vms_stopped gauge\n\
husker_vms_stopped {}\n\
# TYPE husker_vms_failed gauge\n\
husker_vms_failed {}\n",
        env!("CARGO_PKG_VERSION"),
        stats.stopped,
        stats.failed,
    ));

    out.push_str(&format!(
        "# TYPE husker_detached_sessions_total counter\nhusker_detached_sessions_total {}\n\
# TYPE husker_preview_connections_total counter\nhusker_preview_connections_total {}\n",
        m.detached_sessions_total.load(Ordering::Relaxed),
        m.preview_connections_total.load(Ordering::Relaxed),
    ));

    // Per-service gauges. Service names are husker-validated resource names
    // (lowercase alphanumeric + hyphens, no special characters), so no
    // Prometheus label escaping is needed. The exposition format requires all
    // samples of a metric family to be contiguous, so each family is emitted
    // as its own complete block.
    if !services.is_empty() {
        let mut sorted = services;
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        out.push_str("# TYPE husker_service_desired_instances gauge\n");
        for svc in &sorted {
            out.push_str(&format!(
                "husker_service_desired_instances{{service=\"{}\"}} {}\n",
                svc.name, svc.desired_instances,
            ));
        }
        out.push_str("# TYPE husker_service_current_instances gauge\n");
        for svc in &sorted {
            let current = stats.service_total.get(&svc.id).copied().unwrap_or(0);
            out.push_str(&format!(
                "husker_service_current_instances{{service=\"{}\"}} {}\n",
                svc.name, current,
            ));
        }
    }

    #[cfg(target_os = "linux")]
    append_vm_memory(&mut out, core.clone()).await;

    // Host diagnostics as severity gauges (0=ok, 1=warn, 2=fail), served from the
    // TTL cache shared with /v1/diagnostics so frequent scrapes never re-probe the
    // filesystem. Run off the async executor under a timeout: a wedged filesystem
    // drops the diagnostic gauges from this scrape rather than hanging it.
    let probe = core.clone();
    if let Ok(Ok(report)) = tokio::time::timeout(
        DIAGNOSTICS_PROBE_TIMEOUT,
        tokio::task::spawn_blocking(move || probe.diagnostics()),
    )
    .await
    {
        out.push_str(
            "# HELP husker_diagnostic_check_status Host diagnostic check severity (0=ok, 1=warn, 2=fail).\n\
# TYPE husker_diagnostic_check_status gauge\n",
        );
        for check in &report.checks {
            out.push_str(&format!(
                "husker_diagnostic_check_status{{check=\"{}\"}} {}\n",
                escape_prometheus_label(&check.name),
                check.status.severity(),
            ));
        }
    }

    // Idle-policy counters and the currently-suspended gauge.
    let im = core.idle_metrics();
    out.push_str(&format!(
        "# TYPE husker_vm_suspended_total counter\nhusker_vm_suspended_total {}\n\
# TYPE husker_vm_auto_resumed_total counter\n\
husker_vm_auto_resumed_total{{trigger=\"control_plane\"}} {}\n\
husker_vm_auto_resumed_total{{trigger=\"connect\"}} {}\n\
# TYPE husker_vm_reaped_total counter\nhusker_vm_reaped_total {}\n\
# TYPE husker_vms_suspended gauge\nhusker_vms_suspended {}\n",
        im.suspended_total.load(Ordering::Relaxed),
        im.auto_resumed_control_plane_total.load(Ordering::Relaxed),
        im.auto_resumed_connect_total.load(Ordering::Relaxed),
        im.reaped_total.load(Ordering::Relaxed),
        stats.suspended,
    ));

    out
}

#[cfg(target_os = "linux")]
async fn append_vm_memory<B: VmmBackend + 'static>(out: &mut String, core: SharedCore<B>) {
    use std::fmt::Write;
    // A timed-out blocking read retains the permit until the worker exits.
    // Concurrent scrapes cannot accumulate unbounded page table walks.
    static PROBE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let result = tokio::time::timeout(Duration::from_secs(2), async move {
        let guard = PROBE.lock().await;
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            core.vm_memory()
        })
        .await
    })
    .await;
    out.push_str("# TYPE husker_vm_memory_scrape_success gauge\n");
    let Ok(Ok(Ok(rows))) = result else {
        warn!(?result, "VM memory sampling failed");
        out.push_str("husker_vm_memory_scrape_success 0\n");
        return;
    };
    out.push_str("husker_vm_memory_scrape_success 1\n");
    if rows.is_empty() {
        return;
    }
    let mut gauge = |name: &str, value: fn(&husker_core::VmMemory) -> Option<u64>| {
        writeln!(out, "# TYPE husker_vm_{name}_bytes gauge").unwrap();
        for row in &rows {
            let bytes = value(row).map_or_else(|| "NaN".to_owned(), |v| v.to_string());
            writeln!(
                out,
                "husker_vm_{name}_bytes{{vm_id=\"{}\"}} {bytes}",
                row.id
            )
            .unwrap();
        }
    };
    gauge("memory_configured", |r| Some(r.configured));
    gauge("vmm_rss", |r| r.rss);
    gauge("vmm_pss", |r| r.pss);
    gauge("cgroup_memory_current", |r| r.charged);
    gauge("cgroup_inactive_file", |r| r.inactive_file);
    gauge("cgroup_slab_reclaimable", |r| r.reclaimable_slab);
}

/// Escape a string for use as a Prometheus label value (backslash, double-quote,
/// newline), per the text exposition format. Diagnostic check names are static
/// today, but escaping keeps the endpoint well-formed if one ever gains a special
/// character.
fn escape_prometheus_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[utoipa::path(
    get,
    path = "/v1/host-groups",
    tag = "host_groups",
    responses(
        (status = 200, description = "List of host groups", body = Vec<HostGroupResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_host_groups<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<HostGroupResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let groups = core.list_host_groups().map_err(map_error)?;
    Ok(Json(
        groups
            .into_iter()
            .map(host_group_to_response)
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/host-groups",
    tag = "host_groups",
    request_body = CreateHostGroupRequest,
    responses(
        (status = 201, description = "Host group created", body = HostGroupResponse),
        (status = 409, description = "Host group already exists", body = ErrorResponse)
    )
)]
pub(crate) async fn create_host_group<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<CreateHostGroupRequest>,
) -> Result<(StatusCode, Json<HostGroupResponse>), (StatusCode, Json<ErrorResponse>)> {
    let group = core.create_host_group(req).map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(host_group_to_response(group))))
}

#[utoipa::path(
    get,
    path = "/v1/host-groups/{name}",
    tag = "host_groups",
    params(("name" = String, Path, description = "Host group name")),
    responses(
        (status = 200, description = "Host group details", body = HostGroupResponse),
        (status = 404, description = "Host group not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_host_group<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<HostGroupResponse>, (StatusCode, Json<ErrorResponse>)> {
    let group = core.get_host_group(&name).map_err(map_error)?;
    Ok(Json(host_group_to_response(group)))
}

#[utoipa::path(
    delete,
    path = "/v1/host-groups/{name}",
    tag = "host_groups",
    params(("name" = String, Path, description = "Host group name")),
    responses(
        (status = 204, description = "Host group deleted"),
        (status = 404, description = "Host group not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_host_group<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.delete_host_group(&name).map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/v1/services",
    tag = "services",
    responses(
        (status = 200, description = "List of services", body = Vec<ServiceResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_services<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<ServiceResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let services = core.list_services().map_err(map_error)?;
    let stats = core.vm_fleet_stats().map_err(map_error)?;
    Ok(Json(
        services
            .into_iter()
            .map(|s| {
                let running = stats.service_running.get(&s.id).copied().unwrap_or(0) as u32;
                service_record_to_response(s, running)
            })
            .collect(),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/services",
    tag = "services",
    request_body = CreateServiceRequest,
    responses(
        (status = 201, description = "Service created", body = ServiceMutationResponse),
        (status = 404, description = "Referenced host group not found", body = ErrorResponse),
        (status = 409, description = "Service already exists", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn create_service<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<CreateServiceRequest>,
) -> Result<(StatusCode, Json<ServiceMutationResponse>), (StatusCode, Json<ErrorResponse>)> {
    let (service, outcome) = core.create_service(req).await.map_err(map_error)?;
    Ok((
        StatusCode::CREATED,
        Json(ServiceMutationResponse {
            service: service_to_response(&core, service).map_err(map_error)?,
            outcome: outcome_to_response(outcome),
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/v1/services/{name}",
    tag = "services",
    params(("name" = String, Path, description = "Service name")),
    responses(
        (status = 200, description = "Service details", body = ServiceDetailResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_service<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<ServiceDetailResponse>, (StatusCode, Json<ErrorResponse>)> {
    let service = core.get_service(&name).map_err(map_error)?;
    let vms = core.list_vms_for_service(service.id).map_err(map_error)?;
    let running = vms
        .iter()
        .filter(|v| v.state == VmLifecycleState::Running)
        .count() as u32;
    let service_resp = service_record_to_response(service, running);
    let mut instances: Vec<ServiceInstance> = vms
        .into_iter()
        .filter_map(|v| {
            v.service_ordinal.map(|ord| ServiceInstance {
                name: v.name,
                ordinal: ord,
                state: v.state.to_string(),
            })
        })
        .collect();
    instances.sort_by_key(|i| i.ordinal);
    Ok(Json(ServiceDetailResponse {
        service: service_resp,
        instances,
    }))
}

#[utoipa::path(
    delete,
    path = "/v1/services/{name}",
    tag = "services",
    params(("name" = String, Path, description = "Service name")),
    responses(
        (status = 200, description = "Service deleted", body = ServiceDeleteResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_service<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<ServiceDeleteResponse>, (StatusCode, Json<ErrorResponse>)> {
    let outcome = core.delete_service(&name).await.map_err(map_error)?;
    Ok(Json(ServiceDeleteResponse {
        name,
        outcome: outcome_to_response(outcome),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/services/{name}/scale",
    tag = "services",
    params(("name" = String, Path, description = "Service name")),
    request_body = ScaleServiceRequest,
    responses(
        (status = 200, description = "Service scaled", body = ServiceMutationResponse),
        (status = 404, description = "Service not found", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn scale_service<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<ScaleServiceRequest>,
) -> Result<Json<ServiceMutationResponse>, (StatusCode, Json<ErrorResponse>)> {
    let (service, outcome) = core
        .scale_service(&name, req.desired_instances)
        .await
        .map_err(map_error)?;
    Ok(Json(ServiceMutationResponse {
        service: service_to_response(&core, service).map_err(map_error)?,
        outcome: outcome_to_response(outcome),
    }))
}

#[utoipa::path(
    get,
    path = "/v1/images/catalog",
    tag = "images",
    responses(
        (status = 200, description = "List of catalog images", body = Vec<ImageResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_images<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<ImageResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let images = core.list_images().map_err(map_error)?;
    Ok(Json(
        images
            .into_iter()
            .map(image_to_response)
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/images",
    tag = "images",
    request_body = ImportImageRequest,
    responses(
        (status = 201, description = "Image imported", body = ImageResponse),
        (status = 409, description = "Image already exists", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn import_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<ImportImageRequest>,
) -> Result<(StatusCode, Json<ImageResponse>), (StatusCode, Json<ErrorResponse>)> {
    let image = core.import_image(req).await.map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(image_to_response(image))))
}

#[utoipa::path(
    post,
    path = "/v1/images/import-oci",
    tag = "images",
    request_body = ImportOciRequest,
    responses(
        (status = 201, description = "OCI image imported as a rootfs", body = ImageResponse),
        (status = 409, description = "Image already exists", body = ErrorResponse),
        (status = 400, description = "Invalid reference or pull failed", body = ErrorResponse)
    )
)]
pub(crate) async fn import_oci_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<ImportOciRequest>,
) -> Result<(StatusCode, Json<ImageResponse>), (StatusCode, Json<ErrorResponse>)> {
    let image = core
        .import_oci_image(&req.name, &req.reference)
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(image_to_response(image))))
}

#[utoipa::path(
    post,
    path = "/v1/vms/{vm_name}/commit-image",
    tag = "images",
    params(("vm_name" = String, Path, description = "Stopped VM name")),
    request_body = CommitVmImageRequest,
    responses(
        (status = 201, description = "VM root filesystem committed to the image catalog", body = ImageResponse),
        (status = 400, description = "VM or source image is not commit-compatible", body = ErrorResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Image name already exists with different content", body = ErrorResponse)
    )
)]
pub(crate) async fn commit_vm_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(vm_name): Path<String>,
    Json(req): Json<CommitVmImageRequest>,
) -> Result<(StatusCode, Json<ImageResponse>), (StatusCode, Json<ErrorResponse>)> {
    let image = core
        .commit_vm_image(&vm_name, req)
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(image_to_response(image))))
}

#[utoipa::path(
    get,
    path = "/v1/images/catalog/{name}",
    tag = "images",
    params(("name" = String, Path, description = "Catalog image name")),
    responses(
        (status = 200, description = "Image details", body = ImageResponse),
        (status = 404, description = "Image not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<ImageResponse>, (StatusCode, Json<ErrorResponse>)> {
    let image = core.get_image(&name).map_err(map_error)?;
    Ok(Json(image_to_response(image)))
}

#[utoipa::path(
    delete,
    path = "/v1/images/catalog/{name}",
    tag = "images",
    params(("name" = String, Path, description = "Catalog image name to delete")),
    responses(
        (status = 204, description = "Image deleted"),
        (status = 404, description = "Image not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.delete_image(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/v1/volumes",
    tag = "volumes",
    responses(
        (status = 200, description = "List of volumes", body = Vec<VolumeResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_volumes<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<VolumeResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let volumes = core.list_volumes().map_err(map_error)?;
    Ok(Json(
        volumes
            .into_iter()
            .map(volume_to_response)
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/volumes",
    tag = "volumes",
    request_body = CreateVolumeApiRequest,
    responses(
        (status = 201, description = "Volume created", body = VolumeResponse),
        (status = 409, description = "Volume already exists", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn create_volume<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<CreateVolumeApiRequest>,
) -> Result<(StatusCode, Json<VolumeResponse>), (StatusCode, Json<ErrorResponse>)> {
    let volume = core
        .create_volume(CreateVolumeRequest {
            name: req.name,
            size_bytes: req.size_bytes,
        })
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(volume_to_response(volume))))
}

#[utoipa::path(
    get,
    path = "/v1/volumes/{name}",
    tag = "volumes",
    params(("name" = String, Path, description = "Volume name")),
    responses(
        (status = 200, description = "Volume details", body = VolumeResponse),
        (status = 404, description = "Volume not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_volume<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<VolumeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let volume = core.get_volume(&name).map_err(map_error)?;
    Ok(Json(volume_to_response(volume)))
}

#[utoipa::path(
    delete,
    path = "/v1/volumes/{name}",
    tag = "volumes",
    params(("name" = String, Path, description = "Volume name")),
    responses(
        (status = 204, description = "Volume deleted"),
        (status = 404, description = "Volume not found", body = ErrorResponse),
        (status = 409, description = "Volume is attached to a VM", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_volume<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.delete_volume(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/images/{name}/export",
    tag = "images",
    params(("name" = String, Path, description = "Image name")),
    request_body = ExportImageRequest,
    responses(
        (status = 201, description = "Image exported", body = ExportImageResponse),
        (status = 404, description = "Image not found", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn export_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<ExportImageRequest>,
) -> Result<(StatusCode, Json<ExportImageResponse>), (StatusCode, Json<ErrorResponse>)> {
    let result = core.export_image(&name, req).await.map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(export_result_to_response(result))))
}

#[utoipa::path(
    get,
    path = "/v1/secrets",
    tag = "secrets",
    responses(
        (status = 200, description = "List of secret metadata", body = Vec<SecretResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_secrets<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<SecretResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let secrets = core.list_secrets().map_err(map_error)?;
    Ok(Json(
        secrets
            .into_iter()
            .map(secret_to_response)
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/secrets",
    tag = "secrets",
    request_body = CreateSecretRequest,
    responses(
        (status = 201, description = "Secret created", body = SecretResponse),
        (status = 409, description = "Secret already exists", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn create_secret<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<CreateSecretRequest>,
) -> Result<(StatusCode, Json<SecretResponse>), (StatusCode, Json<ErrorResponse>)> {
    let secret = core.create_secret(req).map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(secret_to_response(secret))))
}

#[utoipa::path(
    get,
    path = "/v1/secrets/{name}",
    tag = "secrets",
    params(("name" = String, Path, description = "Secret name")),
    responses(
        (status = 200, description = "Secret metadata", body = SecretResponse),
        (status = 404, description = "Secret not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_secret<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<SecretResponse>, (StatusCode, Json<ErrorResponse>)> {
    let secret = core.get_secret(&name).map_err(map_error)?;
    Ok(Json(secret_to_response(secret)))
}

#[utoipa::path(
    get,
    path = "/v1/secrets/{name}/reveal",
    tag = "secrets",
    params(("name" = String, Path, description = "Secret name")),
    responses(
        (status = 200, description = "Revealed secret value", body = RevealedSecretResponse),
        (status = 404, description = "Secret not found", body = ErrorResponse),
        (status = 500, description = "Decryption error", body = ErrorResponse)
    )
)]
pub(crate) async fn reveal_secret<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<RevealedSecretResponse>, (StatusCode, Json<ErrorResponse>)> {
    let revealed = core.reveal_secret(&name).map_err(map_error)?;
    Ok(Json(RevealedSecretResponse {
        name: revealed.name,
        value: revealed.value,
        updated_at: husker_core::format_timestamp(revealed.updated_at),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/secrets/{name}/rotate",
    tag = "secrets",
    params(("name" = String, Path, description = "Secret name")),
    request_body = RotateSecretRequest,
    responses(
        (status = 200, description = "Secret rotated", body = SecretResponse),
        (status = 404, description = "Secret not found", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn rotate_secret<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<RotateSecretRequest>,
) -> Result<Json<SecretResponse>, (StatusCode, Json<ErrorResponse>)> {
    let secret = core.rotate_secret(&name, req).map_err(map_error)?;
    Ok(Json(secret_to_response(secret)))
}

#[utoipa::path(
    delete,
    path = "/v1/secrets/{name}",
    tag = "secrets",
    params(("name" = String, Path, description = "Secret name")),
    responses(
        (status = 204, description = "Secret deleted"),
        (status = 404, description = "Secret not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_secret<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.delete_secret(&name).map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/v1/snapshots",
    tag = "snapshots",
    responses(
        (status = 200, description = "List of snapshots", body = Vec<SnapshotResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_snapshots<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<SnapshotResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let snapshots = core.list_snapshots().map_err(map_error)?;
    Ok(Json(
        snapshots
            .into_iter()
            .map(snapshot_to_response)
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/snapshots",
    tag = "snapshots",
    request_body = CreateSnapshotRequest,
    responses(
        (status = 201, description = "Snapshot created", body = SnapshotResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Snapshot already exists", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn create_snapshot<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Json(req): Json<CreateSnapshotRequest>,
) -> Result<(StatusCode, Json<SnapshotResponse>), (StatusCode, Json<ErrorResponse>)> {
    let snapshot = core.create_snapshot(req).await.map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(snapshot_to_response(snapshot))))
}

#[utoipa::path(
    get,
    path = "/v1/snapshots/{name}",
    tag = "snapshots",
    params(("name" = String, Path, description = "Snapshot name")),
    responses(
        (status = 200, description = "Snapshot details", body = SnapshotResponse),
        (status = 404, description = "Snapshot not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_snapshot<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<SnapshotResponse>, (StatusCode, Json<ErrorResponse>)> {
    let snapshot = core.get_snapshot(&name).map_err(map_error)?;
    Ok(Json(snapshot_to_response(snapshot)))
}

#[utoipa::path(
    delete,
    path = "/v1/snapshots/{name}",
    tag = "snapshots",
    params(("name" = String, Path, description = "Snapshot name")),
    responses(
        (status = 204, description = "Snapshot deleted"),
        (status = 404, description = "Snapshot not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_snapshot<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.delete_snapshot(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/snapshots/{name}/restore",
    tag = "snapshots",
    params(("name" = String, Path, description = "Snapshot name")),
    request_body = RestoreSnapshotRequest,
    responses(
        (status = 201, description = "VM restored from snapshot", body = VmResponse),
        (status = 404, description = "Snapshot not found", body = ErrorResponse),
        (status = 409, description = "VM already exists or invalid state", body = ErrorResponse),
        (status = 429, description = "Host memory reserve would be exceeded", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn restore_snapshot<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<RestoreSnapshotRequest>,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    let vm = core.restore_snapshot(&name, req).await.map_err(map_error)?;
    let expiration = core.get_vm_expiration(vm.id).map_err(map_error)?;
    Ok((
        StatusCode::CREATED,
        Json(record_to_response(vm, expiration)),
    ))
}

#[utoipa::path(
    get,
    path = "/v1/vms",
    tag = "vms",
    params(ListVmsQuery),
    responses(
        (
            status = 200,
            description = "The requested page of VMs in creation order",
            body = Vec<VmResponse>,
            headers(
                ("X-Total-Count" = usize, description = "Number of VMs in the fleet before paging")
            )
        ),
        (status = 400, description = "Malformed limit or offset", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_vms<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Query(query): Query<ListVmsQuery>,
) -> Result<([(HeaderName, String); 1], Json<Vec<VmResponse>>), (StatusCode, Json<ErrorResponse>)> {
    let page = core
        .list_vms_page(query.offset, query.limit)
        .await
        .map_err(map_error)?;
    let ids: Vec<_> = page.items.iter().map(|vm| vm.id).collect();
    let mut expirations = core.get_vm_expirations_for_ids(&ids).map_err(map_error)?;
    let items = page
        .items
        .into_iter()
        .map(|vm| {
            let expiration = expirations.remove(&vm.id);
            record_to_response(vm, expiration)
        })
        .collect();
    Ok((
        [(
            HeaderName::from_static(X_TOTAL_COUNT),
            page.total.to_string(),
        )],
        Json(items),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/vms",
    tag = "vms",
    request_body = CreateVmApiRequest,
    responses(
        (status = 201, description = "VM created", body = VmResponse),
        (status = 409, description = "VM already exists (ErrorResponse) or image_not_present (ImageErrorEnvelope)", body = CreateVmConflictEnvelope),
        (status = 422, description = "Image trust policy is not verified", body = ImageErrorEnvelope),
        (status = 429, description = "Host memory reserve or request rate exceeded", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn create_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<CreateVmApiRequest>,
) -> Result<(StatusCode, Json<VmResponse>), crate::image_store::VmCreateError> {
    let CreateVmApiRequest {
        mut vm,
        expires_after_secs,
        owner,
    } = req;

    vm.admission_limit = policy.max_vms;
    if let Some((token, limit)) = &policy.reserved_slot
        && token.matches(&headers)
    {
        if expires_after_secs.is_none() || vm.mem_size_mib.is_none_or(|m| m > *limit) {
            return Err(crate::image_store::map_vm_create_error(
                CoreError::InvalidArgument(format!(
                    "reserved VMs require expires_after_secs and mem_size_mib no greater than {limit}"
                )),
            ));
        }
        vm.reserved_slot = true;
    }
    // Admission control: cap the number of VMs a client can create so a single
    // caller cannot exhaust host CPU/memory by creating VMs without bound.
    if let Some(max) = policy.max_vms {
        let current = core
            .vm_counts()
            .map_err(|e| {
                crate::image_store::VmCreateError::from_response(map_error(e).into_response())
            })?
            .total as usize;
        if current >= max {
            return Err(crate::image_store::VmCreateError::from_response(
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    error_response_with_hint(
                        "vm_limit_reached",
                        format!("VM limit reached ({current}/{max})"),
                        "destroy unused VMs or raise max_vms in the daemon config",
                    ),
                )
                    .into_response(),
            ));
        }
    }

    for (i, spec) in vm.mounts.iter().enumerate() {
        let share = husker_core::parse_mount_spec(spec, i).map_err(|e| {
            crate::image_store::VmCreateError::from_response(
                (
                    StatusCode::BAD_REQUEST,
                    error_response_with_hint(
                        "invalid_mount_spec",
                        e,
                        "use the form host:guest[:ro] with absolute paths",
                    ),
                )
                    .into_response(),
            )
        })?;
        let host_str = share.host.to_string_lossy();
        if !is_allowed_host_path(&host_str, &policy.allowed_mount_host_paths) {
            return Err(crate::image_store::VmCreateError::from_response(
                (
                    StatusCode::FORBIDDEN,
                    error_response_with_hint(
                        "policy_mount_path_denied",
                        format!(
                            "host path '{}' is not allowed for mount",
                            share.host.display()
                        ),
                        "set allowed_mount_host_paths in daemon config",
                    ),
                )
                    .into_response(),
            ));
        }
    }

    if expires_after_secs.is_none() && owner.is_some() {
        return Err(crate::image_store::VmCreateError::from_response(
            map_error(husker_core::CoreError::InvalidArgument(
                "owner requires expires_after_secs".into(),
            ))
            .into_response(),
        ));
    }

    // Creation and the userdata launch form one unit that finishes even when
    // the client disconnects first: the core already completes the creation
    // on its own, and this keeps a VM from being left with its userdata
    // pending forever because the request vanished between the two steps.
    let name = vm.name.clone();
    let worker = Arc::clone(&core);
    let record = core
        .run_to_completion("creation", &name, async move {
            let record = match expires_after_secs {
                Some(seconds) => worker.create_ephemeral_vm(vm, seconds, owner).await?,
                None => worker.create_vm(vm).await?,
            };
            worker.spawn_userdata(&record).await;
            Ok(record)
        })
        .await
        .map_err(crate::image_store::map_vm_create_error)?;

    let expiration = core.get_vm_expiration(record.id).map_err(|e| {
        crate::image_store::VmCreateError::from_response(map_error(e).into_response())
    })?;
    Ok((
        StatusCode::CREATED,
        Json(record_to_response(record, expiration)),
    ))
}

#[utoipa::path(
    get, path = "/v1/vms/{name}/egress", tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 200, description = "Verified filtered network and host packet counters", body = husker_core::EgressReport),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "VM has no active filtered network", body = ErrorResponse),
        (status = 500, description = "Live policy verification unavailable", body = ErrorResponse)
    )
)]
pub(crate) async fn get_egress<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<husker_core::EgressReport>, (StatusCode, Json<ErrorResponse>)> {
    core.egress_report(&name).await.map(Json).map_err(map_error)
}

#[utoipa::path(
    get,
    path = "/v1/vms/{name}",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 200, description = "VM details", body = VmResponse),
        (status = 404, description = "VM not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<VmResponse>, (StatusCode, Json<ErrorResponse>)> {
    let record = core.get_vm_refreshed(&name).await.map_err(map_error)?;
    let expiration = core.get_vm_expiration(record.id).map_err(map_error)?;
    Ok(Json(record_to_response(record, expiration)))
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/stop",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 204, description = "VM stopped"),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Invalid VM state", body = ErrorResponse)
    )
)]
pub(crate) async fn stop_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.stop_vm(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/pause",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 204, description = "VM paused"),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Invalid VM state", body = ErrorResponse)
    )
)]
pub(crate) async fn pause_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.pause_vm(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/resume",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 200, description = "VM resumed; `outcome` says how, and `warning` explains a cold boot", body = ResumeResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Invalid VM state", body = ErrorResponse),
        (status = 429, description = "Host memory reserve would be exceeded", body = ErrorResponse)
    )
)]
pub(crate) async fn resume_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<ResumeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let response = match core.resume_vm_reported(&name).await.map_err(map_error)? {
        husker_core::ResumeOutcome::AlreadyRunning => ResumeResponse {
            outcome: "already_running".into(),
            warning: None,
        },
        husker_core::ResumeOutcome::Unpaused => ResumeResponse {
            outcome: "unpaused".into(),
            warning: None,
        },
        husker_core::ResumeOutcome::Restored => ResumeResponse {
            outcome: "restored".into(),
            warning: None,
        },
        husker_core::ResumeOutcome::ColdBooted { reason } => ResumeResponse {
            outcome: "cold_booted".into(),
            warning: Some(format!(
                "the saved state could not be restored, so the VM was booted from its disk \
                 and its memory and running processes were lost: {reason}"
            )),
        },
    };
    Ok(Json(response))
}

#[utoipa::path(
    put,
    path = "/v1/vms/{name}/balloon",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    request_body = BalloonRequest,
    responses(
        (status = 204, description = "Balloon resized"),
        (status = 400, description = "VM was not created with --balloon", body = ErrorResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "VM is not running", body = ErrorResponse)
    )
)]
pub(crate) async fn set_balloon<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<BalloonRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.set_balloon(&name, req.amount_mib)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/suspend",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 204, description = "VM suspended"),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Invalid VM state", body = ErrorResponse)
    )
)]
pub(crate) async fn suspend_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.suspend_vm(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/fork",
    tag = "vms",
    params(("name" = String, Path, description = "Source VM name (must be suspended)")),
    request_body = ForkRequest,
    responses(
        (status = 201, description = "Fork created and running", body = VmResponse),
        (status = 404, description = "Source VM not found", body = ErrorResponse),
        (status = 409, description = "Source not suspended or fork name taken", body = ErrorResponse),
        (status = 429, description = "Host memory reserve would be exceeded", body = ErrorResponse)
    )
)]
pub(crate) async fn fork_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<ForkRequest>,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    fork_with_options(
        &core,
        &name,
        &req.fork_name,
        husker_core::ForkOptions::default(),
    )
    .await
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/fork-restricted",
    tag = "vms",
    params(("name" = String, Path, description = "Source VM name (must be suspended)")),
    request_body = RestrictedForkRequest,
    responses(
        (status = 201, description = "Fork created and running", body = VmResponse),
        (status = 404, description = "Source VM not found", body = ErrorResponse),
        (status = 409, description = "Source not suspended or fork name taken", body = ErrorResponse)
    )
)]
/// A fork with a lifetime, an owner, a network mode or egress rules. A client
/// that asks for any of them uses this path, so that a daemon predating the
/// fields answers 404 before it creates anything instead of ignoring them.
pub(crate) async fn fork_vm_restricted<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<RestrictedForkRequest>,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    let options = husker_core::ForkOptions {
        expires_after_secs: req.expires_after_secs,
        owner: req.owner,
        network: req.network,
        egress: req.egress,
    };
    fork_with_options(&core, &name, &req.fork_name, options).await
}

async fn fork_with_options<B: VmmBackend + 'static>(
    core: &SharedCore<B>,
    source: &str,
    fork_name: &str,
    options: husker_core::ForkOptions,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    let record = core
        .fork_vm_with(source, fork_name, options)
        .await
        .map_err(map_error)?;
    let expiration = core.get_vm_expiration(record.id).map_err(map_error)?;
    Ok((
        StatusCode::CREATED,
        Json(record_to_response(record, expiration)),
    ))
}

#[utoipa::path(
    delete,
    path = "/v1/vms/{name}",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 204, description = "VM destroyed"),
        (status = 400, description = "A query string was sent; the endpoint takes none", body = ErrorResponse),
        (status = 404, description = "VM not found", body = ErrorResponse)
    )
)]
pub(crate) async fn destroy_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Query(DestroyVmQuery {}): Query<DestroyVmQuery>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.destroy_vm(&name).await.map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/v1/vms/{name}/generation/{id}",
    tag = "vms",
    params(
        ("name" = String, Path, description = "VM name"),
        ("id" = String, Path, description = "VM id (UUID) the caller was given")
    ),
    responses(
        (status = 204, description = "VM destroyed"),
        (status = 400, description = "Malformed id", body = ErrorResponse),
        (status = 404, description = "VM not found, or its id differs from `id`", body = ErrorResponse)
    )
)]
/// Destroy the VM called `name` only if its id is `id`. A VM that has since
/// been created under the same name is left alone and the answer is 404. The
/// comparison happens under the name lock. A daemon without this route answers
/// 404 and destroys nothing, unlike a query on the unguarded delete.
pub(crate) async fn destroy_vm_generation<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let id = id.parse::<uuid::Uuid>().map_err(|_| {
        map_error(husker_core::CoreError::InvalidArgument(format!(
            "id is not a UUID: {id}"
        )))
    })?;
    core.destroy_vm_generation(&name, id)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/exec",
    tag = "exec",
    params(("name" = String, Path, description = "VM name")),
    request_body = ExecRequest,
    responses(
        (status = 200, description = "Command executed", body = ExecResponse),
        (status = 403, description = "Execution policy denied the command or an environment key", body = ErrorResponse),
        (status = 404, description = "VM or referenced secret not found", body = ErrorResponse),
        (status = 408, description = "The agent did not report an exit within the run timeout plus its grace", body = ErrorResponse),
        (status = 409, description = "VM is not running", body = ErrorResponse),
        (status = 503, description = "Agent not ready", body = ErrorResponse)
    )
)]
pub(crate) async fn exec_vm<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<ExecResponse>, (StatusCode, Json<ErrorResponse>)> {
    let resolved_env =
        resolve_exec_environment(core.as_ref(), &req, &policy).map_err(|error| *error)?;
    info!(
        audit = "exec_request",
        vm = %name,
        command = %req.command,
        args_count = req.args.len(),
        env_count = resolved_env.len(),
        secret_count = req.secret_env.len(),
        has_working_dir = req.working_dir.is_some()
    );
    // Race-tolerant connect: exec callers often hit the agent within a second
    // or two of VM boot, before the guest has bound vsock port 52. A short
    // retry window eliminates the need for client-side polling.
    let mut conn = agent_connection(&core, &name, req.connect_timeout_secs).await?;
    let args: Vec<&str> = req.args.iter().map(String::as_str).collect();
    let env: Vec<(&str, &str)> = resolved_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    // The guest agent enforces the run timeout itself (so it returns the partial
    // output with exit 124 instead of the daemon cancelling and losing it). The
    // daemon adds a grace window on top, so a genuinely unresponsive agent (not
    // even answering the timeout) still bounds the request.
    let run_timeout = resolve_exec_run_timeout(req.timeout_secs, &policy);
    let grace = run_timeout + Duration::from_secs(30);
    let result = tokio::time::timeout(
        grace,
        conn.exec_with_timeout(
            &req.command,
            &args,
            req.working_dir.as_deref(),
            &env,
            Some(run_timeout.as_secs()),
        ),
    )
    .await
    .map_err(|_| exec_timeout())?
    .map_err(|e| map_error(e.into()))?;
    metrics().exec_total.fetch_add(1, Ordering::Relaxed);
    info!(
        audit = "exec_result",
        vm = %name,
        command = %req.command,
        exit_code = result.exit_code,
        stdout_bytes = result.stdout.len(),
        stderr_bytes = result.stderr.len()
    );
    Ok(Json(ExecResponse {
        exit_code: result.exit_code,
        stdout: result.stdout,
        stderr: result.stderr,
    }))
}

/// Apply execution policy and resolve secret references without duplicating
/// security-sensitive logic between buffered and streaming transports.
type BoxedHandlerError = Box<Failure>;

/// The command, or interactive shell, that the execution policy refuses.
fn command_denied(command: &str) -> Failure {
    (
        StatusCode::FORBIDDEN,
        error_response_with_hint(
            "policy_exec_command_denied",
            format!("command '{command}' is blocked by execution policy"),
            "adjust exec allow/deny policy",
        ),
    )
}

/// The command outlived its run timeout and the agent never reported an exit,
/// so the daemon's grace window ended the request.
fn exec_timeout() -> Failure {
    (
        StatusCode::REQUEST_TIMEOUT,
        error_response_with_hint(
            "exec_timeout",
            "command execution timed out and the agent did not respond",
            "increase exec timeout policy or optimize guest command runtime",
        ),
    )
}

/// The first frame of a streaming session was not the `start` message the
/// route expects.
fn invalid_start_message(detail: impl std::fmt::Display) -> Failure {
    (
        StatusCode::BAD_REQUEST,
        error_response_with_hint(
            "invalid_start_message",
            format!("invalid start message: {detail}"),
            "the first frame must be a text `start` message carrying the request",
        ),
    )
}

/// The REST mapping of an agent failure, with the message naming the step of
/// the streaming session that hit it.
fn agent_failure(step: &str, error: AgentError) -> Failure {
    let message = format!("{step}: {error}");
    let (status, Json(mut response)) = map_error(CoreError::Agent(error));
    response.message = message.clone();
    response.error = Some(message);
    (status, Json(response))
}

pub(crate) fn resolve_exec_environment<B: VmmBackend + 'static>(
    core: &HuskerCore<B>,
    req: &ExecRequest,
    policy: &ApiPolicy,
) -> Result<HashMap<String, String>, BoxedHandlerError> {
    if !exec_command_allowed(&req.command, policy) {
        return Err(Box::new(command_denied(&req.command)));
    }
    let mut resolved_env = req.env.clone();
    for (env_key, secret_name) in &req.secret_env {
        let revealed = core
            .reveal_secret(secret_name)
            .map_err(map_error)
            .map_err(Box::new)?;
        resolved_env.insert(env_key.clone(), revealed.value);
    }
    if !exec_env_allowed(&resolved_env, policy) {
        return Err(Box::new((
            StatusCode::FORBIDDEN,
            error_response_with_hint(
                "policy_exec_env_denied",
                "one or more environment keys are not allowed",
                "adjust exec env allowlist policy",
            ),
        )));
    }
    Ok(resolved_env)
}

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/exec/stream",
    tag = "exec",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 101, description = "WebSocket upgrade for streamed command execution. A failure \
            after the upgrade arrives as a text frame `{\"type\":\"error\",\"kind\",\"message\",\
            \"hint\"?,\"status\"}` carrying the ErrorResponse fields and the HTTP status the \
            buffered exec route answers with for the same failure, then the socket closes"),
        (status = 404, description = "VM not found, refused before the upgrade", body = ErrorResponse)
    )
)]
pub(crate) async fn exec_ws<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    WebSocketUpgrade(ws): WebSocketUpgrade,
) -> Result<Response, Failure> {
    // An unknown VM is refused as a plain HTTP response, the way every other
    // route refuses it, so a client never upgrades for a VM that does not exist.
    core.get_vm(&name).map_err(map_error)?;
    info!(audit = "exec_stream_upgrade", vm = %name);
    Ok(ws.on_upgrade(move |socket| exec_ws_session(core, policy, name, socket)))
}

/// How a streamed exec session ends. The daemon closes the socket after every
/// one of these, so a client reading to the close frame never waits on a
/// session the daemon has already given up on.
enum ExecWsEnd {
    /// The command exited and the client holds its exit frame.
    Exited(i32),
    /// The daemon refused or lost the command before an exit; the client is
    /// still owed the failure frame.
    Failed(Failure),
    /// The client left, before a start frame or while output was being
    /// delivered, so there is nobody left to tell.
    PeerGone,
}

async fn exec_ws_session<B: VmmBackend + 'static>(
    core: Arc<HuskerCore<B>>,
    policy: Arc<ApiPolicy>,
    name: String,
    mut ws: WebSocket,
) {
    match run_exec_ws(&core, &policy, &name, &mut ws).await {
        ExecWsEnd::Exited(exit_code) => {
            metrics().exec_total.fetch_add(1, Ordering::Relaxed);
            info!(audit = "exec_stream_result", vm = %name, exit_code);
        }
        ExecWsEnd::Failed(failure) => {
            let _ = send_exec_ws_output(&mut ws, &WsExecOutput::failure(failure)).await;
        }
        ExecWsEnd::PeerGone => {}
    }
    let _ = ws.send(Message::Close(None)).await;
}

/// Run one streamed exec session up to, but not including, the close frame.
/// Both guest generations share the daemon's grace window: the run timeout
/// the guest agent enforces itself plus the allowance for its exit report,
/// after which an agent that never answers ends the session with
/// `exec_timeout` instead of holding the socket open.
async fn run_exec_ws<B: VmmBackend + 'static>(
    core: &SharedCore<B>,
    policy: &ApiPolicy,
    name: &str,
    ws: &mut WebSocket,
) -> ExecWsEnd {
    let (req, stdin) = match ws.recv().await {
        Some(Ok(Message::Text(text))) => match serde_json::from_str::<WsExecInput>(&text) {
            Ok(WsExecInput::Start { request }) => (request, false),
            Ok(WsExecInput::StartWithStdin { request }) => (request, true),
            Err(e) => return ExecWsEnd::Failed(invalid_start_message(e)),
        },
        Some(Ok(Message::Binary(_))) => {
            return ExecWsEnd::Failed(invalid_start_message("expected a text frame"));
        }
        _ => return ExecWsEnd::PeerGone,
    };
    let resolved_env = match resolve_exec_environment(core, &req, policy) {
        Ok(env) => env,
        Err(failure) => return ExecWsEnd::Failed(*failure),
    };
    let mut conn = match agent_connection(core, name, req.connect_timeout_secs).await {
        Ok(conn) => conn,
        Err(failure) => return ExecWsEnd::Failed(failure),
    };
    let args: Vec<&str> = req.args.iter().map(String::as_str).collect();
    let env: Vec<(&str, &str)> = resolved_env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let run_timeout = resolve_exec_run_timeout(req.timeout_secs, policy);
    let guest_version = match conn.protocol_version().await {
        Ok(version) => version,
        Err(error) => {
            return ExecWsEnd::Failed(agent_failure("guest capability check failed", error));
        }
    };
    if stdin && guest_version < husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_EXEC_STDIN {
        return ExecWsEnd::Failed((
            StatusCode::BAD_REQUEST,
            error_response(
                "invalid_argument",
                "exec stdin requires a newer guest agent; refresh the guest image",
            ),
        ));
    }
    let grace = run_timeout + Duration::from_secs(30);
    let run = async {
        if guest_version < husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_EXEC_STREAM {
            // Compatibility for VMs created from older images: the transport
            // still works, but output arrives as two final chunks after
            // completion.
            let started = WsExecOutput::Started {
                streaming: Some(false),
                guest_protocol_version: Some(guest_version),
            };
            if send_exec_ws_output(ws, &started).await.is_err() {
                return ExecWsEnd::PeerGone;
            }
            let result = match conn
                .exec_with_timeout(
                    &req.command,
                    &args,
                    req.working_dir.as_deref(),
                    &env,
                    Some(run_timeout.as_secs()),
                )
                .await
            {
                Ok(result) => result,
                Err(error) => return ExecWsEnd::Failed(map_error(CoreError::Agent(error))),
            };
            let mut outputs = Vec::with_capacity(3);
            if !result.stdout.is_empty() {
                outputs.push(WsExecOutput::Stdout {
                    data: husker_agent_proto::base64_encode(result.stdout.as_bytes()),
                });
            }
            if !result.stderr.is_empty() {
                outputs.push(WsExecOutput::Stderr {
                    data: husker_agent_proto::base64_encode(result.stderr.as_bytes()),
                });
            }
            outputs.push(WsExecOutput::Exit {
                exit_code: result.exit_code,
            });
            for output in &outputs {
                if send_exec_ws_output(ws, output).await.is_err() {
                    return ExecWsEnd::PeerGone;
                }
            }
            return ExecWsEnd::Exited(result.exit_code);
        }

        if let Err(error) = conn
            .start_exec_stream(
                &req.command,
                &args,
                req.working_dir.as_deref(),
                &env,
                Some(run_timeout.as_secs()),
                stdin,
            )
            .await
        {
            return ExecWsEnd::Failed(map_error(CoreError::Agent(error)));
        }
        let started = WsExecOutput::Started {
            streaming: Some(true),
            guest_protocol_version: Some(guest_version),
        };
        if send_exec_ws_output(ws, &started).await.is_err() {
            return ExecWsEnd::PeerGone;
        }
        use futures_util::StreamExt;
        use tokio::io::AsyncWriteExt;
        let (mut sender, mut receiver) = ws.split();
        let (mut reader, mut writer) = conn.split_exec();
        let stdin_ready = std::sync::atomic::AtomicBool::new(true);
        let input = async {
            let mut eof = false;
            while let Some(Ok(frame)) = receiver.next().await {
                match frame {
                    Message::Binary(bytes)
                        if !eof && bytes.len() <= husker_agent_proto::EXEC_STDIN_CHUNK_BYTES =>
                    {
                        if !stdin_ready.swap(false, Ordering::Relaxed) {
                            return ExecWsEnd::Failed((
                                StatusCode::BAD_REQUEST,
                                error_response(
                                    "invalid_argument",
                                    "exec stdin sent before acknowledgement",
                                ),
                            ));
                        }
                        eof = bytes.is_empty();
                        let write = async {
                            writer.write_u32(bytes.len() as u32).await?;
                            writer.write_all(&bytes).await?;
                            writer.flush().await
                        };
                        if write.await.is_err() {
                            // The guest may already have sent its exit. Its read
                            // half owns that outcome, including transport errors.
                            return std::future::pending().await;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => continue,
                    Message::Close(_) => break,
                    _ => {
                        return ExecWsEnd::Failed((
                            StatusCode::BAD_REQUEST,
                            error_response("invalid_argument", "invalid exec stdin frame"),
                        ));
                    }
                }
            }
            ExecWsEnd::PeerGone
        };
        let output = async {
            loop {
                let output = match husker_core::read_exec_event(&mut reader).await {
                    Ok(ExecStreamEvent::StdinReady) => {
                        stdin_ready.store(true, Ordering::Relaxed);
                        WsExecOutput::StdinReady
                    }
                    Ok(ExecStreamEvent::Stdout(data)) => WsExecOutput::Stdout {
                        data: husker_agent_proto::base64_encode(&data),
                    },
                    Ok(ExecStreamEvent::Stderr(data)) => WsExecOutput::Stderr {
                        data: husker_agent_proto::base64_encode(&data),
                    },
                    Ok(ExecStreamEvent::Exit(exit_code)) => {
                        return if send_exec_ws_output(
                            &mut sender,
                            &WsExecOutput::Exit { exit_code },
                        )
                        .await
                        .is_ok()
                        {
                            ExecWsEnd::Exited(exit_code)
                        } else {
                            ExecWsEnd::PeerGone
                        };
                    }
                    Err(error) => return ExecWsEnd::Failed(map_error(CoreError::Agent(error))),
                };
                if send_exec_ws_output(&mut sender, &output).await.is_err() {
                    return ExecWsEnd::PeerGone;
                }
            }
        };
        tokio::select! {
            end = input, if stdin => end,
            end = output => end,
        }
    };
    match tokio::time::timeout(grace, run).await {
        Ok(end) => end,
        Err(_) => ExecWsEnd::Failed(exec_timeout()),
    }
}

async fn send_exec_ws_output(
    ws: &mut (impl futures_util::Sink<Message, Error = axum::Error> + Unpin),
    output: &WsExecOutput,
) -> Result<(), axum::Error> {
    use futures_util::SinkExt;
    let text = serde_json::to_string(output).expect("WsExecOutput serializes");
    ws.send(Message::Text(text.into())).await
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/files/read",
    tag = "files",
    params(("name" = String, Path, description = "VM name")),
    request_body = ReadFileRequest,
    responses(
        (status = 200, description = "File content (base64-encoded)", body = ReadFileResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 413, description = "File larger than one response carries; read it with offset/len", body = ErrorResponse),
        (status = 501, description = "Guest agent cannot read from a byte offset", body = ErrorResponse),
        (status = 503, description = "Agent not ready", body = ErrorResponse)
    )
)]
pub(crate) async fn read_file_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Json(req): Json<ReadFileRequest>,
) -> Result<Json<ReadFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !is_allowed_guest_path(&req.path, &policy.allowed_read_paths) {
        return Err((
            StatusCode::FORBIDDEN,
            error_response_with_hint(
                "policy_read_path_denied",
                format!("guest path '{}' is not allowed for read", req.path),
                "set allowed_read_paths in daemon config",
            ),
        ));
    }
    info!(audit = "read_file_request", vm = %name, path = %req.path);
    let mut conn = agent_connection(&core, &name, req.connect_timeout_secs).await?;
    // The limit bounds one response, so the guest is asked for one byte past
    // it and no more: an oversized file then costs a single extra byte to
    // detect instead of a transfer up to the agent's own ceiling that is
    // thrown away on arrival. A guest too old to honour `len` answers with the
    // whole file, which the size check below still refuses.
    let cap = policy.max_file_read_bytes as u64 + 1;
    let len = Some(req.len.map_or(cap, |len| len.min(cap)));
    let read = conn
        .read_file_range(&req.path, req.offset, len)
        .await
        .map_err(|e| map_error(e.into()))?;
    let data = read.data;
    if data.len() > policy.max_file_read_bytes {
        // A ranged caller stays under the limit by asking for smaller slices.
        // The hint says so, because "increase the policy" is the wrong lesson
        // for a client that can simply chunk.
        let message = match read.total_size {
            Some(total) => format!(
                "file is {total} bytes; one response carries at most {} bytes",
                policy.max_file_read_bytes
            ),
            None => format!(
                "read result exceeds limit ({} bytes > {} bytes)",
                data.len(),
                policy.max_file_read_bytes
            ),
        };
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            error_response_with_hint(
                "read_file_too_large",
                message,
                "request a byte range with offset/len, or increase max_file_read_bytes policy",
            ),
        ));
    }
    // A request without `len` asks for the file to its end. The cap above
    // turns it into a ranged read on the guest, whose own per-response ceiling
    // may then cut the answer short instead of refusing it; such a prefix must
    // not be served as the file.
    if req.len.is_none()
        && let Some(total) = read.total_size
        && req.offset.saturating_add(data.len() as u64) < total
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            error_response_with_hint(
                "read_file_too_large",
                format!(
                    "guest agent returned {} of {total} bytes in one response",
                    data.len()
                ),
                "request byte ranges with offset/len to read the rest",
            ),
        ));
    }
    let size = data.len() as u64;
    metrics().file_reads_total.fetch_add(1, Ordering::Relaxed);
    info!(
        audit = "read_file_result",
        vm = %name,
        path = %req.path,
        size_bytes = size
    );
    Ok(Json(ReadFileResponse {
        data: husker_agent_proto::base64_encode(&data),
        size,
        total_size: read.total_size,
        modified_nanos: read.modified_nanos,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/files/write",
    tag = "files",
    params(("name" = String, Path, description = "VM name")),
    request_body = WriteFileRequest,
    responses(
        (status = 200, description = "File written", body = WriteFileResponse),
        (status = 400, description = "Invalid base64 data", body = ErrorResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 413, description = "Payload larger than one write carries", body = ErrorResponse),
        (status = 501, description = "Guest agent cannot append (image predates protocol v2)", body = ErrorResponse),
        (status = 503, description = "Agent not ready", body = ErrorResponse)
    )
)]
pub(crate) async fn write_file_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Json(req): Json<WriteFileRequest>,
) -> Result<Json<WriteFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !is_allowed_guest_path(&req.path, &policy.allowed_write_paths) {
        return Err((
            StatusCode::FORBIDDEN,
            error_response_with_hint(
                "policy_write_path_denied",
                format!("guest path '{}' is not allowed for write", req.path),
                "set allowed_write_paths in daemon config",
            ),
        ));
    }
    info!(
        audit = "write_file_request",
        vm = %name,
        path = %req.path,
        mode = req.mode,
        payload_bytes = req.data.len()
    );
    let data = husker_agent_proto::base64_decode(&req.data).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            error_response_with_hint(
                "invalid_base64",
                "invalid base64 in data field",
                "provide a valid base64 payload",
            ),
        )
    })?;
    if data.len() > policy.max_file_write_bytes {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            error_response_with_hint(
                "write_file_too_large",
                format!(
                    "write payload exceeds limit ({} bytes > {} bytes)",
                    data.len(),
                    policy.max_file_write_bytes
                ),
                "split the file and write the parts, or raise api_max_file_write_bytes in the daemon config",
            ),
        ));
    }
    let mut conn = agent_connection(&core, &name, req.connect_timeout_secs).await?;
    let bytes_written = conn
        .write_file(&req.path, &data, req.mode, req.append)
        .await
        .map_err(|e| map_error(e.into()))?;
    metrics().file_writes_total.fetch_add(1, Ordering::Relaxed);
    info!(
        audit = "write_file_result",
        vm = %name,
        path = %req.path,
        bytes_written
    );
    Ok(Json(WriteFileResponse { bytes_written }))
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub(crate) struct ReadFileStreamQuery {
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) offset: u64,
    #[serde(default)]
    pub(crate) connect_timeout_secs: Option<u64>,
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub(crate) struct WriteFileStreamQuery {
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) mode: Option<u32>,
    #[serde(default)]
    pub(crate) connect_timeout_secs: Option<u64>,
}

/// Turn a guest file stream into a response body, and tell `ended` how it went:
/// the number of bytes, or why it stopped short.
///
/// The guest is read by a task of its own. Nothing polls a body whose client has
/// stopped taking data, and the guest connection, which keeps the VM from being
/// suspended as idle, must not wait for such a client forever.
pub(crate) fn file_stream_body<S>(
    mut reader: husker_core::agent_client::AgentFileReader<S>,
    ended: impl FnOnce(Result<u64, String>) + Send + 'static,
) -> impl futures_util::Stream<Item = std::io::Result<axum::body::Bytes>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // `None` marks a complete file: a channel that closes without it does not.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Option<axum::body::Bytes>>(2);
    tokio::spawn(async move {
        let limit = husker_agent_proto::default_read_timeout();
        let mut size_bytes = 0u64;
        let outcome = loop {
            let chunk = match reader.next_chunk().await {
                Ok(chunk) => chunk,
                Err(e) => break Err(e.to_string()),
            };
            let last = chunk.is_none();
            size_bytes += chunk.as_ref().map_or(0, |chunk| chunk.len() as u64);
            match tokio::time::timeout(limit, tx.send(chunk.map(Into::into))).await {
                Ok(Ok(())) if last => break Ok(size_bytes),
                Ok(Ok(())) => {}
                Ok(Err(_)) => break Err("the client disconnected".into()),
                Err(_) => {
                    break Err(format!("the client took no data for {}s", limit.as_secs()));
                }
            }
        };
        ended(outcome);
    });
    async_stream::stream! {
        loop {
            match rx.recv().await {
                Some(Some(chunk)) => yield Ok(chunk),
                Some(None) => break,
                None => {
                    yield Err(std::io::Error::other("guest file stream ended early"));
                    break;
                }
            }
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/files/stream",
    tag = "files",
    params(
        ("name" = String, Path, description = "VM name"),
        ReadFileStreamQuery
    ),
    responses(
        (
            status = 200,
            description = "File contents from the offset on. A body that ends early is incomplete",
            body = Vec<u8>,
            content_type = "application/octet-stream",
            headers(
                ("x-husker-total-size" = u64, description = "Size of the whole file"),
                ("x-husker-modified-nanos" = Option<u64>, description = "Modification time in nanoseconds since the epoch, if known")
            )
        ),
        (status = 403, description = "Path denied by daemon policy", body = ErrorResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 413, description = "Reads disabled by daemon policy", body = ErrorResponse),
        (status = 501, description = "Guest agent predates protocol v9 binary streaming", body = ErrorResponse),
        (status = 503, description = "Agent not ready", body = ErrorResponse)
    )
)]
pub(crate) async fn read_file_stream_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Query(query): Query<ReadFileStreamQuery>,
) -> Result<axum::response::Response, (StatusCode, Json<ErrorResponse>)> {
    if !is_allowed_guest_path(&query.path, &policy.allowed_read_paths) {
        return Err((
            StatusCode::FORBIDDEN,
            error_response_with_hint(
                "policy_read_path_denied",
                format!("guest path '{}' is not allowed for read", query.path),
                "set allowed_read_paths in daemon config",
            ),
        ));
    }
    if policy.max_file_read_bytes == 0 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            error_response_with_hint(
                "read_file_too_large",
                "daemon max_file_read_bytes policy is 0",
                "raise max_file_read_bytes policy",
            ),
        ));
    }
    info!(audit = "read_file_stream_request", vm = %name, path = %query.path);
    let mut conn = agent_connection(&core, &name, query.connect_timeout_secs).await?;
    let guest_version = conn
        .protocol_version()
        .await
        .map_err(|e| map_error(e.into()))?;
    let required = husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_FILE_STREAM;
    if guest_version < required {
        return Err((
            StatusCode::NOT_IMPLEMENTED,
            error_response_with_hint(
                "file_stream_unsupported",
                format!(
                    "guest agent reports protocol v{guest_version}; binary file streaming requires v{required}"
                ),
                "fall back to POST /v1/vms/{name}/files/read or refresh the guest image",
            ),
        ));
    }

    let reader = conn
        .read_file_stream_start(&query.path, query.offset)
        .await
        .map_err(|e| map_error(e.into()))?;

    let total_size = reader.total_size();
    let modified_nanos = reader.modified_nanos();

    let stream = file_stream_body(reader, move |outcome| match outcome {
        Ok(size_bytes) => {
            metrics().file_reads_total.fetch_add(1, Ordering::Relaxed);
            info!(
                audit = "read_file_stream_result",
                vm = %name,
                path = %query.path,
                size_bytes
            );
        }
        // The status line is long gone: all the client sees is an aborted body,
        // so the reason is recorded here.
        Err(reason) => {
            warn!(vm = %name, path = %query.path, error = %reason, "guest file stream failed");
        }
    });

    let mut builder = axum::response::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header("x-husker-total-size", total_size.to_string());
    if let Some(nanos) = modified_nanos {
        builder = builder.header("x-husker-modified-nanos", nanos.to_string());
    }
    Ok(builder
        .body(axum::body::Body::from_stream(stream))
        .expect("static response builder"))
}

#[utoipa::path(
    put,
    path = "/v1/vms/{name}/files/stream",
    tag = "files",
    params(
        ("name" = String, Path, description = "VM name"),
        WriteFileStreamQuery
    ),
    request_body(
        content = Vec<u8>,
        content_type = "application/octet-stream",
        description = "Contents to write"
    ),
    responses(
        (status = 200, description = "File streamed to guest", body = WriteFileResponse),
        (status = 403, description = "Path denied by daemon policy", body = ErrorResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 413, description = "Write disallowed by daemon policy", body = ErrorResponse),
        (status = 501, description = "Guest agent predates protocol v9 binary streaming", body = ErrorResponse),
        (status = 503, description = "Agent not ready", body = ErrorResponse)
    )
)]
pub(crate) async fn write_file_stream_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Query(query): Query<WriteFileStreamQuery>,
    body: axum::body::Body,
) -> Result<Json<WriteFileResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !is_allowed_guest_path(&query.path, &policy.allowed_write_paths) {
        return Err((
            StatusCode::FORBIDDEN,
            error_response_with_hint(
                "policy_write_path_denied",
                format!("guest path '{}' is not allowed for write", query.path),
                "set allowed_write_paths in daemon config",
            ),
        ));
    }
    if policy.max_file_write_bytes == 0 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            error_response_with_hint(
                "write_file_too_large",
                "daemon max_file_write_bytes policy is 0",
                "raise api_max_file_write_bytes in daemon config",
            ),
        ));
    }
    info!(
        audit = "write_file_stream_request",
        vm = %name,
        path = %query.path,
        mode = query.mode
    );
    let mut conn = agent_connection(&core, &name, query.connect_timeout_secs).await?;
    let guest_version = conn
        .protocol_version()
        .await
        .map_err(|e| map_error(e.into()))?;
    let required = husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_FILE_STREAM;
    if guest_version < required {
        return Err((
            StatusCode::NOT_IMPLEMENTED,
            error_response_with_hint(
                "file_stream_unsupported",
                format!(
                    "guest agent reports protocol v{guest_version}; binary file streaming requires v{required}"
                ),
                "fall back to POST /v1/vms/{name}/files/write or refresh the guest image",
            ),
        ));
    }

    let mut writer = conn
        .write_file_stream_start(&query.path, query.mode)
        .await
        .map_err(|e| map_error(e.into()))?;

    use futures_util::StreamExt as _;
    let mut stream = body.into_data_stream();
    let stall_limit = husker_agent_proto::default_read_timeout();
    while let Some(chunk) = tokio::time::timeout(stall_limit, stream.next())
        .await
        .map_err(|_| {
            (
                StatusCode::REQUEST_TIMEOUT,
                error_response(
                    "upload_stalled",
                    format!("no data arrived for {}s", stall_limit.as_secs()),
                ),
            )
        })?
    {
        let chunk = chunk.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                error_response("invalid_body", format!("failed to read request body: {e}")),
            )
        })?;
        if !chunk.is_empty() {
            writer
                .write_chunk(&chunk)
                .await
                .map_err(|e| map_error(e.into()))?;
        }
    }

    let bytes_written = writer.finish().await.map_err(|e| map_error(e.into()))?;
    metrics().file_writes_total.fetch_add(1, Ordering::Relaxed);
    info!(
        audit = "write_file_stream_result",
        vm = %name,
        path = %query.path,
        bytes_written
    );
    Ok(Json(WriteFileResponse { bytes_written }))
}

// ── WebSocket Shell Handler ───────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/shell",
    tag = "shell",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 101, description = "WebSocket upgrade for interactive shell. A failure after \
            the upgrade arrives as a text frame `{\"type\":\"error\",\"kind\",\"message\",\
            \"hint\"?,\"status\"}` carrying the ErrorResponse fields and the HTTP status the \
            REST routes answer with for the same failure, then the socket closes"),
        (status = 404, description = "VM not found, refused before the upgrade", body = ErrorResponse)
    )
)]
pub(crate) async fn shell_ws<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    WebSocketUpgrade(ws): WebSocketUpgrade,
) -> Result<Response, Failure> {
    // An unknown VM is refused as a plain HTTP response, the way every other
    // route refuses it, so a client never upgrades for a VM that does not exist.
    core.get_vm(&name).map_err(map_error)?;
    info!(audit = "shell_upgrade", vm = %name);
    Ok(ws.on_upgrade(move |socket| shell_ws_session(core, policy, name, socket)))
}

async fn shell_ws_session<B: VmmBackend + 'static>(
    core: Arc<HuskerCore<B>>,
    policy: Arc<ApiPolicy>,
    name: String,
    mut ws: WebSocket,
) {
    // Wait for the Start message from the client.
    let (command, cols, rows, connect_timeout_secs) = match ws.recv().await {
        Some(Ok(Message::Text(text))) => match serde_json::from_str::<WsShellInput>(&text) {
            Ok(WsShellInput::Start {
                command,
                cols,
                rows,
                connect_timeout_secs,
            }) => (command, cols, rows, connect_timeout_secs),
            Ok(_) => {
                let _ = send_ws_output(
                    &mut ws,
                    &WsShellOutput::failure(invalid_start_message("expected a 'start' message")),
                )
                .await;
                return;
            }
            Err(e) => {
                let _ = send_ws_output(&mut ws, &WsShellOutput::failure(invalid_start_message(e)))
                    .await;
                return;
            }
        },
        Some(Ok(Message::Binary(_))) => {
            let _ = send_ws_output(
                &mut ws,
                &WsShellOutput::failure(invalid_start_message("expected a text frame")),
            )
            .await;
            return;
        }
        _ => return,
    };
    // An interactive shell runs whatever it is given, so it answers to the
    // same execution policy as exec: an operator who allowlists or denylists
    // commands must be able to keep the shell out with the same lists.
    let shell_command = command.as_deref().unwrap_or("/bin/sh");
    if !exec_command_allowed(shell_command, &policy) {
        info!(audit = "shell_denied", vm = %name, command = shell_command);
        let _ = send_ws_output(
            &mut ws,
            &WsShellOutput::failure(command_denied(shell_command)),
        )
        .await;
        return;
    }
    let (cols, rows) = applied_terminal_size(cols, rows);
    info!(
        audit = "shell_start",
        vm = %name,
        cols,
        rows,
        command = shell_command
    );
    metrics()
        .shell_sessions_total
        .fetch_add(1, Ordering::Relaxed);

    // Connect to the guest agent via bounded readiness wait so an interactive
    // shell opened immediately after VM creation does not race the agent bind.
    let mut conn = match agent_connection(&core, &name, connect_timeout_secs).await {
        Ok(conn) => conn,
        Err(failure) => {
            let _ = send_ws_output(&mut ws, &WsShellOutput::failure(failure)).await;
            return;
        }
    };

    // Start the shell session inside the guest.
    if let Err(e) = conn.shell_start(command.as_deref(), cols, rows).await {
        let _ = send_ws_output(
            &mut ws,
            &WsShellOutput::failure(agent_failure("shell start failed", e)),
        )
        .await;
        return;
    }

    let _ = send_ws_output(&mut ws, &WsShellOutput::Started).await;

    debug!(%name, "shell WebSocket session started");

    // Bridge loop: relay data between WebSocket and agent shell.
    //
    // Backpressure: ws.send().await blocks when the TCP write buffer is full,
    // which prevents the select loop from reading the next agent event until
    // the client catches up. No additional buffering or flow control is needed.
    let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(30));
    ping_interval.reset(); // Don't fire immediately.

    loop {
        tokio::select! {
            ws_msg = ws.recv() => {
                match ws_msg {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<WsShellInput>(&text) {
                            Ok(WsShellInput::Data { data }) => {
                                let bytes = match husker_agent_proto::base64_decode(&data) {
                                    Ok(b) => b,
                                    Err(e) => {
                                        warn!("invalid base64 from client: {e}");
                                        continue;
                                    }
                                };
                                if let Err(e) = conn.shell_send(&bytes).await {
                                    warn!("shell_send failed: {e}");
                                    break;
                                }
                            }
                            Ok(WsShellInput::Resize { cols, rows }) => {
                                let (cols, rows) = applied_terminal_size(cols, rows);
                                if let Err(e) = conn.shell_resize(cols, rows).await {
                                    warn!("shell_resize failed: {e}");
                                    break;
                                }
                            }
                            Ok(WsShellInput::Start { .. }) => {}
                            Err(e) => {
                                warn!("invalid WS message: {e}");
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        warn!("WebSocket error: {e}");
                        break;
                    }
                }
            }
            agent_event = conn.shell_recv() => {
                match agent_event {
                    Ok(ShellEvent::Data(data)) => {
                        let encoded = husker_agent_proto::base64_encode(&data);
                        if send_ws_output(&mut ws, &WsShellOutput::Data { data: encoded }).await.is_err() {
                            break;
                        }
                    }
                    Ok(ShellEvent::Exit(code)) => {
                        info!(audit = "shell_exit", vm = %name, exit_code = code);
                        let _ = send_ws_output(&mut ws, &WsShellOutput::Exit { exit_code: code }).await;
                        break;
                    }
                    Err(e) => {
                        let _ = send_ws_output(&mut ws, &WsShellOutput::failure(map_error(CoreError::Agent(e)))).await;
                        break;
                    }
                }
            }
            _ = ping_interval.tick() => {
                if ws.send(Message::Ping(vec![].into())).await.is_err() {
                    break;
                }
            }
        }
    }

    // Send a proper WebSocket Close frame so the client doesn't hang
    // waiting for more data during its runtime shutdown.
    let _ = ws.send(Message::Close(None)).await;

    debug!(%name, "shell WebSocket session ended");
}

async fn send_ws_output(ws: &mut WebSocket, msg: &WsShellOutput) -> Result<(), axum::Error> {
    let text = serde_json::to_string(msg).expect("WsShellOutput is always serializable");
    ws.send(Message::Text(text.into())).await
}

// ── Ready Handler ────────────────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/ready",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 200, description = "Agent readiness", body = ReadyResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "VM not running", body = ErrorResponse)
    )
)]
pub(crate) async fn get_ready<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<ReadyResponse>, (StatusCode, Json<ErrorResponse>)> {
    // Refresh liveness first so a VM whose process exited on its own has its
    // state corrected in the DB. probe_ready then finds the updated state via
    // its internal lookup and returns Err(InvalidState) -> 409, causing
    // `husker wait` to fail fast rather than spin to timeout.
    core.get_vm_refreshed(&name).await.map_err(map_error)?;
    let ready = core.probe_ready(&name).await.map_err(map_error)?;
    Ok(Json(ReadyResponse { vm: name, ready }))
}

// ── Guest Info Handler ───────────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/guest-info",
    tag = "vms",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 200, description = "Guest agent network and protocol info", body = GuestInfoResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 503, description = "Agent not ready", body = ErrorResponse)
    )
)]
pub(crate) async fn get_guest_info<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<GuestInfoResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mut conn = agent_connection(&core, &name, None).await?;
    let info = conn.guest_info().await.map_err(|e| map_error(e.into()))?;
    Ok(Json(GuestInfoResponse {
        ipv4: info.ipv4,
        protocol_version: info.protocol_version,
    }))
}

// ── Logs Handler ─────────────────────────────────────────────────────

/// Maximum bytes to read from a serial log in non-follow mode.
/// Logs exceeding this size are truncated to the last 1 MiB.
const LOG_MAX_READ_BYTES: u64 = 1024 * 1024;

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/logs",
    tag = "logs",
    params(
        ("name" = String, Path, description = "VM name"),
        LogsQuery
    ),
    responses(
        (status = 200, description = "Serial console output", content_type = "text/plain"),
        (status = 404, description = "VM or log not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_logs<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Query(params): Query<LogsQuery>,
) -> Result<axum::response::Response, (StatusCode, Json<ErrorResponse>)> {
    let effective = match params.source.as_deref() {
        Some("boot") => "boot",
        Some("userdata") => "userdata",
        Some("serial") => "serial",
        Some(other) => {
            return Err((
                StatusCode::BAD_REQUEST,
                error_response(
                    "invalid_log_source",
                    format!("unknown log source '{other}' (expected serial|boot|userdata)"),
                ),
            ));
        }
        None if params.userdata => "userdata",
        None => "serial",
    };
    let (log_path, log_label) = match effective {
        "boot" => (core.boot_log_path(&name).map_err(map_error)?, "boot"),
        "userdata" => (
            core.userdata_log_path(&name).map_err(map_error)?,
            "userdata",
        ),
        _ => (core.serial_log_path(&name).map_err(map_error)?, "serial"),
    };
    // Only the live serial console is followable; boot/userdata are static files.
    let follow = params.follow && effective == "serial";

    // Error `code`s are part of the stable API contract: each source yields
    // a `{source}_log_*` prefix (e.g. `serial_log_not_found`, `boot_log_not_found`).
    let log_error = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::NotFound {
            (
                StatusCode::NOT_FOUND,
                error_response(
                    &format!("{log_label}_log_not_found"),
                    format!("no {log_label} log for VM '{name}'"),
                ),
            )
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                error_response(
                    &format!("{log_label}_log_read_failed"),
                    format!("reading {log_label} log: {e}"),
                ),
            )
        }
    };

    if follow {
        // Bounded preload: for follow mode never load more than 1 MiB.
        let (mut follower, preload, truncated) =
            husker_vmm::serial_log::SerialFollower::start(&log_path, LOG_MAX_READ_BYTES)
                .await
                .map_err(log_error)?;
        let preload = String::from_utf8_lossy(&preload);
        let mut initial_content = if truncated {
            format!("[... truncated, showing last 1 MiB ...]\n{preload}")
        } else {
            preload.into_owned()
        };
        if let Some(n) = params.tail {
            initial_content = tail_lines(&initial_content, n);
        }
        let initial = axum::body::Bytes::from(initial_content.into_bytes());

        let stream = async_stream::stream! {
            if !initial.is_empty() {
                yield Ok::<axum::body::Bytes, std::io::Error>(initial);
            }

            let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
            loop {
                interval.tick().await;
                match follower.poll(&log_path).await {
                    Ok(Some(output)) => {
                        if !output.is_empty() {
                            yield Ok(axum::body::Bytes::from(output));
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        yield Err(e);
                        break;
                    }
                }
            }
        };

        let body = axum::body::Body::from_stream(stream);
        Ok(axum::response::Response::builder()
            .header("content-type", "text/plain; charset=utf-8")
            .header("transfer-encoding", "chunked")
            .body(body)
            .expect("static response builder"))
    } else {
        let mut file = tokio::fs::File::open(&log_path).await.map_err(log_error)?;
        let (bytes, truncated) = read_log_tail(&mut file, LOG_MAX_READ_BYTES)
            .await
            .map_err(log_error)?;
        let bytes = String::from_utf8_lossy(&bytes);
        let content = if truncated {
            format!("[... truncated, showing last 1 MiB ...]\n{bytes}")
        } else {
            bytes.into_owned()
        };

        let output = if let Some(n) = params.tail {
            tail_lines(&content, n)
        } else {
            content
        };

        Ok(axum::response::Response::builder()
            .header("content-type", "text/plain; charset=utf-8")
            .body(axum::body::Body::from(output))
            .expect("static response builder"))
    }
}

/// The last `max` bytes of an open log and whether older bytes were left out.
/// The length comes from the open file rather than its path, because a serial
/// log is compacted by renaming a shorter file over it: measuring the path and
/// reading another inode would seek past the end and return nothing.
pub(crate) async fn read_log_tail(
    file: &mut tokio::fs::File,
    max: u64,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let offset = file.metadata().await?.len().saturating_sub(max);
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes).await?;
    Ok((bytes, offset > 0))
}

/// Return the last `n` lines of `content`.
pub(crate) fn tail_lines(content: &str, n: u64) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(n as usize);
    let mut result = lines[start..].join("\n");
    if content.ends_with('\n') && !result.is_empty() {
        result.push('\n');
    }
    result
}

// ── Port Forward Handlers ─────────────────────────────────────────────

#[utoipa::path(
    post,
    path = "/v1/vms/{name}/ports",
    tag = "ports",
    params(("name" = String, Path, description = "VM name")),
    request_body = AddPortForwardRequest,
    responses(
        (status = 201, description = "Port forward added", body = PortForwardResponse),
        (status = 404, description = "VM not found", body = ErrorResponse),
        (status = 409, description = "Port already forwarded", body = ErrorResponse)
    )
)]
pub(crate) async fn add_port_forward_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
    Json(req): Json<AddPortForwardRequest>,
) -> Result<(StatusCode, Json<PortForwardResponse>), (StatusCode, Json<ErrorResponse>)> {
    let bind_addr = match req.bind_addr.as_deref() {
        Some(s) => Some(s.parse::<std::net::IpAddr>().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                error_response("invalid_argument", format!("invalid bind address: {s}")),
            )
        })?),
        None => None,
    };
    let rec = core
        .add_port_forward(&name, req.host_port, req.guest_port, bind_addr)
        .await
        .map_err(map_error)?;
    Ok((
        StatusCode::CREATED,
        Json(PortForwardResponse {
            host_port: rec.host_port,
            guest_port: rec.guest_port,
            protocol: rec.protocol,
            bind_addr: rec.bind_addr,
            created_at: husker_core::format_timestamp(rec.created_at),
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/v1/vms/{name}/ports",
    tag = "ports",
    params(("name" = String, Path, description = "VM name")),
    responses(
        (status = 200, description = "List of port forwards", body = Vec<PortForwardResponse>),
        (status = 404, description = "VM not found", body = ErrorResponse)
    )
)]
pub(crate) async fn list_port_forwards_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<Vec<PortForwardResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let forwards = core.list_port_forwards(&name).map_err(map_error)?;
    Ok(Json(
        forwards
            .into_iter()
            .map(|pf| PortForwardResponse {
                host_port: pf.host_port,
                guest_port: pf.guest_port,
                protocol: pf.protocol,
                bind_addr: pf.bind_addr,
                created_at: husker_core::format_timestamp(pf.created_at),
            })
            .collect(),
    ))
}

#[utoipa::path(
    delete,
    path = "/v1/vms/{name}/ports/{host_port}",
    tag = "ports",
    params(
        ("name" = String, Path, description = "VM name"),
        ("host_port" = u16, Path, description = "Host port to remove")
    ),
    responses(
        (status = 204, description = "Port forward removed"),
        (status = 404, description = "VM not found", body = ErrorResponse)
    )
)]
pub(crate) async fn remove_port_forward_handler<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path((name, host_port)): Path<(String, u16)>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    core.remove_port_forward(&name, host_port)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Error Mapping ─────────────────────────────────────────────────────

// ── Pool handlers ─────────────────────────────────────────────────────

fn authorize_pool_readiness(
    check: Option<&husker_core::PoolReadiness>,
    policy: &ApiPolicy,
) -> Result<(), BoxedHandlerError> {
    if let Some(check) = check {
        check
            .validate()
            .map_err(|e| Box::new(map_error(CoreError::InvalidArgument(e.into()))))?;
        if !exec_command_allowed(&check.argv[0], policy) {
            return Err(Box::new(command_denied(&check.argv[0])));
        }
        if u64::from(check.timeout_secs) > policy.exec_timeout_max_secs.max(1) {
            return Err(Box::new(map_error(CoreError::InvalidArgument(
                "readiness timeout exceeds the daemon exec limit".into(),
            ))));
        }
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/v1/pools",
    tag = "pools",
    responses(
        (status = 200, description = "List of hot pools", body = Vec<PoolResponse>),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_pools<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Result<Json<Vec<PoolResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let pools = core.list_pools().map_err(map_error)?;
    Ok(Json(pools.into_iter().map(pool_to_response).collect()))
}

#[utoipa::path(
    post,
    path = "/v1/pools",
    tag = "pools",
    request_body = CreatePoolRequest,
    responses(
        (status = 201, description = "Pool created", body = PoolResponse),
        (status = 409, description = "Pool already exists", body = ErrorResponse),
        (status = 403, description = "Readiness command denied", body = ErrorResponse),
        (status = 429, description = "VM capacity reached", body = ErrorResponse),
        (status = 503, description = "Workload readiness deadline elapsed", body = ErrorResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn create_pool<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Json(req): Json<CreatePoolRequest>,
) -> Result<(StatusCode, Json<PoolResponse>), (StatusCode, Json<ErrorResponse>)> {
    authorize_pool_readiness(req.readiness.as_ref(), &policy).map_err(|e| *e)?;
    let pool = core.create_pool(req).await.map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(pool_to_response(pool))))
}

#[utoipa::path(
    get,
    path = "/v1/pools/{name}",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    responses(
        (status = 200, description = "Pool details", body = PoolResponse),
        (status = 404, description = "Pool not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_pool<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<PoolResponse>, (StatusCode, Json<ErrorResponse>)> {
    let pool = core.get_pool(&name).map_err(map_error)?;
    Ok(Json(pool_to_response(pool)))
}

#[utoipa::path(
    delete,
    path = "/v1/pools/{name}",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    responses(
        (status = 200, description = "Pool deleted", body = PoolDeleteResponse),
        (status = 404, description = "Pool not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_pool<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Result<Json<PoolDeleteResponse>, (StatusCode, Json<ErrorResponse>)> {
    core.delete_pool(&name).await.map_err(map_error)?;
    Ok(Json(PoolDeleteResponse { name }))
}

#[utoipa::path(
    post,
    path = "/v1/pools/{name}/checkout-restricted",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    request_body = RestrictedCheckoutPoolRequest,
    responses(
        (status = 201, description = "Fresh VM forked from the pool", body = VmResponse),
        (status = 403, description = "Readiness command denied", body = ErrorResponse),
        (status = 409, description = "Pool template changed", body = ErrorResponse),
        (status = 429, description = "VM capacity reached", body = ErrorResponse),
        (status = 503, description = "Workload readiness deadline elapsed", body = ErrorResponse),
        (status = 404, description = "Pool not found", body = ErrorResponse)
    )
)]
/// A checkout with restrictions. See `fork_vm_restricted` for route selection.
pub(crate) async fn checkout_pool_restricted<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Json(req): Json<RestrictedCheckoutPoolRequest>,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    let options = husker_core::ForkOptions {
        expires_after_secs: req.expires_after_secs,
        owner: req.owner,
        network: req.network,
        egress: req.egress,
    };
    checkout_with_options(
        &core,
        &policy,
        &name,
        req.vm_name.as_deref(),
        req.expected_template_vm_id,
        options,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/v1/pools/{name}/checkout",
    tag = "pools",
    params(("name" = String, Path, description = "Pool name")),
    request_body = CheckoutPoolRequest,
    responses(
        (status = 201, description = "Fresh VM forked from the pool", body = VmResponse),
        (status = 403, description = "Readiness command denied", body = ErrorResponse),
        (status = 429, description = "VM capacity reached", body = ErrorResponse),
        (status = 503, description = "Workload readiness deadline elapsed", body = ErrorResponse),
        (status = 404, description = "Pool not found", body = ErrorResponse)
    )
)]
pub(crate) async fn checkout_pool<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    State(policy): State<Arc<ApiPolicy>>,
    Path(name): Path<String>,
    Json(req): Json<CheckoutPoolRequest>,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    checkout_with_options(
        &core,
        &policy,
        &name,
        req.vm_name.as_deref(),
        None,
        husker_core::ForkOptions::default(),
    )
    .await
}

async fn checkout_with_options<B: VmmBackend + 'static>(
    core: &SharedCore<B>,
    policy: &Arc<ApiPolicy>,
    pool_name: &str,
    vm_name: Option<&str>,
    expected_template: Option<uuid::Uuid>,
    options: husker_core::ForkOptions,
) -> Result<(StatusCode, Json<VmResponse>), (StatusCode, Json<ErrorResponse>)> {
    let pool = core.get_pool(pool_name).map_err(map_error)?;
    if let Some(template) = expected_template
        && template != pool.template_vm_id
    {
        return Err(map_error(CoreError::PoolTemplateUnavailable {
            pool: pool_name.into(),
            template,
        }));
    }
    authorize_pool_readiness(pool.readiness.as_ref(), policy).map_err(|e| *e)?;
    let vm = core
        .checkout_pool_record(pool, vm_name, options)
        .await
        .map_err(map_error)?;
    let expiration = core.get_vm_expiration(vm.id).map_err(map_error)?;
    Ok((
        StatusCode::CREATED,
        Json(record_to_response(vm, expiration)),
    ))
}

fn pool_to_response(r: PoolRecord) -> PoolResponse {
    PoolResponse {
        readiness: r.readiness,
        id: r.id.to_string(),
        name: r.name,
        template_vm_id: r.template_vm_id.to_string(),
        rootfs_path: r.rootfs_path,
        kernel_path: r.kernel_path,
        initrd_path: r.initrd_path,
        vcpu_count: r.vcpu_count,
        mem_size_mib: r.mem_size_mib,
        created_at: husker_core::format_timestamp(r.created_at),
        updated_at: husker_core::format_timestamp(r.updated_at),
    }
}

fn host_group_to_response(r: HostGroupRecord) -> HostGroupResponse {
    HostGroupResponse {
        id: r.id.to_string(),
        name: r.name,
        description: r.description,
        created_at: husker_core::format_timestamp(r.created_at),
        updated_at: husker_core::format_timestamp(r.updated_at),
    }
}

fn outcome_to_response(o: husker_core::ReconcileOutcome) -> ReconcileOutcomeResponse {
    ReconcileOutcomeResponse {
        created: o.created,
        destroyed: o.destroyed,
        failed: o
            .failed
            .into_iter()
            .map(|(instance, error)| ReconcileFailure { instance, error })
            .collect(),
    }
}

/// Render a service with its running instance count. A count the state store
/// cannot answer is an error, never zero: an orchestrator reading
/// `current_instances == 0` would scale up a service whose instances are all
/// still running.
fn service_record_to_response(r: ServiceRecord, current_instances: u32) -> ServiceResponse {
    ServiceResponse {
        id: r.id.to_string(),
        name: r.name,
        host_group_id: r.host_group_id.map(|id| id.to_string()),
        desired_instances: r.desired_instances,
        current_instances,
        image: r.image,
        rootfs_path: r.rootfs_path,
        kernel_path: r.kernel_path,
        created_at: husker_core::format_timestamp(r.created_at),
        updated_at: husker_core::format_timestamp(r.updated_at),
        cloud_image: r.cloud_image,
        disk_size: r.disk_size,
        balloon: r.balloon,
        volume: r.volume,
    }
}

fn service_to_response<B: VmmBackend + 'static>(
    core: &SharedCore<B>,
    r: ServiceRecord,
) -> Result<ServiceResponse, CoreError> {
    let current_instances = core
        .list_vms_for_service(r.id)?
        .iter()
        .filter(|v| v.state == VmLifecycleState::Running)
        .count() as u32;
    Ok(service_record_to_response(r, current_instances))
}

pub(crate) fn image_to_response(r: ImageRecord) -> ImageResponse {
    ImageResponse {
        id: r.id.to_string(),
        name: r.name,
        source_path: r.source_path,
        file_path: r.file_path,
        format: r.format,
        kind: r.kind,
        boot_init: r.boot_init,
        content_digest: r.content_digest,
        parent_image: r.parent_image,
        size_bytes: r.size_bytes,
        created_at: husker_core::format_timestamp(r.created_at),
    }
}

fn export_result_to_response(r: ExportImageResult) -> ExportImageResponse {
    ExportImageResponse {
        name: r.name,
        destination_path: r.destination_path.to_string_lossy().into_owned(),
        size_bytes: r.size_bytes,
    }
}

fn secret_to_response(r: SecretMetadata) -> SecretResponse {
    SecretResponse {
        id: r.id.to_string(),
        name: r.name,
        created_at: husker_core::format_timestamp(r.created_at),
        updated_at: husker_core::format_timestamp(r.updated_at),
    }
}

fn snapshot_to_response(r: SnapshotRecord) -> SnapshotResponse {
    SnapshotResponse {
        id: r.id.to_string(),
        name: r.name,
        source_vm_name: r.source_vm_name,
        file_path: r.file_path,
        created_at: husker_core::format_timestamp(r.created_at),
    }
}

pub(crate) fn record_to_response(
    r: VmRecord,
    expiration: Option<VmExpirationRecord>,
) -> VmResponse {
    VmResponse {
        id: r.id.to_string(),
        name: r.name,
        state: r.state.to_string(),
        pid: r.pid,
        vcpu_count: r.vcpu_count,
        mem_size_mib: r.mem_size_mib,
        vsock_cid: r.vsock_cid,
        host_ip: r.host_ip,
        guest_ip: r.guest_ip,
        created_at: husker_core::format_timestamp(r.created_at),
        updated_at: husker_core::format_timestamp(r.updated_at),
        userdata_status: r.userdata_status,
        vmm: r.vmm.to_string(),
        boot_mode: r.boot_mode,
        rootfs_path: r.rootfs_path,
        kernel_path: r.kernel_path,
        volume: r.volume,
        network: r.network.to_string(),
        idle_timeout_secs: r.idle_timeout_secs,
        suspend_ttl_secs: r.suspend_ttl_secs,
        // Only surface auto_resume for VMs that opted into the policy, so the payload
        // stays tidy for the common (no-policy) case.
        auto_resume: r.idle_timeout_secs.is_some().then_some(r.auto_resume),
        suspended_at: r.suspended_at.map(husker_core::format_timestamp),
        expires_at: expiration
            .as_ref()
            .map(|value| husker_core::format_timestamp(value.expires_at)),
        owner: expiration.and_then(|value| value.owner),
    }
}

fn volume_to_response(r: VolumeRecord) -> VolumeResponse {
    VolumeResponse {
        id: r.id.to_string(),
        name: r.name,
        file_path: r.file_path,
        size_bytes: r.size_bytes,
        created_at: husker_core::format_timestamp(r.created_at),
    }
}

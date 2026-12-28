//! Request/response DTOs for the husker HTTP API.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use husker_core::{BootKind, DaemonProfile, EgressRuleRequest, ImageKind, UserdataStatus};

use crate::errors::Failure;
use crate::extract::Json;

/// API request for VM creation.
///
/// The flattened fields preserve the original `CreateVmRequest` JSON shape.
/// Supplying `expires_after_secs` turns the VM into a hard-expiring ephemeral
/// guest; `owner` is an informational correlation key for operators.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateVmApiRequest {
    #[serde(flatten)]
    pub vm: husker_core::CreateVmRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_after_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

// ── Response Types ────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct VmResponse {
    pub id: String,
    pub name: String,
    pub state: String,
    pub pid: Option<u32>,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub vsock_cid: u32,
    pub host_ip: Option<String>,
    pub guest_ip: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userdata_status: Option<UserdataStatus>,
    pub vmm: String,
    pub boot_mode: BootKind,
    /// Source rootfs (direct boot) or cloud image (UEFI boot) this VM was
    /// created from. Empty when unknown.
    pub rootfs_path: String,
    /// Kernel the VM boots (direct-kernel boot only; empty for UEFI boot).
    pub kernel_path: String,
    /// Name of the persistent volume attached to this VM, or None.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Network mode for this VM: "nat", "bridged", or "none".
    pub network: String,
    /// Idle window in seconds before this VM is suspended, if the idle policy is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    /// Seconds a suspended VM may sit idle before it is reaped. None/0 = never reap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspend_ttl_secs: Option<u64>,
    /// Whether the VM auto-resumes on activity/connect while suspended. Only present
    /// when the idle policy is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_resume: Option<bool>,
    /// Timestamp the VM was suspended at, if currently suspended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<String>,
    /// Hard-lifetime deadline for an ephemeral VM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Informational owner/correlation key attached to the hard lifetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct HostGroupResponse {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceResponse {
    pub id: String,
    pub name: String,
    pub host_group_id: Option<String>,
    pub desired_instances: u32,
    pub current_instances: u32,
    pub image: Option<String>,
    pub rootfs_path: String,
    pub kernel_path: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_size: Option<u64>,
    pub balloon: bool,
    /// Name of the persistent volume attached to instances of this service, or None.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceInstance {
    pub name: String,
    pub ordinal: u32,
    pub state: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceDetailResponse {
    #[serde(flatten)]
    pub service: ServiceResponse,
    pub instances: Vec<ServiceInstance>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReconcileFailure {
    pub instance: String,
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReconcileOutcomeResponse {
    pub created: Vec<String>,
    pub destroyed: Vec<String>,
    pub failed: Vec<ReconcileFailure>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceMutationResponse {
    pub service: ServiceResponse,
    pub outcome: ReconcileOutcomeResponse,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ServiceDeleteResponse {
    pub name: String,
    pub outcome: ReconcileOutcomeResponse,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PoolResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness: Option<husker_core::PoolReadiness>,
    pub id: String,
    pub name: String,
    pub template_vm_id: String,
    pub rootfs_path: String,
    pub kernel_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_size_mib: Option<u32>,
    pub created_at: String,
    pub updated_at: String,
}

/// Body for `POST /v1/pools/{name}/checkout`: the schema every daemon
/// understands.
///
/// Unknown fields are rejected. A field a daemon of an earlier release would
/// silently drop belongs on [`RestrictedCheckoutPoolRequest`], served from a
/// route such a daemon does not have.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckoutPoolRequest {
    /// Name for the checked-out VM. Generated from the pool name if omitted.
    #[serde(default)]
    pub vm_name: Option<String>,
}

/// Body for `POST /v1/pools/{name}/checkout-restricted`: a checkout that
/// carries a restriction such as a template identity, lifetime or network mode.
///
/// Only a daemon that enforces these fields has the route, so a client
/// talking to an older daemon is refused before anything is created instead of
/// receiving a VM without the bound it asked for. Unknown fields are rejected.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestrictedCheckoutPoolRequest {
    /// Refuse checkout if the named pool no longer has the inspected template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_template_vm_id: Option<uuid::Uuid>,
    /// Name for the checked-out VM. Generated from the pool name if omitted.
    #[serde(default)]
    pub vm_name: Option<String>,
    /// Hard lifetime in seconds. The VM is destroyed at the deadline even if
    /// busy, exactly like `expires_after_secs` on VM creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_after_secs: Option<u64>,
    /// Informational correlation key stored with the expiration; requires
    /// `expires_after_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Network mode of the fork: `nat` (default; inherits the source's egress
    /// policy), `filtered` (requires `egress`) or `none`. A `none` fork keeps
    /// its NIC but it is never connected to any network. `bridged` is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Destinations a `filtered` fork may contact, enforced before the guest
    /// runs. Rejected unless `network` is `filtered`, and for a source that
    /// already carries an egress policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<EgressRuleRequest>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PoolDeleteResponse {
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SnapshotResponse {
    pub id: String,
    pub name: String,
    pub source_vm_name: String,
    pub file_path: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImageResponse {
    pub id: String,
    pub name: String,
    pub source_path: String,
    pub file_path: String,
    pub format: String,
    /// Image kind: "rootfs" (direct-kernel boot) or "cloud-image" (UEFI/OVMF boot).
    pub kind: ImageKind,
    /// PID 1 override inherited by derived direct-kernel images.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_init: Option<String>,
    /// Digest of the complete catalog artifact, including sparse regions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    /// Catalog image from which this image was prepared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_image: Option<String>,
    pub size_bytes: u64,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ExportImageResponse {
    pub name: String,
    pub destination_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct VolumeResponse {
    pub id: String,
    pub name: String,
    pub file_path: String,
    pub size_bytes: u64,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateVolumeApiRequest {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SecretResponse {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevealedSecretResponse {
    pub name: String,
    pub value: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ScaleServiceRequest {
    pub desired_instances: u32,
}

/// Body for `PUT /v1/vms/{name}/balloon`.
///
/// `amount_mib` is the balloon target: memory reclaimed FROM the guest, not
/// the remaining guest size. Requires the VM to have been created with
/// `balloon: true`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct BalloonRequest {
    pub amount_mib: u32,
}

/// Body for `POST /v1/vms/{name}/fork`: the schema every daemon understands.
/// `fork_name` is the new VM's name.
///
/// Unknown fields are rejected. A field a daemon of an earlier release would
/// silently drop belongs on [`RestrictedForkRequest`], served from a route such
/// a daemon does not have.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ForkRequest {
    pub fork_name: String,
}

/// Body for `POST /v1/vms/{name}/fork-restricted`: a fork that carries a
/// restriction (a lifetime, an owner, a network mode or egress rules).
///
/// Only a daemon that enforces these fields has the route, so a client
/// talking to an older daemon is refused before anything is created instead of
/// receiving a VM without the bound it asked for. Unknown fields are rejected.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestrictedForkRequest {
    pub fork_name: String,
    /// Hard lifetime in seconds, exactly like `expires_after_secs` on VM creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_after_secs: Option<u64>,
    /// Informational correlation key stored with the expiration; requires
    /// `expires_after_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Network mode of the fork: `nat` (default; inherits the source's egress
    /// policy), `filtered` (requires `egress`) or `none`. A `none` fork keeps
    /// its NIC but it is never connected to any network. `bridged` is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Destinations a `filtered` fork may contact, enforced before the guest
    /// runs. Rejected unless `network` is `filtered`, and for a source that
    /// already carries an egress policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<EgressRuleRequest>,
}

/// Body for `POST /v1/images/import-oci`: pull an OCI image and register it.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ImportOciRequest {
    /// Catalog name for the resulting image.
    pub name: String,
    /// OCI/Docker reference, e.g. `alpine:3.20` or `ghcr.io/o/i:tag`.
    pub reference: String,
}

// ── Exec Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExecRequest {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub working_dir: Option<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Secrets to inject as environment variables, mapping an env-var name to the
    /// name of a stored secret. The daemon resolves each to its plaintext (it
    /// holds the key) and adds it to `env`, so the value never crosses the client,
    /// process table, or shell history. A secret overrides `env` on a key clash.
    #[serde(default)]
    pub secret_env: HashMap<String, String>,
    /// Seconds to wait for the guest agent to become reachable. Defaults to
    /// `DEFAULT_EXEC_CONNECT_TIMEOUT_SECS` (or the extended cloud-image timeout
    /// for EFI/UEFI VMs, which boot slower) and is clamped to a sane range.
    pub connect_timeout_secs: Option<u64>,
    /// Maximum seconds the command may run. Defaults to the daemon's
    /// `exec_timeout_secs` and is clamped to `exec_timeout_max_secs`.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ExecResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Initial message sent over the streamed-exec WebSocket.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsExecInput {
    Start {
        request: ExecRequest,
    },
    /// Binary frames carry stdin. An empty frame signals EOF. Older daemons
    /// reject this start variant before submitting the command.
    StartWithStdin {
        request: ExecRequest,
    },
}

/// Binary-safe events returned by the streamed-exec WebSocket.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsExecOutput {
    /// After StartWithStdin, Started and each StdinReady grant one binary frame.
    StdinReady,
    Started {
        /// Whether command output will arrive incrementally. `None` preserves
        /// compatibility with daemons that emitted the original fieldless
        /// `started` event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        streaming: Option<bool>,
        /// Guest protocol reported during capability negotiation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guest_protocol_version: Option<u32>,
    },
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exit {
        exit_code: i32,
    },
    /// The session failed. `kind`, `hint` and `status` mirror the REST error
    /// envelope for the same failure: `status` is the HTTP status the REST
    /// routes answer with, so a client applies one status mapping to both
    /// transports. They are absent only in frames from daemons older than
    /// this contract.
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
    },
}

impl WsExecOutput {
    /// The in-band form of a failure a REST route would answer with directly.
    pub(crate) fn failure((status, Json(error)): Failure) -> Self {
        Self::Error {
            kind: Some(error.kind),
            message: error.message,
            hint: error.hint,
            status: Some(status.as_u16()),
        }
    }
}

// ── File Types ────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReadFileRequest {
    pub path: String,
    /// Byte offset to begin reading at. A client pulling a file larger than
    /// the `max_file_read_bytes` policy allows in one response requests
    /// successive ranges instead of asking for the whole file and being
    /// refused. Defaults to 0 so a request built before this field existed
    /// still decodes and reads from the start.
    #[serde(default)]
    pub offset: u64,
    /// Maximum bytes to return starting at `offset`. Omit to read as much as
    /// the guest agent's own ceiling allows.
    #[serde(default)]
    pub len: Option<u64>,
    /// Seconds to wait for the guest agent to become reachable, with the same
    /// boot-mode default and range as `ExecRequest.connect_timeout_secs`.
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReadFileResponse {
    pub data: String,
    /// Bytes carried by this response, which for a ranged request is the
    /// requested slice rather than the whole file.
    pub size: u64,
    /// Size of the entire file on the guest. A client chunking a large read
    /// compares it against the bytes received so far to know when it is done.
    ///
    /// Null from a guest agent too old to serve a byte range, which means
    /// unknown rather than empty, and also says the range was not applied:
    /// such an agent returns the whole file (or fails), so `data` is the
    /// complete file and may exceed the requested `len`. A request with a
    /// non-zero `offset` fails with 501 against that agent rather than
    /// returning bytes from the wrong part of the file.
    pub total_size: Option<u64>,
    /// The file's modification time in nanoseconds since the Unix epoch. A
    /// client chunking a large read compares it across responses to notice a
    /// file replaced mid-transfer by contents of the same length, which
    /// comparing `total_size` alone cannot see. Null when the guest agent or
    /// its filesystem does not report one: unknown, not "unchanged".
    pub modified_nanos: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WriteFileRequest {
    pub path: String,
    /// Base64-encoded file data.
    pub data: String,
    pub mode: Option<u32>,
    /// Open the destination for append instead of truncating it. Used by a
    /// client sending a large file as a sequence of chunks: the first chunk
    /// omits this (or sets it false) to truncate, later chunks set it true
    /// to append. Defaults to false so a request built before this field
    /// existed still decodes and keeps today's truncate-and-write behavior.
    #[serde(default)]
    pub append: bool,
    /// Seconds to wait for the guest agent to become reachable, with the same
    /// boot-mode default and range as `ExecRequest.connect_timeout_secs`.
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WriteFileResponse {
    pub bytes_written: u64,
}

// ── Port Forward Types ────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AddPortForwardRequest {
    pub host_port: u16,
    pub guest_port: u16,
    /// Host address to bind (macOS userspace proxy). Defaults to 127.0.0.1.
    #[serde(default)]
    pub bind_addr: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PortForwardResponse {
    pub host_port: u16,
    pub guest_port: u16,
    pub protocol: String,
    /// Effective host bind address. `None` on Linux (all interfaces).
    pub bind_addr: Option<String>,
    pub created_at: String,
}

// ── WebSocket Shell Types ─────────────────────────────────────────────

/// Messages sent by the client to the server over the shell WebSocket.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsShellInput {
    Start {
        command: Option<String>,
        /// Terminal columns. Absent or zero means the client does not know,
        /// and the guest PTY gets 80.
        #[serde(default = "default_cols")]
        cols: u16,
        /// Terminal rows. Absent or zero means the client does not know, and
        /// the guest PTY gets 24.
        #[serde(default = "default_rows")]
        rows: u16,
        /// Seconds to wait for the guest agent to become reachable, with the
        /// same boot-mode default and range as `ExecRequest.connect_timeout_secs`.
        #[serde(default)]
        connect_timeout_secs: Option<u64>,
    },
    Data {
        data: String,
    },
    /// A new terminal size; a zero axis means unknown and keeps the default
    /// for that axis, as on `Start`.
    Resize {
        cols: u16,
        rows: u16,
    },
}

fn default_cols() -> u16 {
    80
}
fn default_rows() -> u16 {
    24
}

/// The terminal size the guest PTY gets. A client that cannot learn its
/// terminal's size reports an axis as zero (a pty with no terminal behind it,
/// as `ssh -tt` from a pipe or `script` allocates, answers `TIOCGWINSZ` with
/// zeros), and a zero-sized PTY leaves every full-screen program in the guest
/// without a width to work with, so each unknown axis takes the default an
/// absent size gets.
pub fn applied_terminal_size(cols: u16, rows: u16) -> (u16, u16) {
    let cols = if cols == 0 { default_cols() } else { cols };
    let rows = if rows == 0 { default_rows() } else { rows };
    (cols, rows)
}

// ── Ready Types ──────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReadyResponse {
    pub vm: String,
    pub ready: bool,
}

/// Guest network and protocol information, used by a client to preflight
/// whether the connected agent supports a feature (e.g. append-mode writes)
/// before relying on it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct GuestInfoResponse {
    pub ipv4: Vec<String>,
    pub protocol_version: u32,
}

/// Named VM presets configured in the daemon and served to clients.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProfilesResponse {
    pub profiles: HashMap<String, DaemonProfile>,
}

// ── List Types ───────────────────────────────────────────────────────

/// Response header carrying the fleet size on `GET /v1/vms`, so a paged
/// response still tells the consumer how many VMs there are in total.
pub const X_TOTAL_COUNT: &str = "x-total-count";

/// Offset pagination for `GET /v1/vms`. Both fields are optional so a request
/// without them returns the whole fleet.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListVmsQuery {
    /// Maximum number of VMs to return; omitted returns every VM after `offset`.
    pub limit: Option<usize>,
    /// Number of VMs to skip, in creation order.
    #[serde(default)]
    pub offset: usize,
}

/// `DELETE /v1/vms/{name}` takes no query. Any query string is refused, so a
/// client that appends `?id=` expecting a guarded delete is told no instead of
/// getting an unguarded one; the guarded delete is
/// `DELETE /v1/vms/{name}/generation/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestroyVmQuery {}

// ── Logs Types ───────────────────────────────────────────────────────

/// Query parameters of `GET /v1/vms/{name}/logs`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LogsQuery {
    /// Stream the log as it grows instead of returning a snapshot.
    #[serde(default)]
    pub follow: bool,
    /// Return only the last N lines.
    pub tail: Option<u64>,
    /// Serve the captured userdata script output instead of the serial console.
    #[serde(default)]
    pub userdata: bool,
    /// Log source: "serial" (default), "boot", or "userdata". Takes precedence
    /// over `userdata` when set.
    #[param(example = "serial")]
    pub source: Option<String>,
}

/// Messages sent by the server to the client over the shell WebSocket.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsShellOutput {
    Started,
    Data {
        data: String,
    },
    Exit {
        exit_code: i32,
    },
    /// The session failed. The fields mirror the REST error envelope exactly
    /// as in [`WsExecOutput::Error`].
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
    },
}

impl WsShellOutput {
    /// The in-band form of a failure a REST route would answer with directly.
    pub(crate) fn failure((status, Json(error)): Failure) -> Self {
        Self::Error {
            kind: Some(error.kind),
            message: error.message,
            hint: error.hint,
            status: Some(status.as_u16()),
        }
    }
}

/// How `POST /v1/vms/{name}/resume` brought the VM back.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ResumeResponse {
    /// `already_running` (no-op), `unpaused`, `restored` (suspended VM restored
    /// with its memory and processes) or `cold_booted` (the saved state could
    /// not be loaded, so the VM booted from its disk and its memory and
    /// running processes were lost).
    pub outcome: String,
    /// Present for `cold_booted`: why the saved state could not be restored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    /// Fleet counts, or `null` when the state store could not be read; then
    /// `checks.state_db` is `"degraded"` and so is `status`.
    pub vms: Option<VmCounts>,
    pub checks: HashMap<String, String>,
    pub uptime_seconds: u64,
    /// Capability-defining backend kind: `"firecracker"`, `"qemu"`, or
    /// `"apple_vz"`. Lets clients pre-flight backend-specific operations.
    pub backend: String,
    /// What this daemon's backend and build can actually do.
    pub capabilities: DaemonCapabilities,
    /// The guest agent this daemon injects into VMs, or `null` when the
    /// binary embeds none (a guest then has to bring its own).
    pub agent: Option<EmbeddedAgent>,
}

/// The guest agent embedded in the daemon binary.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmbeddedAgent {
    /// Hex sha256 of the agent binary, comparable with `sha256sum` of a
    /// guest's `/usr/local/bin/husker-agent`.
    pub sha256: String,
    /// The agent protocol version this daemon speaks.
    pub protocol: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VmCounts {
    pub total: u64,
    pub running: u64,
}

// ── Worker boot-bundle image store types ──────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
pub struct ImageEnsureRequest {
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_policy: Option<String>,
    #[serde(default)]
    pub retry: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImageEnsureResponse {
    pub state: String,
    pub image: husker_core::StoredImageRecord,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImageErrorEnvelope {
    pub error: husker_core::ImageErrorBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<husker_core::StoredImageRecord>,
}

/// `POST /v1/vms` answers 409 with the legacy `ErrorResponse` for a duplicate
/// VM name or with the application image envelope for `image_not_present`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum CreateVmConflictEnvelope {
    Legacy(crate::errors::ErrorResponse),
    Image(Box<ImageErrorEnvelope>),
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImageInventoryResponse {
    pub images: Vec<husker_core::StoredImageRecord>,
    pub next_cursor: Option<String>,
    pub total: usize,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ImageListQuery {
    /// Exclusive digest cursor returned by the previous full page.
    pub cursor: Option<String>,
    /// Per-page cap, 1..=1000 (default 1000; larger values clamp to 1000).
    pub limit: Option<u32>,
}

fn image_prune_default_dry_run() -> bool {
    true
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ImagePruneRequest {
    #[serde(default)]
    pub keep: Vec<String>,
    #[serde(default)]
    pub min_age_secs: u64,
    #[serde(default = "image_prune_default_dry_run")]
    pub dry_run: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImagePoliciesResponse {
    pub policies: Vec<String>,
}

/// The set of optional operations a daemon supports, derived from its backend
/// kind and compile-time build features. Clients use this to fail fast with an
/// actionable message instead of attempting an operation the daemon can't run.
#[derive(Debug, Serialize, ToSchema)]
pub struct DaemonCapabilities {
    /// `husker fork` (fork a suspended VM). Firecracker only.
    pub fork: bool,
    /// `husker suspend` (full-state snapshot to disk). Firecracker and Apple
    /// VZ. On Apple VZ each VM is checked individually: shapes the framework
    /// cannot save (host mounts, volumes, EFI and macOS guests) are refused
    /// with the reason when suspended.
    pub snapshot: bool,
    /// `husker image import-oci` (import OCI/Docker images). Linux builds only.
    pub oci_import: bool,
    /// `husker port-forward`. nftables host->guest mapping on Linux; a userspace
    /// TCP proxy on macOS.
    pub port_forward: bool,
    /// `--net bridged` (attach VMs to the LAN bridge). linux-net builds only.
    pub bridged_net: bool,
    /// The `-restricted` fork and checkout routes, which carry `network`,
    /// `egress`, `expires_after_secs` and `owner` (`husker fork --net none`).
    /// A daemon without them would ignore those fields on the plain routes, so
    /// clients send them only to the restricted routes.
    pub fork_network: bool,
    /// Version of the digest-pinned worker image contract: `1` when the
    /// `/v1/images`, `/v1/images/ensure`, `/v1/images/prune`,
    /// `/v1/images/{digest}` and `/v1/image-policies` endpoints are present.
    pub images: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum LegacyWsExecOutput {
        Started,
    }

    #[test]
    fn exec_started_event_is_backward_compatible_in_both_directions() {
        let from_legacy: WsExecOutput = serde_json::from_str(r#"{"type":"started"}"#).unwrap();
        assert!(matches!(
            from_legacy,
            WsExecOutput::Started {
                streaming: None,
                guest_protocol_version: None,
            }
        ));

        let current = serde_json::to_string(&WsExecOutput::Started {
            streaming: Some(false),
            guest_protocol_version: Some(3),
        })
        .unwrap();
        let legacy: LegacyWsExecOutput = serde_json::from_str(&current).unwrap();
        assert!(matches!(legacy, LegacyWsExecOutput::Started));
    }

    #[test]
    fn restricted_fork_and_checkout_requests_carry_a_lifetime_and_owner() {
        let fork: RestrictedForkRequest =
            serde_json::from_str(r#"{"fork_name":"f","expires_after_secs":30,"owner":"agent"}"#)
                .unwrap();
        assert_eq!(fork.expires_after_secs, Some(30));
        assert_eq!(fork.owner.as_deref(), Some("agent"));

        let checkout: RestrictedCheckoutPoolRequest =
            serde_json::from_str(r#"{"expires_after_secs":30,"owner":"agent"}"#).unwrap();
        assert_eq!(checkout.expires_after_secs, Some(30));
        assert_eq!(checkout.owner.as_deref(), Some("agent"));
    }

    #[test]
    fn the_plain_fork_and_checkout_requests_keep_their_original_fields() {
        // A daemon of an earlier release drops a lifetime, an owner, a network
        // and egress rules from these two bodies. A client that sent them
        // would get a VM without the restriction, so the plain routes refuse
        // them and the restricted routes carry them.
        for field in [
            r#""expires_after_secs":30"#,
            r#""owner":"agent""#,
            r#""network":"none""#,
            r#""egress":[]"#,
        ] {
            assert!(
                serde_json::from_str::<ForkRequest>(&format!(r#"{{"fork_name":"f",{field}}}"#))
                    .is_err(),
                "ForkRequest accepted {field}"
            );
            assert!(
                serde_json::from_str::<CheckoutPoolRequest>(&format!("{{{field}}}")).is_err(),
                "CheckoutPoolRequest accepted {field}"
            );
        }
        assert!(serde_json::from_str::<ForkRequest>(r#"{"fork_name":"f"}"#).is_ok());
        assert!(serde_json::from_str::<CheckoutPoolRequest>(r#"{"vm_name":"v"}"#).is_ok());
    }

    #[test]
    fn restricted_requests_reject_fields_they_do_not_know() {
        // A silently dropped lifetime or restriction would hand out an
        // unbounded VM, so a misspelled or unsupported field is an error.
        assert!(
            serde_json::from_str::<RestrictedForkRequest>(r#"{"fork_name":"f","expires_in":30}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<RestrictedCheckoutPoolRequest>(r#"{"ttl":30}"#).is_err());
    }

    #[test]
    fn restricted_requests_accept_a_network_and_egress_rules() {
        let body = r#"{"network":"filtered","egress":[{"host":"203.0.113.7","port":443}]}"#;
        let checkout: RestrictedCheckoutPoolRequest = serde_json::from_str(body).unwrap();
        assert_eq!(checkout.network.as_deref(), Some("filtered"));
        assert_eq!(checkout.egress.len(), 1);
        let fork: RestrictedForkRequest =
            serde_json::from_str(r#"{"fork_name":"f","network":"none"}"#).unwrap();
        assert_eq!(fork.network.as_deref(), Some("none"));
        assert!(fork.egress.is_empty());
    }

    #[test]
    fn a_misspelled_egress_rule_field_is_rejected() {
        // `prot` would otherwise be dropped and the rule silently widened to
        // the default tcp protocol.
        let rule = r#"{"host":"203.0.113.7","port":443,"prot":"udp"}"#;
        assert!(
            serde_json::from_str::<RestrictedCheckoutPoolRequest>(&format!(
                r#"{{"network":"filtered","egress":[{rule}]}}"#
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<RestrictedForkRequest>(&format!(
                r#"{{"fork_name":"f","network":"filtered","egress":[{rule}]}}"#
            ))
            .is_err()
        );
        assert!(serde_json::from_str::<husker_core::EgressRuleRequest>(rule).is_err());
    }
}

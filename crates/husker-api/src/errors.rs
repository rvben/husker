//! Error envelope and `CoreError` -> HTTP status/code mapping for the husker HTTP API.

use axum::http::StatusCode;

use crate::extract::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use husker_core::CoreError;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ErrorResponse {
    /// Stable snake_case error identifier consumers branch on. Named `kind` to
    /// match the clispec CLI contract (`husker schema`) and the CLI's error
    /// envelope, so every husker surface uses the same identifier field.
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// The fields of the refusal, for a consumer that acts on them rather
    /// than on the message: `invalid_state` carries `vm`, `actual` and
    /// `expected`. Boxed so the error half of every handler's `Result` stays
    /// small: a `serde_json::Value` inline puts the `Err` variant over the
    /// size clippy flags, and most kinds carry none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<serde_json::Value>>,
    // Backward-compatible alias kept for existing clients/tests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A refused request: the status a REST route answers with and the envelope
/// it carries. The WebSocket routes report their post-upgrade failures from
/// the same value, so one status mapping serves both transports.
pub(crate) type Failure = (StatusCode, Json<ErrorResponse>);

pub(crate) fn error_response(kind: &str, message: impl Into<String>) -> Json<ErrorResponse> {
    envelope(kind, message.into(), None, None)
}

pub(crate) fn error_response_with_hint(
    kind: &str,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> Json<ErrorResponse> {
    envelope(kind, message.into(), Some(hint.into()), None)
}

fn envelope(
    kind: &str,
    message: String,
    hint: Option<String>,
    details: Option<serde_json::Value>,
) -> Json<ErrorResponse> {
    Json(ErrorResponse {
        kind: kind.to_string(),
        message: message.clone(),
        hint,
        details: details.map(Box::new),
        error: Some(message),
    })
}

pub(crate) fn map_error(mut err: CoreError) -> Failure {
    let next_step = take_next_step(&mut err);
    let (status, kind, message) = match &err {
        CoreError::VmNotFound(_) => (StatusCode::NOT_FOUND, "vm_not_found", err.to_string()),
        CoreError::HostGroupNotFound(_) => (
            StatusCode::NOT_FOUND,
            "host_group_not_found",
            err.to_string(),
        ),
        CoreError::ServiceNotFound(_) => {
            (StatusCode::NOT_FOUND, "service_not_found", err.to_string())
        }
        CoreError::PoolNotFound(_) => (StatusCode::NOT_FOUND, "pool_not_found", err.to_string()),
        CoreError::ImageNotFound(_) => (StatusCode::NOT_FOUND, "image_not_found", err.to_string()),
        CoreError::SecretNotFound(_) => {
            (StatusCode::NOT_FOUND, "secret_not_found", err.to_string())
        }
        CoreError::SnapshotNotFound(_) => {
            (StatusCode::NOT_FOUND, "snapshot_not_found", err.to_string())
        }
        CoreError::InvalidState { .. } => (StatusCode::CONFLICT, "invalid_state", err.to_string()),
        CoreError::InvalidArgument(_)
        | CoreError::NoDefaultImage(_)
        | CoreError::DefaultImageMissing { .. } => {
            (StatusCode::BAD_REQUEST, "invalid_argument", err.to_string())
        }
        CoreError::PortForwardConflict(_) => (StatusCode::CONFLICT, "port_in_use", err.to_string()),
        CoreError::PortForwardDenied(_) => (StatusCode::FORBIDDEN, "denied", err.to_string()),
        CoreError::ServiceOperationFailed(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "service_operation_failed",
            err.to_string(),
        ),
        CoreError::UserdataCancelled(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "userdata_cancelled",
            err.to_string(),
        ),
        CoreError::VmAlreadyExists(_) => {
            (StatusCode::CONFLICT, "vm_already_exists", err.to_string())
        }
        CoreError::HostGroupAlreadyExists(_) => (
            StatusCode::CONFLICT,
            "host_group_already_exists",
            err.to_string(),
        ),
        CoreError::ServiceAlreadyExists(_) => (
            StatusCode::CONFLICT,
            "service_already_exists",
            err.to_string(),
        ),
        CoreError::PoolNotReady(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "pool_not_ready",
            err.to_string(),
        ),
        CoreError::PoolAlreadyExists(_) => {
            (StatusCode::CONFLICT, "pool_already_exists", err.to_string())
        }
        CoreError::PoolTemplateOwned { .. } => {
            (StatusCode::CONFLICT, "pool_template_owned", err.to_string())
        }
        CoreError::PoolTemplateUnavailable { .. } => (
            StatusCode::CONFLICT,
            "pool_template_unavailable",
            err.to_string(),
        ),
        CoreError::ImageAlreadyExists(_) => (
            StatusCode::CONFLICT,
            "image_already_exists",
            err.to_string(),
        ),
        CoreError::VolumeNotFound(_) => {
            (StatusCode::NOT_FOUND, "volume_not_found", err.to_string())
        }
        CoreError::VolumeAlreadyExists(_) => (
            StatusCode::CONFLICT,
            "volume_already_exists",
            err.to_string(),
        ),
        CoreError::VolumeAttached { .. } => {
            (StatusCode::CONFLICT, "volume_attached", err.to_string())
        }
        CoreError::ImageBusy(_) => (StatusCode::CONFLICT, "image_busy", err.to_string()),
        CoreError::ImageNotPresent(_) => {
            (StatusCode::CONFLICT, "image_not_present", err.to_string())
        }
        CoreError::ImagePolicyUnverified { .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "image_policy_unverified",
            err.to_string(),
        ),
        CoreError::SecretAlreadyExists(_) => (
            StatusCode::CONFLICT,
            "secret_already_exists",
            err.to_string(),
        ),
        CoreError::SnapshotAlreadyExists(_) => (
            StatusCode::CONFLICT,
            "snapshot_already_exists",
            err.to_string(),
        ),
        CoreError::SecretCrypto(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret_crypto_error",
            err.to_string(),
        ),
        CoreError::Agent(husker_core::AgentError::NotReady { .. }) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_not_ready",
            err.to_string(),
        ),
        // The guest, not the request, is what cannot serve this. Retrying will
        // never succeed against the same image, so it is not a 503.
        CoreError::Agent(husker_core::AgentError::RangedReadUnsupported { .. }) => (
            StatusCode::NOT_IMPLEMENTED,
            "guest_ranged_read_unsupported",
            err.to_string(),
        ),
        CoreError::Agent(husker_core::AgentError::AppendUnsupported { .. }) => (
            StatusCode::NOT_IMPLEMENTED,
            "guest_append_unsupported",
            err.to_string(),
        ),
        // The guest agent decoded the frame but implements no such request:
        // the image predates the feature, the same remedy as above.
        CoreError::Agent(husker_core::AgentError::Rejected {
            code: husker_agent_proto::AgentErrorCode::UnsupportedRequest,
            message,
        }) => (
            StatusCode::NOT_IMPLEMENTED,
            "guest_capability_missing",
            format!(
                "the guest agent does not implement this request ({message}); rebuild or \
                 re-import the VM's image with the current guest agent"
            ),
        ),
        CoreError::Io(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            err.to_string(),
        ),
        CoreError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage_error",
            err.to_string(),
        ),
        CoreError::State(husker_core::StateError::HostResourcesLeased(_)) => (
            StatusCode::CONFLICT,
            "host_resources_leased",
            err.to_string(),
        ),
        CoreError::State(husker_core::StateError::VmLimitReached { .. }) => (
            StatusCode::TOO_MANY_REQUESTS,
            "vm_limit_reached",
            err.to_string(),
        ),
        CoreError::State(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "state_error",
            err.to_string(),
        ),
        CoreError::Vmm(husker_vmm::VmmError::Unsupported(_)) => {
            (StatusCode::NOT_IMPLEMENTED, "unsupported", err.to_string())
        }
        CoreError::Vmm(husker_vmm::VmmError::HostMemory { .. }) => (
            StatusCode::TOO_MANY_REQUESTS,
            "host_memory_reserve",
            err.to_string(),
        ),
        CoreError::Vmm(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "vmm_error",
            err.to_string(),
        ),
        #[cfg(feature = "linux-net")]
        CoreError::Network(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "network_error",
            err.to_string(),
        ),
        CoreError::CloudInit(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "cloud_init_error",
            err.to_string(),
        ),
        CoreError::Agent(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "agent_error",
            err.to_string(),
        ),
    };
    (
        status,
        envelope(
            kind,
            message,
            next_step.or_else(|| hint_for(&err)),
            details_for(&err),
        ),
    )
}

/// The fields of a refusal a consumer can act on without parsing the message.
/// A VM in the wrong state names the VM, the state it is in and the state the
/// request needed; the client chooses its remedy by the state, not by the
/// words of the message.
fn details_for(err: &CoreError) -> Option<serde_json::Value> {
    match err {
        CoreError::InvalidState {
            name,
            actual,
            expected,
        } => Some(serde_json::json!({
            "vm": name,
            "actual": actual,
            "expected": expected,
        })),
        _ => None,
    }
}

/// The recovery step for failures whose cause names something the caller can
/// act on but not what to do about it.
fn hint_for(err: &CoreError) -> Option<String> {
    match err {
        // A job that could not be destroyed keeps its volume, and every later
        // job wanting that volume is refused by a VM nobody is using. The way
        // out is to destroy it, so say which one and how.
        CoreError::VolumeAttached { vm, .. } => Some(format!(
            "destroy the VM still holding it: `husker destroy {vm} --yes`"
        )),
        // The daemon reclaims an interrupted creation's resources at startup
        // and keeps the lease only when that failed, so the way out is on the
        // host, not in the request.
        CoreError::State(husker_core::StateError::VmLimitReached { .. }) => Some(
            "wait for capacity, destroy unused VMs or raise max_vms in the daemon config".into(),
        ),
        CoreError::State(husker_core::StateError::HostResourcesLeased(_)) => Some(
            "the daemon's startup log names the host resource it could not remove; \
             repair it and restart the daemon, or choose another VM name"
                .into(),
        ),
        // The daemon fills a boot image the request left out from its own
        // default, so the file is fetched on the daemon host, not the client's.
        CoreError::NoDefaultImage(image) | CoreError::DefaultImageMissing { image, .. } => {
            Some(format!(
                "run `husker images pull` on the daemon host, or pass {}",
                image.request_form()
            ))
        }
        _ => None,
    }
}

const RETRY_AFTER_BOOT: &str = "retry after the VM boot sequence has completed";

/// Where to look next, taken out of the error so that it is the hint and the
/// message holds only what happened. A client that destroys the VM has to be
/// able to replace it.
fn take_next_step(err: &mut CoreError) -> Option<String> {
    match err {
        CoreError::Agent(husker_core::AgentError::NotReady { next_step, .. }) => next_step.take(),
        _ => None,
    }
}

/// The answer for a guest agent that cannot be reached.
pub(crate) fn map_agent_connect_error(mut err: CoreError) -> Failure {
    let next_step = take_next_step(&mut err);
    match err {
        CoreError::Vmm(husker_vmm::VmmError::VmNotFound(_))
        | CoreError::Vmm(husker_vmm::VmmError::ProcessError(_))
        | CoreError::Vmm(husker_vmm::VmmError::ApiError(_))
        | CoreError::Agent(husker_core::AgentError::NotReady { .. }) => (
            StatusCode::SERVICE_UNAVAILABLE,
            error_response_with_hint(
                "agent_not_ready",
                format!("agent not ready: {err}"),
                match next_step {
                    Some(next_step) => format!("{RETRY_AFTER_BOOT}, or {next_step}"),
                    None => RETRY_AFTER_BOOT.into(),
                },
            ),
        ),
        other => map_error(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_memory_refusal_is_retryable() {
        let (status, Json(body)) = map_error(CoreError::Vmm(husker_vmm::VmmError::HostMemory(
            husker_vmm::cgroup::HostMemoryBudget {
                available_mib: 3240,
                required_mib: 3776,
                guest_mib: 1024,
                overhead_mib: 256,
                pending_mib: 1472,
                reserve_mib: 1024,
                shortfall_mib: 536,
            },
        )));
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body.kind, "host_memory_reserve");
        assert!(
            body.message
                .contains("3240 MiB available, 3776 MiB required")
        );
        assert!(body.message.contains(
            "guest 1024 + VMM overhead 256 + outstanding VM commitments 1472 + host reserve 1024"
        ));
        assert!(body.message.contains("short by 536 MiB"));
    }
}

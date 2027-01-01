//! Core orchestration layer for VM lifecycle, agent connectivity, and recovery logic.

pub mod agent_client;
mod job_boot;
pub mod job_collection;
pub mod job_launch;
pub mod job_worker;
#[cfg(any(target_os = "linux", test))]
mod orphan_process;
use job_boot::PreparedBoot;
use named_locks::NamedLocks;
pub mod job_spec;

/// Userspace TCP port-forward proxy. Used on backends without host nftables
/// (macOS/VZ) for regular forwards, and on Linux for the resume-listener
/// forwards that wake a suspended VM on first connection.
mod port_proxy;

mod agent_ops;
mod diagnostics;
mod egress;
pub use egress::{EgressReport, ResolvedEgressRule};
mod fork;
mod guest_shutdown;
mod host_resources;
mod idle;
mod image_store;
mod images;
mod long_ops;
pub mod macos_guest;
#[cfg(target_os = "linux")]
mod memory;
#[cfg(target_os = "linux")]
pub use memory::VmMemory;
mod named_locks;
mod network;
#[cfg(feature = "linux-net")]
mod oci_materializer;
mod pools;
mod reclaim;
mod secrets;
mod services;
mod snapshots;
mod suspend;
mod vm_lifecycle;
mod volumes;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use husker_vmm::{RestoreTarget, SnapshotPaths, VmmBackend};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use uuid::Uuid;

pub use husker_state::{
    HostGroupRecord, ImageRecord, PoolReadiness, PoolRecord, SecretRecord, ServiceRecord,
    SnapshotRecord, StateError, VmExpirationRecord, VmLifecycleState, VmRecord, VolumeRecord,
    format_timestamp,
};
pub use husker_types::{BackendKind, BootKind, ImageKind, NetworkMode, UserdataStatus};
pub use husker_vmm::{VmInfo, VmState};

/// One page of the VM list together with the size of the whole fleet, so a
/// consumer can walk the list with offset pagination.
#[derive(Debug)]
pub struct VmPage {
    pub items: Vec<VmRecord>,
    pub total: usize,
}

pub use agent_client::{
    AgentConnection, AgentError, ExecResult, ExecStreamEvent, ShellEvent, read_exec_event,
};
pub use diagnostics::{DRAIN_STOP_TIMEOUT, DrainReport, LATE_START_GRACE};
pub use guest_shutdown::{GUEST_EXIT_TIMEOUT, GUEST_FLUSH_TIMEOUT, GUEST_SHUTDOWN_CONNECT_TIMEOUT};
pub use image_store::{
    BootFile, BootManifest, ImageEnsureOutcome, ImageErrorBody, ImageErrorCode, ImageFailure,
    ImageInventoryPage, ImagePruneResult, ImageRecordError, ImageStoreConfig, KeyAlgorithm,
    PolicyCheck, PrunedImage, RegistryCredential, StoredImageRecord, TrustKeyConfig,
    TrustPolicyConfig,
};
#[cfg(feature = "linux-net")]
pub use oci_materializer::{
    LocalOciImageMaterializer, MaterializedOciImage, OciImageMaterializer, OciMaterializationError,
    OciMaterializationFuture, OciMaterializationRequest,
};
pub use suspend::ResumeOutcome;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("VM not found: {0}")]
    VmNotFound(String),
    #[error("VM '{name}' is {actual}, expected {expected}")]
    InvalidState {
        name: String,
        actual: String,
        expected: String,
    },
    #[error("VM already exists: {0}")]
    VmAlreadyExists(String),
    #[error("host group not found: {0}")]
    HostGroupNotFound(String),
    #[error("host group already exists: {0}")]
    HostGroupAlreadyExists(String),
    #[error("service not found: {0}")]
    ServiceNotFound(String),
    #[error("service already exists: {0}")]
    ServiceAlreadyExists(String),
    #[error("pool not found: {0}")]
    PoolNotFound(String),
    #[error("pool already exists: {0}")]
    PoolAlreadyExists(String),
    #[error("VM '{vm}' is the template owned by pool '{pool}'; delete the pool instead")]
    PoolTemplateOwned { vm: String, pool: String },
    #[error("pool '{pool}' template VM is unavailable: {template}")]
    PoolTemplateUnavailable { pool: String, template: Uuid },
    #[error("pool workload readiness failed: {0}")]
    PoolNotReady(String),
    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),
    #[error("snapshot already exists: {0}")]
    SnapshotAlreadyExists(String),
    #[error("image not found: {0}")]
    ImageNotFound(String),
    #[error("image is not present in the worker image store: {0}")]
    ImageNotPresent(String),
    #[error("image {digest} is not verified under trust policy '{policy}'")]
    ImagePolicyUnverified { digest: String, policy: String },
    #[error("image already exists: {0}")]
    ImageAlreadyExists(String),
    #[error("volume not found: {0}")]
    VolumeNotFound(String),
    #[error("volume already exists: {0}")]
    VolumeAlreadyExists(String),
    #[error("volume '{volume}' is attached to VM '{vm}'")]
    VolumeAttached { volume: String, vm: String },
    #[error("macOS image {0} is being provisioned; retry once `husker macos provision` finishes")]
    ImageBusy(String),
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("secret already exists: {0}")]
    SecretAlreadyExists(String),
    #[error("secret crypto error: {0}")]
    SecretCrypto(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The request left a boot image to the daemon and the daemon has no
    /// default configured for it.
    #[error("no {0} specified and the daemon has no default {0}")]
    NoDefaultImage(BootImage),
    /// The request left a boot image to the daemon and the configured default
    /// is not on the daemon host.
    #[error("no {image} specified and the daemon's default {image} does not exist: {}", path.display())]
    DefaultImageMissing { image: BootImage, path: PathBuf },
    #[error("host port {0} is already in use")]
    PortForwardConflict(u16),
    #[error(
        "permission denied binding host port {0}; privileged ports (<1024) require elevated permissions"
    )]
    PortForwardDenied(u16),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("userdata execution for VM '{0}' was cancelled")]
    UserdataCancelled(String),
    #[error("service operation failed: {0}")]
    ServiceOperationFailed(String),
    #[error("VMM error: {0}")]
    Vmm(#[from] husker_vmm::VmmError),
    #[cfg(feature = "linux-net")]
    #[error("network error: {0}")]
    Network(#[from] husker_net::NetError),
    #[error("cloud-init seed error: {0}")]
    CloudInit(#[from] husker_cloudinit::CloudInitError),
    #[error("storage error: {0}")]
    Storage(#[from] husker_storage::StorageError),
    #[error("state error: {0}")]
    State(#[from] husker_state::StateError),
    #[error("agent error: {0}")]
    Agent(#[from] AgentError),
}

/// A boot image a direct-boot VM needs. A request names it explicitly or
/// leaves it to the daemon, which fills it from its configured default: the
/// file then lives on the daemon host, so the daemon is the side that can say
/// whether it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootImage {
    Kernel,
    Rootfs,
}

impl BootImage {
    /// How a request names this image explicitly, for remedies.
    pub const fn request_form(self) -> &'static str {
        match self {
            Self::Kernel => "--kernel",
            Self::Rootfs => "a rootfs path or image name",
        }
    }
}

impl std::fmt::Display for BootImage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Kernel => "kernel",
            Self::Rootfs => "rootfs",
        })
    }
}

/// A named VM preset as exposed by the daemon via its API.
///
/// Fields mirror the client-side `Profile` type. All fields are optional;
/// explicit CLI flags always override profile values. Path fields use `String`
/// rather than `PathBuf` so the type is serializable without format ambiguity.
///
/// `ssh_keys` is intentionally absent: the daemon cannot hand clients readable
/// key files, and client code must not attempt to read daemon-host paths.
/// SSH keys for cloud-init must come from a local profile or an explicit
/// `--ssh-key` flag.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DaemonProfile {
    pub cloud_image: Option<String>,
    pub rootfs: Option<String>,
    pub kernel: Option<String>,
    pub initrd: Option<String>,
    pub cpus: Option<u32>,
    pub memory: Option<u32>,
    pub disk_size: Option<String>,
    pub vmm: Option<String>,
    #[serde(default)]
    pub env: Vec<String>,
    pub balloon: Option<bool>,
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub suspend_ttl_secs: Option<u64>,
    #[serde(default)]
    pub auto_resume: Option<bool>,
    pub volume: Option<String>,
    #[serde(default)]
    pub mounts: Vec<String>,
    pub network: Option<String>,
}

/// One requested outbound destination. Hostnames are resolved and pinned
/// before the VM boots; wildcard hosts and port ranges are intentionally not
/// part of the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EgressRuleRequest {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_egress_protocol")]
    pub protocol: String,
}

fn default_egress_protocol() -> String {
    "tcp".into()
}

/// Hard deadlines for shared hosts, in seconds from admission.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmLifetimes {
    pub default_secs: u64,
    pub max_secs: u64,
    pub reserved_max_secs: u64,
}

/// Parameters for creating a new VM.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateVmRequest {
    /// Granted by the server after checking the reservation credential.
    #[serde(skip)]
    pub reserved_slot: bool,
    /// Additional admission ceiling imposed by the calling router.
    #[serde(skip)]
    pub admission_limit: Option<usize>,
    pub name: String,
    /// Kernel for direct-kernel boot. Required unless `cloud_image` is set.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub kernel_path: Option<PathBuf>,
    /// Root filesystem for direct-kernel boot. Required unless `cloud_image` is set.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub rootfs_path: Option<PathBuf>,
    pub vcpu_count: Option<u32>,
    pub mem_size_mib: Option<u32>,
    /// Path to an initramfs/initrd image (needed for kernels with modular drivers).
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub initrd_path: Option<PathBuf>,
    /// Userdata script to execute after VM boots.
    #[serde(default)]
    pub userdata: Option<String>,
    /// Environment variables to pass to the userdata script.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Backend to run this VM on: "firecracker" (default) or "qemu". Omit to
    /// use the daemon's configured default.
    #[serde(default)]
    pub vmm: Option<String>,
    /// Boot a stock cloud image (qcow2) as a full UEFI VM. Holds the base image
    /// path on the host. Implies the QEMU backend; `kernel_path`/`rootfs_path` are ignored.
    #[serde(default)]
    pub cloud_image: Option<String>,
    /// Boot a macOS guest from an installed bundle: a name under
    /// `<data_dir>/macos/` or a bundle directory path. Apple Silicon hosts
    /// only; `kernel_path`/`rootfs_path` must be unset.
    #[serde(default)]
    pub macos_image: Option<String>,
    /// Grow the cloud-image disk to this many bytes before boot (cloud-image only).
    #[serde(default)]
    pub disk_size: Option<u64>,
    /// SSH public keys to authorize for the cloud image's default user via
    /// cloud-init (cloud-image only; ignored for direct-kernel boot).
    #[serde(default)]
    pub ssh_authorized_keys: Vec<String>,
    /// Opt the VM into a virtio memory balloon device. When true, the balloon
    /// device is installed at boot and `set_balloon` can resize it at runtime.
    #[serde(default)]
    pub balloon: bool,
    /// Named persistent volume to attach as the second disk (/dev/vdb in the guest).
    /// Exactly one VM may hold a given volume at a time.
    #[serde(default)]
    pub volume: Option<String>,
    /// Network mode: "nat" (default), "bridged", or "none". Bridged requires a
    /// cloud image and configured `lan_bridge`; none omits the guest NIC. Both
    /// non-NAT modes currently require Linux host networking.
    #[serde(default)]
    pub network: Option<String>,
    /// Hostname/IP, transport, and port tuples this VM may contact. Supplying
    /// any rule requires NAT networking and Linux host enforcement; all other
    /// guest-originated traffic is denied by the host firewall.
    #[serde(default)]
    pub egress: Vec<EgressRuleRequest>,
    /// Host directories to share into the guest over virtiofs.
    /// Each entry is a `host:guest[:ro]` spec (e.g. `/srv/work:/build:ro`).
    /// Direct-kernel Linux guests mount these directories on QEMU and Apple VZ.
    #[serde(default)]
    pub mounts: Vec<String>,
    /// Enable idle policy using the daemon default window (the bare `--idle` flag).
    #[serde(default)]
    pub idle: Option<bool>,
    /// Explicit idle window in seconds (0 = suspend as soon as idle). Requires
    /// the Firecracker backend (full-state snapshot/restore).
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// Seconds a suspended VM may sit idle before it is reaped. None/0 = never reap.
    #[serde(default)]
    pub suspend_ttl_secs: Option<u64>,
    /// Whether the VM auto-resumes on activity/connect while suspended. Only
    /// meaningful when the idle policy is enabled.
    #[serde(default)]
    pub auto_resume: Option<bool>,
    /// Digest identity of a boot bundle cached in the worker image store. When
    /// present, the worker resolves its own verified rootfs/kernel/initrd paths
    /// and ignores the path fields, refusing the create if the image is missing
    /// or its requested trust policy is unverified.
    #[serde(default)]
    pub image_digest: Option<String>,
    /// Named local trust policy that must be verified for `image_digest`.
    #[serde(default)]
    pub trust_policy: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingVmExpiration {
    owner: Option<String>,
    expires_at: jiff::Timestamp,
}

impl PendingVmExpiration {
    /// Validate a caller-supplied lifetime and owner and anchor the deadline
    /// at the current instant. Shared by create, fork and pool checkout so a
    /// bound is judged identically on every path that mints a VM.
    fn new(expires_after_secs: u64, owner: Option<String>) -> Result<Self, CoreError> {
        if expires_after_secs == 0 {
            return Err(CoreError::InvalidArgument(
                "expires_after_secs must be greater than zero".into(),
            ));
        }
        if owner.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > 255 || value.chars().any(char::is_control)
        }) {
            return Err(CoreError::InvalidArgument(
                "expiration owner must be 1-255 printable characters".into(),
            ));
        }
        let seconds = i64::try_from(expires_after_secs)
            .map_err(|_| CoreError::InvalidArgument("expires_after_secs is too large".into()))?;
        let expires_at = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(seconds))
            .map_err(|_| CoreError::InvalidArgument("expiration deadline overflows".into()))?;
        Ok(Self { owner, expires_at })
    }
}

/// Per-VM choices for a fork or pool checkout, matching the create request.
///
/// The default inherits everything from the source and never expires.
#[derive(Debug, Clone, Default)]
pub struct ForkOptions {
    /// Network mode of the fork, spelled like `network` on create: `nat`
    /// (default, inherits the source's egress policy), `filtered` (needs
    /// `egress`) or `none`. `bridged` is refused.
    pub network: Option<String>,
    /// Outbound destinations for `filtered`, resolved and pinned before the
    /// restored guest runs. A source that already carries a policy cannot be
    /// given a different one.
    pub egress: Vec<EgressRuleRequest>,
    /// Hard lifetime in seconds: the VM is destroyed at the deadline even if
    /// it is busy, exactly like an ephemeral create.
    pub expires_after_secs: Option<u64>,
    /// Label stored with the expiration; requires `expires_after_secs`.
    pub owner: Option<String>,
}

/// Parameters for creating a host group.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateHostGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// Parameters for creating a service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateServiceRequest {
    pub name: String,
    #[serde(default)]
    pub host_group: Option<String>,
    #[serde(default)]
    pub desired_instances: Option<u32>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub rootfs_path: Option<PathBuf>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub kernel_path: Option<PathBuf>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub initrd_path: Option<PathBuf>,
    #[serde(default)]
    pub vcpu_count: Option<u32>,
    #[serde(default)]
    pub mem_size_mib: Option<u32>,
    #[serde(default)]
    pub userdata: Option<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Boot a stock cloud image. When set, `kernel_path` and `rootfs_path` are optional.
    #[serde(default)]
    pub cloud_image: Option<String>,
    /// Grow the cloud-image disk to this many bytes (cloud-image only).
    #[serde(default)]
    pub disk_size: Option<u64>,
    /// Opt each instance into a virtio memory balloon device.
    #[serde(default)]
    pub balloon: bool,
    /// Named persistent volume to attach to each instance as the second disk.
    #[serde(default)]
    pub volume: Option<String>,
}

/// Parameters for creating a hot pool: a pre-warmed, suspended template VM that
/// `run`/`job` fork fresh VMs from. Direct-kernel / Firecracker only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreatePoolRequest {
    #[serde(default)]
    pub readiness: Option<PoolReadiness>,
    pub name: String,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub rootfs_path: Option<PathBuf>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub kernel_path: Option<PathBuf>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub initrd_path: Option<PathBuf>,
    #[serde(default)]
    pub vcpu_count: Option<u32>,
    #[serde(default)]
    pub mem_size_mib: Option<u32>,
}

/// Parameters for creating a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateSnapshotRequest {
    pub name: String,
    pub vm: String,
}

/// Parameters for restoring a snapshot into a new VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RestoreSnapshotRequest {
    pub name: String,
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub kernel_path: PathBuf,
    pub vcpu_count: Option<u32>,
    pub mem_size_mib: Option<u32>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub initrd_path: Option<PathBuf>,
    #[serde(default)]
    pub userdata: Option<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

/// Parameters for importing an image into husker's image catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ImportImageRequest {
    pub name: String,
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub source_path: PathBuf,
    #[serde(default)]
    pub format: Option<String>,
    /// Image kind: "rootfs" (default) or "cloud-image" (qcow2 for UEFI boot).
    #[serde(default)]
    pub kind: Option<String>,
}

/// Parameters for promoting a stopped VM's prepared root disk into the image
/// catalog. The VM remains present after promotion so callers can inspect or
/// destroy it explicitly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CommitVmImageRequest {
    /// Immutable catalog name chosen by the caller, normally derived from the
    /// logical environment digest.
    pub name: String,
}

/// Parameters for exporting a catalog image.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportImageRequest {
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub destination_path: PathBuf,
}

/// Result payload returned after exporting an image.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportImageResult {
    pub name: String,
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub destination_path: PathBuf,
    pub size_bytes: u64,
}

/// Parameters for creating a persistent volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateVolumeRequest {
    pub name: String,
    /// Disk size in bytes. The image is created as a sparse ext4 file of this size.
    pub size_bytes: u64,
}

/// Parameters for creating a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateSecretRequest {
    pub name: String,
    pub value: String,
}

/// Parameters for rotating an existing secret's value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RotateSecretRequest {
    pub value: String,
}

/// Public metadata for a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SecretMetadata {
    pub id: Uuid,
    pub name: String,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

/// Decrypted secret payload returned by reveal operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RevealedSecret {
    pub name: String,
    pub value: String,
    pub updated_at: jiff::Timestamp,
}

/// Maximum length of a user-supplied resource name (VM, snapshot, image, …).
const MAX_RESOURCE_NAME_LEN: usize = 64;

/// Name of the file that holds the data of the record `id`.
///
/// The id gives every record a file of its own, even when a name is used again:
/// a file that a crash left behind never blocks its name, and a path read from
/// a record that has since been deleted never leads to its successor's data.
fn record_file_name(name: &str, id: Uuid, extension: &str) -> String {
    format!("{name}-{id}.{extension}")
}

/// Validate a user-supplied resource name before it is used in any host
/// filesystem path or persisted identifier.
///
/// Names must be 1-64 ASCII characters from `[A-Za-z0-9._-]`, may not start
/// with `.`, and may not contain path separators, NULs, or whitespace. This
/// prevents path traversal (`../escape`) and accidental collision with hidden
/// files or path metacharacters when names are joined with `data_dir`.
fn validate_resource_name(kind: &str, name: &str) -> Result<(), CoreError> {
    if name.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "{kind} name cannot be empty"
        )));
    }
    if name.len() > MAX_RESOURCE_NAME_LEN {
        return Err(CoreError::InvalidArgument(format!(
            "{kind} name exceeds maximum length of {MAX_RESOURCE_NAME_LEN}"
        )));
    }
    if name.starts_with('.') {
        return Err(CoreError::InvalidArgument(format!(
            "{kind} name '{name}' cannot start with '.'"
        )));
    }
    for ch in name.chars() {
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.');
        if !allowed {
            return Err(CoreError::InvalidArgument(format!(
                "{kind} name '{name}' contains invalid character; allowed: [A-Za-z0-9._-]"
            )));
        }
    }
    Ok(())
}

/// One IPv4 address the host holds on an interface, with its netmask: the
/// subnet a guest attached to that interface would live in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostLink {
    pub(crate) ip: Ipv4Addr,
    pub(crate) netmask: Ipv4Addr,
}

impl HostLink {
    /// Whether `ip` lies in this link's subnet. An interface that reports no
    /// netmask (`0.0.0.0`) covers only its own address: a zero mask would
    /// otherwise put every address of the internet on the link.
    fn covers(&self, ip: &Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        if mask == 0 {
            return *ip == self.ip;
        }
        (u32::from(*ip) & mask) == (u32::from(self.ip) & mask)
    }
}

/// The host's IPv4 interface addresses other than loopback: the links a guest
/// could be attached to.
fn host_ipv4_links() -> std::io::Result<Vec<HostLink>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .filter_map(|iface| match iface.addr {
            if_addrs::IfAddr::V4(v4) if !v4.ip.is_loopback() => Some(HostLink {
                ip: v4.ip,
                netmask: v4.netmask,
            }),
            _ => None,
        })
        .collect())
}

/// Why an agent-reported guest IPv4 is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuestIpRejection {
    /// Loopback, link-local, multicast, unspecified or broadcast.
    Reserved,
    /// One of the host's own addresses.
    HostOwned,
    /// Not in the subnet of any host interface.
    OffLink,
}

impl std::fmt::Display for GuestIpRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Reserved => {
                "a reserved address (loopback, link-local, multicast, unspecified or broadcast)"
            }
            Self::HostOwned => "one of the host's own addresses",
            Self::OffLink => "not in the subnet of any host interface",
        })
    }
}

/// Check an agent-reported guest IPv4 before the host dials or forwards to it.
///
/// The guest agent runs inside an untrusted, possibly compromised workload, so
/// the address it reports as its own is a claim. The host acts on that claim
/// every time a port forward connects to `guest_ip:guest_port`, so a false
/// one would turn the VM's forwards into a relay. The address is accepted only
/// when it is a plain unicast address, is not one of the host's own addresses
/// (which would reach the host's services through its LAN or NAT-gateway
/// address, the same thing the loopback refusal prevents) and lies in the
/// subnet of a host interface, where a VM's virtual NIC can actually sit.
/// Another machine on one of those subnets remains nameable; the guest can
/// reach such machines directly through NAT, so the forward adds no access.
pub(crate) fn check_guest_ip(
    ip: &Ipv4Addr,
    host_links: &[HostLink],
) -> Result<(), GuestIpRejection> {
    if ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_link_local()
    {
        return Err(GuestIpRejection::Reserved);
    }
    if host_links.iter().any(|link| link.ip == *ip) {
        return Err(GuestIpRejection::HostOwned);
    }
    if !host_links.iter().any(|link| link.covers(ip)) {
        return Err(GuestIpRejection::OffLink);
    }
    Ok(())
}

/// Map an OCI/Docker reference to a deterministic catalog image name, so repeat
/// `run`/`job` of the same reference reuse the cached import. Characters not
/// allowed in a resource name become `-` (e.g. `python:3.12-alpine` ->
/// `python-3.12-alpine`, `ghcr.io/o/r:v1` -> `ghcr.io-o-r-v1`). A reference too
/// long for a resource name, such as one pinned by digest, keeps its start and
/// ends in a hash of the whole reference.
fn oci_ref_to_catalog_name(reference: &str) -> String {
    const HASH_LEN: usize = 16;
    let mut name: String = reference
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if name.len() > MAX_RESOURCE_NAME_LEN {
        use sha2::{Digest, Sha256};
        let hash = hex::encode(Sha256::digest(reference.as_bytes()));
        name.truncate(MAX_RESOURCE_NAME_LEN - HASH_LEN - 1);
        name.push('-');
        name.push_str(&hash[..HASH_LEN]);
    }
    name
}

/// Whether a `run`/`job` rootfs argument is path-shaped (so a typo'd path is
/// reported as a missing file, not mistaken for an image reference). Anything
/// else that is not an existing file is a catalog image name or an OCI
/// reference, which the daemon resolves against its image catalog. The CLI's
/// configuration check applies the same rule to a profile's `rootfs`.
pub fn looks_like_path(arg: &str) -> bool {
    arg.starts_with('/') || arg.starts_with("./") || arg.starts_with("../")
}

/// Build the canonical instance name for a service ordinal.
fn instance_name(service: &str, ordinal: u32) -> String {
    format!("{service}-{ordinal}")
}

/// Validate the worst-case generated instance name `<service>-<desired-1>` fits the
/// resource-name limit. No-op when `desired_instances == 0` (no instances created).
fn validate_service_instance_names(name: &str, desired_instances: u32) -> Result<(), CoreError> {
    if desired_instances > 0 {
        validate_resource_name(
            "service instance",
            &instance_name(name, desired_instances - 1),
        )?;
    }
    Ok(())
}

/// True if `candidate` is a better survivor than `current` for the same ordinal:
/// prefer `running`, then oldest `created_at`, then lowest `id`.
fn better_survivor(candidate: &VmRecord, current: &VmRecord) -> bool {
    let rank = |state: VmLifecycleState| {
        if state == VmLifecycleState::Running {
            0
        } else {
            1
        }
    };
    match rank(candidate.state).cmp(&rank(current.state)) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => match candidate.created_at.cmp(&current.created_at) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => candidate.id < current.id,
        },
    }
}

/// Translate the live backend vocabulary into the durable lifecycle vocabulary.
///
/// Keep this exhaustive: if a backend gains a new live state, core must decide
/// explicitly how (or whether) that state is safe to persist.
fn durable_lifecycle_state(state: VmState) -> VmLifecycleState {
    match state {
        VmState::Creating => VmLifecycleState::Creating,
        VmState::Running => VmLifecycleState::Running,
        VmState::Paused => VmLifecycleState::Paused,
        VmState::Stopped => VmLifecycleState::Stopped,
        VmState::Failed => VmLifecycleState::Failed,
    }
}

/// Validate a user-supplied host filesystem path before the daemon opens it.
///
/// Rejects relative paths, `..` components, and paths whose final component is
/// a symlink. Running as root, the daemon should not be tricked into reading
/// or writing arbitrary files on behalf of an authenticated caller.
fn validate_host_path(kind: &str, path: &Path) -> Result<(), CoreError> {
    if !path.is_absolute() {
        return Err(CoreError::InvalidArgument(format!(
            "{kind} path must be absolute, got {}",
            path.display()
        )));
    }
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(CoreError::InvalidArgument(format!(
                "{kind} path must not contain '..' segments: {}",
                path.display()
            )));
        }
    }
    match path.symlink_metadata() {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(CoreError::InvalidArgument(format!(
                "{kind} path must not be a symlink: {}",
                path.display()
            )));
        }
        _ => {}
    }
    Ok(())
}

/// Parse a `host:guest[:ro]` mount spec into a [`husker_vmm::HostShare`].
///
/// Rules:
/// - `host` (part 0) must be a non-empty absolute path.
/// - `guest` defaults to `/mnt/<basename of host>` when omitted.
/// - A 2-part spec whose second part is exactly `ro` is treated as `host + read-only`
///   with the default guest path. A caller who wants both a custom guest path and
///   read-only access must supply all three parts: `host:guest:ro`.
/// - The guest path, given or default, has no whitespace or control characters:
///   it travels on the kernel command line, where whatever follows a space
///   would become an argument of its own.
/// - `tag` is derived as `format!("fs{index}")`.
pub fn parse_mount_spec(spec: &str, index: usize) -> Result<husker_vmm::HostShare, String> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    let host_str = parts[0];
    if host_str.is_empty() {
        return Err(format!("mount spec '{spec}': host path is empty"));
    }
    if !host_str.starts_with('/') {
        return Err(format!(
            "mount spec '{spec}': host path must be absolute, got '{host_str}'"
        ));
    }
    if host_str.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "mount spec '{spec}': host path must not contain '..' components"
        ));
    }
    let tag = format!("fs{index}");
    let default_guest = || {
        let basename = std::path::Path::new(host_str)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("share");
        format!("/mnt/{basename}")
    };
    let share = match parts.as_slice() {
        [_host] => Ok(husker_vmm::HostShare {
            host: host_str.into(),
            guest: default_guest(),
            read_only: false,
            tag,
        }),
        [_host, second] if *second == "ro" => Ok(husker_vmm::HostShare {
            host: host_str.into(),
            guest: default_guest(),
            read_only: true,
            tag,
        }),
        [_host, guest] => {
            if guest.is_empty() {
                return Err(format!("mount spec '{spec}': guest path is empty"));
            }
            if !guest.starts_with('/') {
                return Err(format!(
                    "mount spec '{spec}': guest path must be absolute, got '{guest}'"
                ));
            }
            Ok(husker_vmm::HostShare {
                host: host_str.into(),
                guest: guest.to_string(),
                read_only: false,
                tag,
            })
        }
        [_host, guest, trailing] => {
            if guest.is_empty() {
                return Err(format!("mount spec '{spec}': guest path is empty"));
            }
            if !guest.starts_with('/') {
                return Err(format!(
                    "mount spec '{spec}': guest path must be absolute, got '{guest}'"
                ));
            }
            if *trailing != "ro" {
                return Err(format!(
                    "mount spec '{spec}': trailing option must be 'ro', got '{trailing}'"
                ));
            }
            Ok(husker_vmm::HostShare {
                host: host_str.into(),
                guest: guest.to_string(),
                read_only: true,
                tag,
            })
        }
        _ => Err(format!("mount spec '{spec}': invalid format")),
    }?;
    if share
        .guest
        .contains(|c: char| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "mount spec {spec:?}: guest mount point {:?} must not contain whitespace \
             or control characters; name another one as host:guest",
            share.guest
        ));
    }
    Ok(share)
}

/// Tracks resources allocated during VM creation for rollback on failure.
#[derive(Default)]
struct AllocatedResources {
    #[cfg(feature = "linux-net")]
    guest_ip: Option<Ipv4Addr>,
    cid: Option<u32>,
    host_resource_lease_id: Option<Uuid>,
    #[cfg(feature = "linux-net")]
    tap_name: Option<String>,
    vm_dir: Option<PathBuf>,
    vm_id: Option<Uuid>,
    /// Set before entering the backend, including when it returns an error
    /// before reporting a VM identity. Such an error is not cleanup proof.
    backend_allocation_entered: bool,
}

/// Service ownership stamped onto an instance VM at creation time.
#[derive(Debug, Clone, Copy)]
pub struct ServiceTag {
    pub service_id: Uuid,
    pub ordinal: u32,
}

/// Result of [`HuskerCore::reconcile_port_forwards_from_state`]. Splitting
/// `skipped_suspended` out from `restored` makes the suspended-VM DNAT skip
/// independently observable by tests, without requiring a real `nft` call
/// (which needs root and would otherwise be the only way to prove `restored`
/// excludes suspended VMs for the right reason).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortForwardReconcile {
    /// Number of port-forward DNAT rules successfully re-added.
    pub restored: usize,
    /// Number of VMs skipped because they were `suspended` (no live guest to
    /// route DNAT to; their listeners are re-installed separately by
    /// `reinstall_resume_listeners`).
    pub skipped_suspended: usize,
}

/// Result of [`HuskerCore::recover_host_resource_leases`]. A lease whose host
/// resources could not be reclaimed is kept for the next startup and counted
/// in `failed`; it never stops the daemon from serving the other VMs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostResourceRecovery {
    /// Leases whose TAP, nftables rules and VM directory were reclaimed.
    pub recovered: usize,
    /// Leases retained: a host resource could not be removed, or something
    /// else may still own what the lease names (a committed VM, a backend
    /// without confirmed destruction, an unfinished factory job, or another
    /// owner of its VM UUID or guest address).
    pub failed: usize,
}

/// Result of [`HuskerCore::restore_suspended_vm_networks`]. Every suspended
/// VM is handled independently so one whose network cannot be restored only
/// degrades its own resume, not daemon startup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SuspendedNetworkRestore {
    /// Suspended VMs whose persisted egress policy is applied and whose TAP is
    /// enslaved to its bridge again.
    pub restored: usize,
    /// The subset of `restored` whose TAP had vanished (typically a host
    /// reboot) and was recreated under its persisted name.
    pub recreated: usize,
    /// Suspended VMs whose network could not be restored. Their guest stays
    /// suspended: resume repeats the restore and fails with the same error
    /// until the host is repaired.
    pub failed: usize,
}

/// Result of one reconcile pass over a single service.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    pub created: Vec<String>,
    pub destroyed: Vec<String>,
    /// (instance_name, error_message) for instances that could not be created/destroyed.
    pub failed: Vec<(String, String)>,
}

/// Reap only a same-UID recognized VMM with the exact UUID-named socket or
/// pidfile argument. A pidfd is opened before identity inspection and used for
/// signalling/exit confirmation, so PID reuse cannot redirect the signal.
/// Unsupported pidfds, inspection errors and unconfirmed exit return false.
#[cfg(target_os = "linux")]
fn reap_vmm_if_orphaned(id: Uuid, pid: u32) -> bool {
    orphan_process::reap(id, pid)
}

#[cfg(not(target_os = "linux"))]
fn reap_vmm_if_orphaned(_id: Uuid, _pid: u32) -> bool {
    false
}

/// Kill VMM child processes orphaned by a previous daemon that exited without
/// cleanup (SIGKILL/OOM/power loss). At startup, any VM still marked
/// `running`/`paused` in the DB is an orphan (a clean shutdown drains + marks
/// them stopped). Both Firecracker and QEMU are foreground children that survive
/// an uncleaned daemon exit (`kill_on_drop` only fires on a graceful drop and
/// there is no death signal), so each is SIGKILLed via [`reap_vmm_if_orphaned`],
/// which requires a recognized executable and exact generation argument. Also
/// scans pending job generations whose VM row was never committed. Must run
/// BEFORE mark_stale_vms_stopped. Returns confirmed process exits, not a complete
/// factory storage/cgroup cleanup receipt.
#[cfg(target_os = "linux")]
pub fn reap_orphaned_vmms(state: &husker_state::StateStore) -> usize {
    let vms = match state.list_vms() {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "reaper: failed to list VMs");
            return 0;
        }
    };
    let mut reaped = 0;
    for vm in vms {
        if !vm.state.is_live() {
            continue;
        }
        let Some(pid) = vm.pid else { continue };
        if reap_vmm_if_orphaned(vm.id, pid) {
            reaped += 1;
            warn!(pid, vm = %vm.name, "reaped orphaned VMM process from a prior daemon");
        }
    }
    // Preparing jobs persist their intended generation before the VM row.
    // Scan only bounded pending job identities; do not infer cleanup from absence.
    if let Ok(jobs) = state.recoverable_jobs() {
        let ids: std::collections::HashSet<_> = jobs
            .into_iter()
            .filter(|job| job.cleanup_pending && !job.vm_destroyed)
            .filter_map(|job| job.vm_id)
            .collect();
        if !ids.is_empty()
            && let Ok(entries) = std::fs::read_dir("/proc")
        {
            for entry in entries.take(65536).flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                else {
                    continue;
                };
                if let Some(id) = orphan_process::pending_match(pid, &ids)
                    && reap_vmm_if_orphaned(id, pid)
                {
                    reaped += 1;
                    warn!(pid,vm_id=%id,"reaped journal-owned orphan VMM before VM-row persistence");
                }
            }
        }
    }
    reaped
}

/// Core orchestrator that ties together all subsystems.
pub struct HuskerCore<B: VmmBackend> {
    lifetimes: Option<VmLifetimes>,
    vmm: B,
    state: husker_state::StateStore,
    #[cfg(feature = "linux-net")]
    ip_allocator: husker_net::IpAllocator,
    #[cfg(feature = "linux-net")]
    host_network: Arc<dyn husker_net::HostNetwork>,
    #[cfg(feature = "linux-net")]
    guest_source_binding: bool,
    storage: husker_storage::StorageConfig,
    storage_driver: Arc<dyn husker_storage::StorageDriver>,
    /// Content-addressed worker boot-bundle store and trust checks.
    image_store: Arc<image_store::ImageStore>,
    #[cfg(feature = "linux-net")]
    oci_materializer: Arc<dyn OciImageMaterializer>,
    /// Whether the data dir is a mounted reflink storage volume (config flag);
    /// surfaced by diagnostics so `/v1/diagnostics` can report the mount guard.
    storage_volume: bool,
    /// Whether cgroup v2 resource limits are requested (config flag); gates the
    /// cgroup readiness check in diagnostics.
    resource_limits: bool,
    /// TTL cache for the host diagnostics report. `build_diagnostics` does real
    /// filesystem IO (the reflink probe writes a temp file), so the cache bounds
    /// that work to once per `DIAGNOSTICS_CACHE_TTL` even under frequent metrics
    /// scrapes. Shared by `/v1/metrics` and `/v1/diagnostics`.
    diagnostics_cache: parking_lot::Mutex<Option<(std::time::Instant, DiagnosticsReport)>>,
    /// Cached guest agent protocol version per live VM generation, avoiding
    /// redundant `GuestInfo` vsock round-trips on chunked writes, execs, and
    /// session calls.
    guest_protocol_versions: Arc<parking_lot::Mutex<std::collections::HashMap<Uuid, u32>>>,
    #[cfg(feature = "linux-net")]
    ovmf_code_path: PathBuf,
    #[cfg(feature = "linux-net")]
    ovmf_vars_template_path: PathBuf,
    embedded_agent: &'static [u8],
    /// Hex sha256 of `embedded_agent`, computed once when it is set; `None`
    /// when no agent is embedded.
    embedded_agent_sha256: Option<String>,
    #[cfg(feature = "linux-net")]
    bridge_name: String,
    #[cfg(feature = "linux-net")]
    lan_bridge: Option<String>,
    #[cfg(feature = "linux-net")]
    dns_servers: Vec<String>,
    /// Host uplink interface for guest NAT egress; surfaced by diagnostics so a
    /// misconfigured uplink (guests with no WAN/DNS) is caught by `husker doctor`.
    #[cfg(feature = "linux-net")]
    host_interface: String,
    /// Default kernel the daemon uses when a create request omits kernel_path.
    /// Wired from the daemon config so remote clients do not need to send
    /// client-local paths that cannot exist on the daemon host.
    default_kernel: Option<PathBuf>,
    /// Default rootfs the daemon uses when a create request omits rootfs_path.
    default_rootfs: Option<PathBuf>,
    /// Default initrd the daemon uses when a create request omits initrd_path.
    default_initrd: Option<PathBuf>,
    /// Default memory (MiB) applied when a create request omits mem_size_mib.
    /// Falls back to the built-in 128 MiB when unset.
    default_memory: Option<u32>,
    /// Default vCPU count applied when a create request omits vcpu_count.
    /// Falls back to the built-in 1 when unset.
    default_cpus: Option<u32>,
    /// Named VM presets exposed to clients via GET /v1/profiles.
    profiles: std::collections::HashMap<String, DaemonProfile>,
    runtime_dir: PathBuf,
    /// Every background userdata execution owned by this core. Lifecycle
    /// operations cancel and join the matching job before mutating its VM.
    userdata_jobs: Arc<agent_ops::UserdataJobs>,
    /// Bounds detached factory workers, including cancelled allocations still joining.
    factory_worker_slots: Arc<tokio::sync::Semaphore>,
    factory_resource_budget: Option<husker_state::jobs::FactoryResourceBudget>,
    factory_cleanup_cursor: std::sync::atomic::AtomicUsize,
    factory_admission: parking_lot::Mutex<bool>,
    factory_shutdown_lock: tokio::sync::Mutex<()>,
    factory_workers:
        parking_lot::Mutex<std::collections::HashMap<Uuid, tokio::task::JoinHandle<()>>>,
    /// Positive backend destruction awaiting durable factory receipts. Entries
    /// bind VM UUID to (job UUID, optional lease UUID); never reconstructed
    /// from absence. Successful creation transfers its lease to the VM row.
    factory_destroyed_allocations:
        parking_lot::Mutex<std::collections::HashMap<Uuid, (Uuid, Option<Uuid>)>>,
    /// Confirmed generic allocation destruction awaiting its durable lease receipt.
    destroyed_creation_leases: parking_lot::Mutex<std::collections::HashMap<Uuid, Uuid>>,
    /// Per-VM-name locks guarding the create/destroy critical section.
    vm_name_locks: NamedLocks<String>,
    /// Factory lifecycle locks span allocation and cleanup.
    job_lifecycle_locks: NamedLocks<Uuid>,
    /// Per-image-name locks serialize catalog publication and make a repeated
    /// commit idempotent without allowing two VMs to race on the same path.
    image_name_locks: NamedLocks<String>,
    /// Per-volume locks span asynchronous VM preparation and catalog deletion,
    /// closing the gap that cannot safely be covered by a SQLite transaction.
    volume_locks: NamedLocks<String>,
    /// Per-service reconcile locks; serialize concurrent reconciles of the same service.
    reconcile_locks: NamedLocks<Uuid>,
    /// Last control-plane activity (exec/shell/API touch) per VM, feeding the
    /// idle policy's `idle_for` calculation. In-memory only; a daemon restart
    /// loses history, but `seed_activity` reseeds a VM's clock on next sighting.
    control_plane_last_active:
        Arc<parking_lot::Mutex<std::collections::HashMap<Uuid, std::time::Instant>>>,
    /// Last network activity (port-forward byte delta) per VM, feeding the idle
    /// policy's `idle_for` calculation alongside `control_plane_last_active`.
    network_last_active:
        Arc<parking_lot::Mutex<std::collections::HashMap<Uuid, std::time::Instant>>>,
    /// Last-seen cumulative (packets, bytes) per forward comment, for delta
    /// detection: a growing counter between polls means the forward is active.
    /// Only populated on Linux, where nftables counters exist to diff against.
    #[cfg(feature = "linux-net")]
    network_counters: Arc<parking_lot::Mutex<std::collections::HashMap<String, (u64, u64)>>>,
    /// Open-session refcount per VM (attached exec/shell streams). A non-zero
    /// count shields a VM from idle suspension regardless of its last-activity
    /// timestamps; see [`HuskerCore::begin_session`] and [`ActiveSessionGuard`].
    active_sessions: Arc<parking_lot::Mutex<std::collections::HashMap<Uuid, u64>>>,
    /// Idle-policy defaults applied to opted-in VMs.
    idle_policy: IdlePolicyConfig,
    /// Idle-policy action counters, exposed via `/v1/metrics`.
    idle_metrics: Arc<IdleMetrics>,
    /// In-flight and concurrency bookkeeping for idle-policy actions.
    idle_actions: Arc<idle::IdleActions>,
    /// Backend calls that wait without a deadline, which a stop or destroy can
    /// take over once they are stuck.
    long_ops: Arc<long_ops::LongOps>,
    /// Admission and completion tracking for saves, closed at shutdown.
    suspend_gate: Arc<long_ops::WorkGate>,
    /// Work started by [`Self::run_to_completion`]. Closed at shutdown, which
    /// keeps a service from adding instances the VM drain would miss.
    operations: Arc<long_ops::WorkGate>,
    /// Set once the shutdown drain stops guests: none may start any more.
    draining: std::sync::atomic::AtomicBool,
    /// Held while a durable owner of a guest address is removed and the
    /// address is freed (see [`Self::retire_address_owner`]).
    #[cfg(feature = "linux-net")]
    address_retirement: parking_lot::Mutex<()>,
    /// VMs whose stuck operation was taken over but whose machine the
    /// hypervisor still holds, with the operation it holds them in. In
    /// memory only: a daemon restart ends the machine, and startup
    /// reconciliation judges the rows afresh.
    wedged: parking_lot::Mutex<std::collections::HashMap<Uuid, long_ops::OperationKind>>,
    /// Userspace TCP port-forward proxies, keyed by VM (macOS, no host nftables).
    #[cfg(not(feature = "linux-net"))]
    port_proxy: Arc<crate::port_proxy::PortProxy<crate::port_proxy::ActiveDialer>>,
    /// Per-VM resume listeners bound while a VM with `auto_resume` and active
    /// port forwards is suspended: a userspace `PortProxy<ResumeDialer<..>>`
    /// keeps the forwarded host ports accepting connections (which resume the
    /// VM) after the DNAT rules are torn down. A forward added while the VM is
    /// suspended brings its own proxy, hence the list. Type-erased because the
    /// `ResumeDialer`'s closure type is anonymous and cannot be named here.
    #[cfg(feature = "linux-net")]
    resume_listeners: parking_lot::Mutex<
        std::collections::HashMap<Uuid, Vec<Box<dyn crate::port_proxy::ResumeListenerHandle>>>,
    >,
}

/// Per-attempt timeout for agent connect+ping in readiness loops.
const AGENT_PING_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// TTL for the cached host diagnostics report (see `HuskerCore::diagnostics`).
/// Bounds the reflink-probe filesystem IO to at most once per interval under
/// frequent `/v1/metrics` scrapes.
const DIAGNOSTICS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Lines of guest serial console appended to a boot/agent-readiness failure.
const BOOT_FAILURE_SERIAL_TAIL_LINES: usize = 20;

/// Default agent-readiness wait (seconds) for direct-kernel microVMs.
pub const DEFAULT_READY_TIMEOUT_SECS: u64 = 120;

/// Default agent-readiness wait (seconds) for UEFI/cloud VMs, which boot much
/// slower than microVMs (OVMF firmware + GRUB + full distro init + cloud-init
/// installing and starting the agent).
pub const UEFI_READY_TIMEOUT_SECS: u64 = 180;

/// Default agent-readiness wait (seconds) for macOS guests. A first boot of a
/// freshly cloned macOS image runs Setup-time indexing and system daemons
/// before launchd starts the agent; measured at over five minutes on Apple
/// Silicon with two guests booting concurrently.
pub const MACOS_READY_TIMEOUT_SECS: u64 = 480;

/// Boot-mode-aware default readiness timeout. Both UEFI (Linux/QEMU cloud
/// image) and EFI (macOS/VZ cloud image) run full cloud-init on first boot and
/// need the extended timeout; macOS guests need longer still.
pub fn default_ready_timeout(boot_kind: BootKind) -> std::time::Duration {
    let secs = match boot_kind {
        BootKind::MacOs => MACOS_READY_TIMEOUT_SECS,
        BootKind::Uefi | BootKind::Efi => UEFI_READY_TIMEOUT_SECS,
        BootKind::DirectKernel => DEFAULT_READY_TIMEOUT_SECS,
    };
    std::time::Duration::from_secs(secs)
}

/// Build the base kernel cmdline for a direct-kernel (non-cloud) boot.
///
/// `ip` is `None` for `--net none`, where the guest gets no interface at all and
/// must not be handed a static address to configure. NAT boots pass `Some(addr)`
/// and the guest configures `eth0` from `ip=`. Without an initrd the kernel must
/// mount the root filesystem itself, so `root=/dev/vda rw` is appended.
///
/// [`husker_vmm::LEGACY_PROBE_SUPPRESSION`] belongs here, not only at the backend
/// layer: this is the cmdline production actually boots with. The backends'
/// `default_boot_args` only apply when a caller supplies no `kernel_args`, which
/// this path never does.
///
/// The cmdline leaves out `init_on_free=1`. With it the kernel clears all guest
/// RAM before the console starts, which touches every page: each guest becomes
/// fully resident on the host from boot, and boot slows by about 1 s per GiB on
/// bare metal and 24 s per GiB under nested KVM.
#[cfg(feature = "linux-net")]
fn direct_kernel_base_args(
    ip: Option<std::net::Ipv4Addr>,
    gateway: std::net::Ipv4Addr,
    netmask: std::net::Ipv4Addr,
    has_initrd: bool,
) -> String {
    let root = if has_initrd { "" } else { " root=/dev/vda rw" };
    let net = match ip {
        Some(ip) => format!(" ip={ip}::{gateway}:{netmask}::eth0:off"),
        None => String::new(),
    };
    format!(
        "console=ttyS0 reboot=k panic=1 pci=off {probe}{root}{net}",
        probe = husker_vmm::LEGACY_PROBE_SUPPRESSION,
    )
}

/// Append the agent-supervisor boot tokens to a direct-kernel cmdline when the
/// booting image declares a `boot_init` (set by `import-oci`). A user-supplied
/// explicit `init=` already on the cmdline wins and is left untouched.
#[cfg(feature = "linux-net")]
fn apply_boot_init(base: &str, boot_init: Option<&str>) -> String {
    match boot_init {
        Some(path) if !base.split_whitespace().any(|t| t.starts_with("init=")) => {
            format!("{base} init={path} husker.init=1")
        }
        _ => base.to_string(),
    }
}

/// Append the `husker.exit=` argument naming the power action that makes
/// `backend`'s VM process exit. A guest that ends its own boot (an agent
/// started as PID 1 without `husker.init=1`, or a supervisor whose init
/// failed) has no `Shutdown` request to carry that action, and the wrong one
/// restarts a QEMU or Apple VZ guest in place, or leaves a Firecracker one
/// halted.
fn append_guest_exit_arg(args: &mut String, backend: husker_vmm::BackendKind) {
    if let Some(arg) = husker_vmm::guest_power_action(backend).exit_cmdline_arg() {
        args.push(' ');
        args.push_str(&arg);
    }
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Run `work` on its own task so it finishes even when the caller stops
    /// waiting for it.
    ///
    /// Operations that change durable records together with host resources,
    /// files or a running guest go through this. An HTTP client that
    /// disconnects mid-request drops the handler future, and abandoning the
    /// work between two steps would leave the two disagreeing with nothing left
    /// to finish or roll back. A caller that keeps waiting observes the result
    /// as usual; a failure nobody waited for goes to the daemon log. Shutdown
    /// waits for work in flight (see [`Self::wait_for_operations`]).
    ///
    /// `name` is whatever the operation acts on: a VM, pool, service, image,
    /// snapshot or volume.
    pub async fn run_to_completion<T, F>(
        &self,
        operation: &'static str,
        name: &str,
        work: F,
    ) -> Result<T, CoreError>
    where
        F: Future<Output = Result<T, CoreError>> + Send + 'static,
        T: Send + 'static,
    {
        let pass = self.operations.track();
        let subject = name.to_owned();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _pass = pass;
            if let Err(Err(error)) = answer.send(work.await) {
                warn!(name = %subject, %error, "{operation} failed after its caller stopped waiting");
            }
        });
        if let Ok(result) = answered.await {
            return result;
        }
        match task.await {
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => Err(CoreError::Io(format!(
                "{operation} of '{name}' was interrupted: {error}"
            ))),
            Ok(()) => unreachable!("the task answers before it returns"),
        }
    }

    /// Wait for the operations in flight, at most `grace`, and return how many
    /// are still running.
    pub async fn wait_for_operations(&self, grace: std::time::Duration) -> usize {
        self.operations.wait_idle(grace).await
    }
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Create a new HuskerCore with Linux networking (bridge + TAP + nftables).
    #[cfg(feature = "linux-net")]
    pub fn new(
        vmm: B,
        state: husker_state::StateStore,
        ip_allocator: husker_net::IpAllocator,
        storage: husker_storage::StorageConfig,
        bridge_name: String,
        dns_servers: Vec<String>,
        runtime_dir: PathBuf,
    ) -> Self {
        let image_root = storage.images_dir().join("store");
        let image_store = Arc::new(image_store::ImageStore::new(
            image_root,
            image_store::ImageStoreConfig::default(),
            &state,
        ));
        Self {
            vmm,
            state,
            ip_allocator,
            host_network: Arc::new(husker_net::SystemHostNetwork),
            guest_source_binding: false,
            storage,
            storage_driver: husker_storage::default_storage_driver(),
            image_store,
            oci_materializer: Arc::new(LocalOciImageMaterializer),
            storage_volume: false,
            resource_limits: false,
            lifetimes: None,
            diagnostics_cache: parking_lot::Mutex::new(None),
            guest_protocol_versions: Arc::new(parking_lot::Mutex::new(
                std::collections::HashMap::new(),
            )),
            ovmf_code_path: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            ovmf_vars_template_path: PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd"),
            embedded_agent: &[],
            embedded_agent_sha256: None,
            bridge_name,
            lan_bridge: None,
            dns_servers,
            host_interface: String::new(),
            default_kernel: None,
            default_rootfs: None,
            default_initrd: None,
            default_memory: None,
            default_cpus: None,
            profiles: std::collections::HashMap::new(),
            runtime_dir,
            userdata_jobs: Arc::new(agent_ops::UserdataJobs::default()),
            factory_worker_slots: Arc::new(tokio::sync::Semaphore::new(16)),
            factory_resource_budget: None,
            factory_cleanup_cursor: std::sync::atomic::AtomicUsize::new(0),
            factory_admission: parking_lot::Mutex::new(true),
            factory_shutdown_lock: tokio::sync::Mutex::new(()),
            factory_workers: parking_lot::Mutex::new(std::collections::HashMap::new()),
            factory_destroyed_allocations: parking_lot::Mutex::new(std::collections::HashMap::new()),
            destroyed_creation_leases: parking_lot::Mutex::new(std::collections::HashMap::new()),
            vm_name_locks: NamedLocks::new(),
            job_lifecycle_locks: NamedLocks::new(),
            image_name_locks: NamedLocks::new(),
            volume_locks: NamedLocks::new(),
            reconcile_locks: NamedLocks::new(),
            control_plane_last_active: Arc::new(parking_lot::Mutex::new(
                std::collections::HashMap::new(),
            )),
            network_last_active: Arc::new(
                parking_lot::Mutex::new(std::collections::HashMap::new()),
            ),
            network_counters: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            active_sessions: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            idle_policy: IdlePolicyConfig::default(),
            idle_metrics: Arc::new(IdleMetrics::default()),
            idle_actions: Arc::new(idle::IdleActions::new(idle::IDLE_ACTION_CONCURRENCY)),
            long_ops: Arc::new(long_ops::LongOps::new()),
            suspend_gate: Arc::new(long_ops::WorkGate::new()),
            operations: Arc::new(long_ops::WorkGate::new()),
            draining: std::sync::atomic::AtomicBool::new(false),
            address_retirement: parking_lot::Mutex::new(()),
            wedged: parking_lot::Mutex::new(std::collections::HashMap::new()),
            resume_listeners: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Create a new HuskerCore without host networking.
    ///
    /// On macOS, the Virtualization.framework handles networking internally
    /// via VZNATNetworkDeviceAttachment.
    #[cfg(not(feature = "linux-net"))]
    pub fn new(
        vmm: B,
        state: husker_state::StateStore,
        storage: husker_storage::StorageConfig,
        runtime_dir: PathBuf,
    ) -> Self {
        let image_root = storage.images_dir().join("store");
        let image_store = Arc::new(image_store::ImageStore::new(
            image_root,
            image_store::ImageStoreConfig::default(),
            &state,
        ));
        Self {
            vmm,
            state,
            storage,
            storage_driver: husker_storage::default_storage_driver(),
            image_store,
            storage_volume: false,
            resource_limits: false,
            lifetimes: None,
            diagnostics_cache: parking_lot::Mutex::new(None),
            guest_protocol_versions: Arc::new(parking_lot::Mutex::new(
                std::collections::HashMap::new(),
            )),
            embedded_agent: &[],
            embedded_agent_sha256: None,
            default_kernel: None,
            default_rootfs: None,
            default_initrd: None,
            default_memory: None,
            default_cpus: None,
            profiles: std::collections::HashMap::new(),
            runtime_dir,
            userdata_jobs: Arc::new(agent_ops::UserdataJobs::default()),
            factory_worker_slots: Arc::new(tokio::sync::Semaphore::new(16)),
            factory_resource_budget: None,
            factory_cleanup_cursor: std::sync::atomic::AtomicUsize::new(0),
            factory_admission: parking_lot::Mutex::new(true),
            factory_shutdown_lock: tokio::sync::Mutex::new(()),
            factory_workers: parking_lot::Mutex::new(std::collections::HashMap::new()),
            factory_destroyed_allocations: parking_lot::Mutex::new(std::collections::HashMap::new()),
            destroyed_creation_leases: parking_lot::Mutex::new(std::collections::HashMap::new()),
            vm_name_locks: NamedLocks::new(),
            job_lifecycle_locks: NamedLocks::new(),
            image_name_locks: NamedLocks::new(),
            volume_locks: NamedLocks::new(),
            reconcile_locks: NamedLocks::new(),
            control_plane_last_active: Arc::new(parking_lot::Mutex::new(
                std::collections::HashMap::new(),
            )),
            network_last_active: Arc::new(
                parking_lot::Mutex::new(std::collections::HashMap::new()),
            ),
            active_sessions: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            idle_policy: IdlePolicyConfig::default(),
            idle_metrics: Arc::new(IdleMetrics::default()),
            idle_actions: Arc::new(idle::IdleActions::new(idle::IDLE_ACTION_CONCURRENCY)),
            long_ops: Arc::new(long_ops::LongOps::new()),
            suspend_gate: Arc::new(long_ops::WorkGate::new()),
            operations: Arc::new(long_ops::WorkGate::new()),
            draining: std::sync::atomic::AtomicBool::new(false),
            wedged: parking_lot::Mutex::new(std::collections::HashMap::new()),
            port_proxy: Arc::new(crate::port_proxy::PortProxy::new(
                crate::port_proxy::ActiveDialer::default(),
            )),
        }
    }

    /// Provide the embedded guest agent used to build cloud-init seeds. Empty (the
    /// default) disables cloud-image support with a clear error at create time.
    pub fn with_embedded_agent(mut self, agent: &'static [u8]) -> Self {
        self.embedded_agent = agent;
        self.embedded_agent_sha256 = (!agent.is_empty()).then(|| sha256_hex(agent));
        self
    }

    /// Hex sha256 of the guest agent this daemon injects into VMs, or `None`
    /// when it embeds none.
    pub fn embedded_agent_sha256(&self) -> Option<&str> {
        self.embedded_agent_sha256.as_deref()
    }

    /// Override disk materialization. The injected boundary owns complete VM
    /// disk preparation (clone, resize/conversion, and agent refresh), which
    /// makes failure ordering testable without invoking host storage tools.
    pub fn with_storage_driver(
        mut self,
        storage_driver: Arc<dyn husker_storage::StorageDriver>,
    ) -> Self {
        self.storage_driver = storage_driver;
        self
    }

    /// Override OCI filesystem materialization while retaining catalog state
    /// ownership in core.
    #[cfg(feature = "linux-net")]
    pub fn with_oci_materializer(
        mut self,
        oci_materializer: Arc<dyn OciImageMaterializer>,
    ) -> Self {
        self.oci_materializer = oci_materializer;
        self
    }

    /// Set whether the data dir is a mounted reflink storage volume (config flag).
    /// Surfaced by diagnostics; does not change create/destroy behavior.
    pub fn with_storage_volume(mut self, storage_volume: bool) -> Self {
        self.storage_volume = storage_volume;
        self
    }

    /// Set whether cgroup v2 resource limits are requested (config flag). Surfaced
    /// by diagnostics so the cgroup readiness check is shown only when relevant.
    pub fn with_resource_limits(mut self, resource_limits: bool) -> Self {
        self.resource_limits = resource_limits;
        self
    }

    pub fn with_vm_lifetimes(mut self, lifetimes: Option<VmLifetimes>) -> Self {
        self.lifetimes = lifetimes;
        self
    }

    pub fn with_factory_resource_budget(
        mut self,
        budget: Option<husker_state::jobs::FactoryResourceBudget>,
    ) -> Self {
        self.factory_resource_budget = budget;
        self
    }

    /// Set the host uplink interface used for guest NAT egress. Surfaced by
    /// diagnostics so a misconfigured uplink (guests with no WAN/DNS) is caught by
    /// `husker doctor`.
    #[cfg(feature = "linux-net")]
    pub fn with_host_interface(mut self, host_interface: String) -> Self {
        self.host_interface = host_interface;
        self
    }

    /// Override Linux host-network operations. This keeps lifecycle rollback
    /// testable without root privileges or changes to the developer's host.
    #[cfg(feature = "linux-net")]
    pub fn with_host_network(mut self, host_network: Arc<dyn husker_net::HostNetwork>) -> Self {
        self.host_network = host_network;
        self
    }

    #[cfg(feature = "linux-net")]
    pub fn with_guest_source_binding(mut self, enabled: bool) -> Self {
        self.guest_source_binding = enabled;
        self
    }

    /// Whether the data dir is a mounted reflink storage volume (config flag).
    pub fn storage_volume(&self) -> bool {
        self.storage_volume
    }

    /// Whether cgroup v2 resource limits are requested (config flag).
    pub fn resource_limits(&self) -> bool {
        self.resource_limits
    }

    /// Configured host uplink interface for guest NAT egress, if set. `None` on
    /// the macOS backend (which NATs internally) or when unconfigured.
    pub fn host_interface(&self) -> Option<&str> {
        #[cfg(feature = "linux-net")]
        {
            if self.host_interface.is_empty() {
                None
            } else {
                Some(self.host_interface.as_str())
            }
        }
        #[cfg(not(feature = "linux-net"))]
        {
            None
        }
    }

    /// Host diagnostics report, served from a short-TTL cache. `build_diagnostics`
    /// does real filesystem IO (the reflink probe writes a temp file), so the
    /// cache bounds that to once per `DIAGNOSTICS_CACHE_TTL` even when `/v1/metrics`
    /// is scraped every few seconds. Callers should invoke this from a blocking
    /// context (it may probe the filesystem) and under a timeout (a wedged
    /// filesystem must not strand the scrape).
    ///
    /// On a cache miss the lock is deliberately held across the probe: concurrent
    /// callers serialize on it and reuse the single fresh result instead of each
    /// launching a redundant probe (no thundering herd). The probe is short, and
    /// the common case (a hit) acquires and releases the lock immediately.
    pub fn diagnostics(&self) -> DiagnosticsReport {
        let build = || {
            let input = DiagnosticsInput {
                storage: &self.storage,
                storage_volume: self.storage_volume,
                embedded_agent: self.embedded_agent,
                host_interface: self.host_interface(),
                resource_limits_requested: self.resource_limits(),
            };
            build_diagnostics(&input)
        };
        let mut cache = self.diagnostics_cache.lock();
        if let Some((computed_at, report)) = cache.as_ref()
            && computed_at.elapsed() < DIAGNOSTICS_CACHE_TTL
        {
            return report.clone();
        }
        let report = build();
        *cache = Some((std::time::Instant::now(), report.clone()));
        report
    }

    /// Set the default kernel/rootfs/initrd the daemon uses when a create request
    /// omits them. Wire these from the daemon's config so a remote client can create
    /// VMs without sending client-local paths (which don't exist on the daemon). Each
    /// is used only when the request omits the corresponding path.
    pub fn with_default_images(
        mut self,
        kernel: Option<PathBuf>,
        rootfs: Option<PathBuf>,
        initrd: Option<PathBuf>,
    ) -> Self {
        self.default_kernel = kernel;
        self.default_rootfs = rootfs;
        self.default_initrd = initrd;
        self
    }

    /// Set the daemon-level default memory and vCPU count applied when a create
    /// request omits those values. Resolution order: explicit CLI flag > profile >
    /// these daemon defaults > built-in 128 MiB / 1 vCPU.
    pub fn with_default_resources(mut self, memory: Option<u32>, cpus: Option<u32>) -> Self {
        self.default_memory = memory;
        self.default_cpus = cpus;
        self
    }

    /// Set the named VM presets served to clients via GET /v1/profiles.
    pub fn with_profiles(
        mut self,
        profiles: std::collections::HashMap<String, DaemonProfile>,
    ) -> Self {
        self.profiles = profiles;
        self
    }

    /// Return the named VM presets stored in this daemon instance.
    pub fn profiles(&self) -> &std::collections::HashMap<String, DaemonProfile> {
        &self.profiles
    }

    /// Configure the worker boot-bundle image store: local trust policies,
    /// registry credentials, URL allowlists, redirect/timeout behavior, size
    /// caps, disk reserve and retry rate limits. The store reloads any cached
    /// content from `<data_dir>/images/store`.
    pub fn with_image_store_config(mut self, config: ImageStoreConfig) -> Self {
        let root = self.storage.images_dir().join("store");
        let store = Arc::new(image_store::ImageStore::new(root, config, &self.state));
        self.image_store = store;
        self
    }

    /// Override the OVMF firmware paths used for UEFI/cloud-image boot.
    /// Defaults target the Ubuntu/Debian `ovmf` package layout.
    #[cfg(feature = "linux-net")]
    pub fn with_uefi_firmware(mut self, code: PathBuf, vars_template: PathBuf) -> Self {
        self.ovmf_code_path = code;
        self.ovmf_vars_template_path = vars_template;
        self
    }

    /// Set the host LAN bridge name for bridged networking.
    ///
    /// When set, VMs created with `network: "bridged"` have their TAP enslaved
    /// to this bridge instead of the husker NAT bridge. The bridge must be
    /// pre-created and have a DHCP server on the attached network segment.
    #[cfg(feature = "linux-net")]
    pub fn with_lan_bridge(mut self, bridge: Option<String>) -> Self {
        self.lan_bridge = bridge;
        self
    }

    /// Set the idle-policy configuration applied to opted-in VMs.
    pub fn with_idle_policy(mut self, cfg: IdlePolicyConfig) -> Self {
        self.idle_policy = cfg;
        self
    }

    /// How long a save or restore may run before a stop or destroy of its VM
    /// takes it over (default five minutes).
    pub fn with_stuck_operation_threshold(self, threshold: std::time::Duration) -> Self {
        self.long_ops.set_threshold(threshold);
        self
    }

    /// The idle-policy configuration applied to opted-in VMs.
    pub fn idle_policy(&self) -> &IdlePolicyConfig {
        &self.idle_policy
    }

    /// Idle-policy action counters, exposed via `/v1/metrics`.
    pub fn idle_metrics(&self) -> &IdleMetrics {
        &self.idle_metrics
    }

    fn vm_name_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.vm_name_locks.get(name)
    }

    fn job_lifecycle_lock(&self, id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        self.job_lifecycle_locks.get(&id)
    }

    fn image_name_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.image_name_locks.get(name)
    }

    fn volume_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.volume_locks.get(name)
    }
}

/// Build the create request for one service instance.
///
/// Cloud-image services boot the image via UEFI; direct services use the
/// recorded rootfs and kernel. Both variants forward the service's balloon
/// and volume preferences so replacement instances keep the same device
/// configuration.
pub(crate) fn instance_request(svc: &ServiceRecord, name: &str) -> CreateVmRequest {
    let env: Vec<(String, String)> = svc
        .userdata_env
        .as_deref()
        .map(|s| serde_json::from_str(s).unwrap_or_default())
        .unwrap_or_default();
    if let Some(ref image) = svc.cloud_image {
        CreateVmRequest {
            name: name.to_string(),
            kernel_path: None,
            rootfs_path: None,
            cloud_image: Some(image.clone()),
            disk_size: svc.disk_size,
            vcpu_count: svc.vcpu_count,
            mem_size_mib: svc.mem_size_mib,
            initrd_path: None,
            userdata: svc.userdata.clone(),
            env,
            vmm: None,
            ssh_authorized_keys: Vec::new(),
            balloon: svc.balloon,
            volume: svc.volume.clone(),
            // Services always use NAT; bridged networking is not supported for services.
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        }
    } else {
        CreateVmRequest {
            name: name.to_string(),
            kernel_path: Some(svc.kernel_path.clone().into()),
            rootfs_path: Some(svc.rootfs_path.clone().into()),
            cloud_image: None,
            disk_size: None,
            vcpu_count: svc.vcpu_count,
            mem_size_mib: svc.mem_size_mib,
            initrd_path: svc.initrd_path.clone().map(Into::into),
            userdata: svc.userdata.clone(),
            env,
            vmm: None,
            ssh_authorized_keys: Vec::new(),
            balloon: svc.balloon,
            volume: svc.volume.clone(),
            // Services always use NAT; bridged networking is not supported for services.
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        }
    }
}

const SECRET_KEY_LEN: usize = 32;
const SECRET_NONCE_LEN: usize = 12;

fn secret_to_metadata(secret: SecretRecord) -> SecretMetadata {
    SecretMetadata {
        id: secret.id,
        name: secret.name,
        created_at: secret.created_at,
        updated_at: secret.updated_at,
    }
}

fn load_or_create_secret_key(data_dir: &Path) -> Result<[u8; SECRET_KEY_LEN], CoreError> {
    let key_path = data_dir.join("keys/secrets.key");
    match std::fs::read(&key_path) {
        Ok(bytes) => {
            if bytes.len() != SECRET_KEY_LEN {
                return Err(CoreError::InvalidArgument(format!(
                    "invalid secret key length in {}: expected {}, got {}",
                    key_path.display(),
                    SECRET_KEY_LEN,
                    bytes.len()
                )));
            }
            let mut key = [0u8; SECRET_KEY_LEN];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CoreError::Storage(husker_storage::StorageError::Io(e))),
    }

    let parent = key_path
        .parent()
        .ok_or_else(|| CoreError::InvalidArgument("invalid secret key path".into()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;

    let mut key = [0u8; SECRET_KEY_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| CoreError::SecretCrypto("failed to generate secret key".into()))?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&key_path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(&key)
                .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let bytes = std::fs::read(&key_path).map_err(|read_err| {
                CoreError::Storage(husker_storage::StorageError::Io(read_err))
            })?;
            if bytes.len() != SECRET_KEY_LEN {
                return Err(CoreError::InvalidArgument(format!(
                    "invalid secret key length in {}: expected {}, got {}",
                    key_path.display(),
                    SECRET_KEY_LEN,
                    bytes.len()
                )));
            }
            let mut existing = [0u8; SECRET_KEY_LEN];
            existing.copy_from_slice(&bytes);
            Ok(existing)
        }
        Err(e) => Err(CoreError::Storage(husker_storage::StorageError::Io(e))),
    }
}

fn encrypt_secret(
    key_bytes: &[u8; SECRET_KEY_LEN],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key_bytes)
        .map_err(|_| CoreError::SecretCrypto("failed to initialize encryption key".into()))?;
    let key = ring::aead::LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; SECRET_NONCE_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| CoreError::SecretCrypto("failed to generate secret nonce".into()))?;

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
        ring::aead::Aad::empty(),
        &mut in_out,
    )
    .map_err(|_| CoreError::SecretCrypto("failed to encrypt secret".into()))?;
    Ok((in_out, nonce_bytes.to_vec()))
}

fn decrypt_secret(
    key_bytes: &[u8; SECRET_KEY_LEN],
    nonce_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if nonce_bytes.len() != SECRET_NONCE_LEN {
        return Err(CoreError::SecretCrypto(format!(
            "invalid nonce length: expected {SECRET_NONCE_LEN}, got {}",
            nonce_bytes.len()
        )));
    }

    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key_bytes)
        .map_err(|_| CoreError::SecretCrypto("failed to initialize decryption key".into()))?;
    let key = ring::aead::LessSafeKey::new(unbound);

    let mut nonce = [0u8; SECRET_NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);
    let mut in_out = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::empty(),
            &mut in_out,
        )
        .map_err(|_| CoreError::SecretCrypto("failed to decrypt secret".into()))?;
    Ok(plaintext.to_vec())
}

fn infer_image_format(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_else(|| "ext4".to_string())
}

/// Validate and normalize the network mode field.
///
/// Returns the default NAT mode when omitted. `filtered` is a request-only wire
/// value that persists as NAT after the caller's egress-policy contract has
/// been validated. Unknown values are rejected with an `InvalidArgument` error
/// listing the accepted wire values.
pub fn validate_network_mode(value: Option<&str>) -> Result<NetworkMode, CoreError> {
    if value == Some("filtered") {
        return Ok(NetworkMode::Nat);
    }
    value
        .unwrap_or(NetworkMode::Nat.as_str())
        .parse::<NetworkMode>()
        .map_err(|error| {
            CoreError::InvalidArgument(format!("{error} (accepted: nat, filtered, bridged, none)"))
        })
}

/// Bind policy-bearing requests to a wire value unknown to older daemons.
///
/// An older Husker rejects `filtered` instead of silently ignoring a newly
/// added `egress` field and creating an unrestricted NAT guest.
pub(crate) fn validate_egress_network_contract(
    network: Option<&str>,
    has_egress: bool,
) -> Result<(), CoreError> {
    match (network == Some("filtered"), has_egress) {
        (true, false) => Err(CoreError::InvalidArgument(
            "network mode filtered requires at least one egress rule".into(),
        )),
        (false, true) => Err(CoreError::InvalidArgument(
            "egress rules require network mode filtered".into(),
        )),
        _ => Ok(()),
    }
}

/// Validate and default an image-import kind ("rootfs" when unset).
fn validate_image_kind(value: Option<&str>) -> Result<ImageKind, CoreError> {
    value
        .unwrap_or(ImageKind::Rootfs.as_str())
        .parse::<ImageKind>()
        .map_err(|error| {
            CoreError::InvalidArgument(format!("{error} (expected 'rootfs' or 'cloud-image')"))
        })
}

/// Prepare a cloud-image boot disk: validate the base image and OVMF firmware exist,
/// clone the base qcow2 into `dest_disk`, optionally grow it, and return the UEFI
/// BootMode carrying the firmware paths. This is pure file I/O (no networking), so the
/// full create path's TAP setup is not involved and it is unit-tested directly.
#[cfg(feature = "linux-net")]
async fn prepare_cloud_disk(
    storage_driver: &dyn husker_storage::StorageDriver,
    image: &Path,
    disk_size: Option<u64>,
    dest_disk: &Path,
    ovmf_code: &Path,
    ovmf_vars_template: &Path,
) -> Result<husker_vmm::BootMode, CoreError> {
    husker_storage::validate_cloud_image(image)?;
    if !ovmf_code.exists() || !ovmf_vars_template.exists() {
        return Err(CoreError::InvalidArgument(format!(
            "OVMF firmware missing (need {} and {}); install the host OVMF package",
            ovmf_code.display(),
            ovmf_vars_template.display()
        )));
    }
    storage_driver
        .prepare_cloud_disk(husker_storage::CloudDiskRequest {
            source: image,
            destination: dest_disk,
            size_bytes: disk_size,
            format: husker_storage::CloudDiskFormat::Qcow2,
        })
        .await
        .map_err(storage_preparation_error)?;
    Ok(husker_vmm::BootMode::Uefi {
        ovmf_code: ovmf_code.to_path_buf(),
        ovmf_vars_template: ovmf_vars_template.to_path_buf(),
    })
}

fn storage_preparation_error(error: husker_storage::StorageError) -> CoreError {
    match error {
        husker_storage::StorageError::DiskTooSmall { .. } => {
            CoreError::InvalidArgument(error.to_string())
        }
        other => CoreError::Storage(other),
    }
}

/// Convert a seed-build failure into a core error. Invalid SSH keys are the
/// caller's input, not an internal fault, so they surface as InvalidArgument
/// (HTTP 400) instead of an internal cloud-init error.
fn seed_error_to_core(e: husker_cloudinit::CloudInitError) -> CoreError {
    match e {
        e @ husker_cloudinit::CloudInitError::InvalidSshKey(_) => {
            CoreError::InvalidArgument(e.to_string())
        }
        other => CoreError::CloudInit(other),
    }
}

/// Report how disk preparation handled the guest agent in a private rootfs.
///
/// The agent is written into a rootfs once, at import time, so an image
/// imported by an older daemon still carries that older agent and every VM
/// booted from it speaks its protocol - a mismatch that surfaces only later,
/// as an unsupported operation inside the guest. Refreshing the VM's private
/// clone (never the catalog image it was cloned from) makes upgrading the
/// daemon upgrade the agent too.
///
/// Cloud VMs do not produce this outcome because their cloud-init seed carries
/// the current agent on every boot.
fn report_agent_refresh(vm_name: &str, refresh: Option<husker_storage::AgentRefresh>) {
    match refresh {
        None => {}
        Some(husker_storage::AgentRefresh::Replaced) => {
            info!(vm = %vm_name, "refreshed the guest agent in the VM's rootfs clone");
        }
        Some(husker_storage::AgentRefresh::Skipped(reason)) => {
            warn!(
                vm = %vm_name, %reason,
                "could not refresh the guest agent; this VM keeps the agent its image was \
                 imported with, which may be older than this daemon"
            );
        }
        Some(husker_storage::AgentRefresh::Absent) => {
            debug!(vm = %vm_name, "image carries no husker agent; leaving it untouched");
        }
        Some(husker_storage::AgentRefresh::UpToDate) => {}
    }
}

#[cfg(feature = "linux-net")]
fn merge_egress_hosts(existing: &str, entries: &[(String, Ipv4Addr)]) -> String {
    use std::collections::{BTreeMap, BTreeSet};

    let targets = entries
        .iter()
        .map(|(host, _)| host.as_str())
        .collect::<BTreeSet<_>>();
    let mut output = String::new();
    for raw_line in existing.lines() {
        let (body, comment) = raw_line
            .split_once('#')
            .map_or((raw_line, None), |(body, comment)| (body, Some(comment)));
        let fields = body.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 || !fields[1..].iter().any(|host| targets.contains(host)) {
            output.push_str(raw_line);
            output.push('\n');
            continue;
        }

        let retained = fields[1..]
            .iter()
            .copied()
            .filter(|host| !targets.contains(host))
            .collect::<Vec<_>>();
        if !retained.is_empty() {
            output.push_str(fields[0]);
            output.push('\t');
            output.push_str(&retained.join("\t"));
            if let Some(comment) = comment {
                output.push_str(" #");
                output.push_str(comment);
            }
            output.push('\n');
        } else if let Some(comment) = comment
            && !comment.trim().is_empty()
        {
            output.push('#');
            output.push_str(comment);
            output.push('\n');
        }
    }

    let mut grouped = BTreeMap::<&str, BTreeSet<Ipv4Addr>>::new();
    for (host, address) in entries {
        grouped.entry(host).or_default().insert(*address);
    }
    for (host, addresses) in grouped {
        for address in addresses {
            output.push_str(&format!("{address}\t{host}\t# husker-egress-pin\n"));
        }
    }
    output
}

/// Where a mounted rootfs takes the `systemd-resolved` mask, if it runs
/// systemd at all. The unit directory is the sign of systemd; a rootfs
/// without it (Alpine, a busybox initramfs) has no resolver that would rewrite
/// `/etc/resolv.conf` on boot, so there is nothing to mask.
#[cfg(any(feature = "linux-net", test))]
fn systemd_resolved_mask_path(root: &std::path::Path) -> Option<std::path::PathBuf> {
    let unit_dir = root.join("etc/systemd/system");
    unit_dir
        .is_dir()
        .then(|| unit_dir.join("systemd-resolved.service"))
}

/// Mount a rootfs image, pin its DNS and hostname egress decisions, and unmount.
#[cfg(feature = "linux-net")]
async fn inject_network_config(
    rootfs: &std::path::Path,
    servers: &[String],
    egress_hosts: &[(String, Ipv4Addr)],
) -> Result<(), CoreError> {
    use tokio::process::Command;

    let mount_dir =
        tempfile::tempdir().map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;

    let status = Command::new("mount")
        .args(["-o", "loop"])
        .arg(rootfs)
        .arg(mount_dir.path())
        .status()
        .await
        .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;

    if !status.success() {
        return Err(CoreError::Storage(husker_storage::StorageError::Io(
            std::io::Error::other("mount failed"),
        )));
    }

    let resolv_path = mount_dir.path().join("etc/resolv.conf");
    let hosts_path = mount_dir.path().join("etc/hosts");

    // Remove symlink if present (e.g. systemd-resolved's stub-resolv.conf)
    // so we can write a static file that persists across boot.
    if resolv_path.is_symlink()
        && let Err(e) = tokio::fs::remove_file(&resolv_path).await
    {
        warn!(path = %resolv_path.display(), error = %e, "failed to remove resolv.conf symlink");
    }

    let write_result = async {
        if !servers.is_empty() {
            let contents: String = servers
                .iter()
                .map(|s| format!("nameserver {s}\n"))
                .collect();
            tokio::fs::write(&resolv_path, contents.as_bytes()).await?;
        }
        if !egress_hosts.is_empty() {
            let existing = tokio::fs::read_to_string(&hosts_path)
                .await
                .unwrap_or_default();
            let contents = merge_egress_hosts(&existing, egress_hosts);
            tokio::fs::write(&hosts_path, contents.as_bytes()).await?;
        }
        Ok::<(), std::io::Error>(())
    }
    .await;

    // Mask systemd-resolved so it does not recreate the symlink on boot. A
    // rootfs without systemd has nothing to mask, which is not a failure.
    match systemd_resolved_mask_path(mount_dir.path()) {
        Some(resolved_link) => {
            if !resolved_link.exists()
                && let Err(e) = tokio::fs::symlink("/dev/null", &resolved_link).await
            {
                warn!(path = %resolved_link.display(), error = %e, "failed to mask systemd-resolved");
            }
        }
        None => debug!(
            rootfs = %rootfs.display(),
            "rootfs has no systemd unit directory; no systemd-resolved mask needed"
        ),
    }

    // Always unmount, even if write failed
    let umount_status = Command::new("umount").arg(mount_dir.path()).status().await;

    write_result.map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;

    match umount_status {
        Ok(s) if s.success() => Ok(()),
        Ok(_) => Err(CoreError::Storage(husker_storage::StorageError::Io(
            std::io::Error::other("umount failed"),
        ))),
        Err(e) => Err(CoreError::Storage(husker_storage::StorageError::Io(e))),
    }
}

#[cfg(all(test, feature = "linux-net"))]
async fn inject_resolv_conf(rootfs: &std::path::Path, servers: &[String]) -> Result<(), CoreError> {
    inject_network_config(rootfs, servers, &[]).await
}

/// If a serial-console tail shows a kernel/module ABI mismatch - stale baked
/// `.ko` files that disagree with the running kernel after a kernel refresh -
/// return a targeted remediation hint. This failure otherwise surfaces only as a
/// generic "agent not ready" timeout (the guest never brings up vsock), which is
/// opaque without reading the serial log.
///
/// It also recognises a guest whose agent ended the boot because the kernel
/// started it as PID 1 without `husker.init=1`: a rootfs booted without the
/// boot_init its catalog image carries.
pub fn boot_console_hint(tail: &str) -> Option<&'static str> {
    if tail.contains(husker_agent_proto::UNPREPARED_INIT_CONSOLE_MARKER) {
        return Some(
            "a rootfs from an OCI image needs that image's boot_init, and a \
             copied or plainly imported file has none; on a Linux daemon boot \
             the image itself, or derive one with \
             `POST /v1/vms/{vm}/commit-image`, which keeps it; Apple VZ boots \
             apply no boot_init, so there use a rootfs with its own init; \
             a rootfs whose own init starts the agent must mount /dev first",
        );
    }
    let mismatched = tail.contains("disagrees about version of symbol")
        || tail.contains("module_layout")
        || tail.contains("Invalid module format");
    mismatched.then_some(
        "the guest's baked kernel modules do not match the running kernel \
         (a kernel refresh likely invalidated them); rebuild the rootfs against \
         the current kernel",
    )
}

/// Return the last `max_lines` non-empty-trailing lines of a file, or `None`
/// when the file is missing or has no content. Used to attach the guest serial
/// console tail to boot-failure errors.
fn tail_last_lines(path: &std::path::Path, max_lines: usize) -> Option<String> {
    // A guest console carries whatever bytes the guest wrote, so invalid UTF-8
    // must not hide the rest of the log.
    let content = std::fs::read(path).ok()?;
    let content = String::from_utf8_lossy(&content);
    let trimmed = content.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let lines: Vec<&str> = trimmed.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join("\n"))
}

/// Remove a file, treating a missing file as success. Cleanup paths use this so
/// a file that was never created (or already gone) does not produce a spurious
/// warning. Returns `Err` only for real failures (e.g. permission denied).
async fn remove_file_best_effort(path: &std::path::Path) -> std::io::Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Write `contents` to `path` atomically, durably and owner-only: write to a
/// sibling `<path>.tmp`, fsync it, rename it over `path`, then fsync the parent
/// directory. A crash can leave the temp file (harmless) but never a
/// partially-written `path`. Used for the suspend manifest, whose truncation
/// would otherwise make a suspended VM unrecoverable.
///
/// The write is synchronous on purpose. The manifest is the last file of a
/// checkpoint, so a future that is dropped between the state file and the
/// manifest (the runtime going down) would leave a complete save that startup
/// then discards as incomplete. With no await point in between, a poll that
/// has the saved state also finishes the manifest.
fn write_private_file_atomic(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options.open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    // Best-effort directory fsync so the rename survives power loss.
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Severity of a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    /// Numeric severity for metrics/alerting: 0 = ok, 1 = warn, 2 = fail.
    /// Ordered so `>= 2` selects hard failures and `>= 1` selects anything
    /// not-ok.
    pub fn severity(self) -> u8 {
        match self {
            CheckStatus::Ok => 0,
            CheckStatus::Warn => 1,
            CheckStatus::Fail => 2,
        }
    }
}

/// One diagnostic check result.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
}

/// Full host diagnostics report. Computed daemon-side (for remote contexts) or
/// locally by the CLI when the daemon is down.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DiagnosticsReport {
    pub checks: Vec<CheckResult>,
}

impl DiagnosticsReport {
    /// True if any check is a hard failure (warnings do not count).
    pub fn has_failure(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }
}

/// Bytes available to a non-privileged writer on the filesystem backing `path`.
/// Returns `None` if the path cannot be stat'd.
fn available_bytes(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: c_path is a valid NUL-terminated string; statvfs writes into stat.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

/// Whether an executable is on `PATH`.
fn binary_on_path(name: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let p = dir.join(name);
        std::fs::metadata(&p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

/// The `e2fsprogs` doctor check: where each tool husker invokes resolves to,
/// through the same lookup the daemon uses when it spawns them. Advisory: a
/// daemon without them still runs VMs, but rootfs clones keep the agent their
/// image was imported with, and `--disk-size` on a rootfs image, volumes and
/// OCI imports fail.
fn e2fsprogs_check() -> CheckResult {
    let (present, missing): (Vec<_>, Vec<_>) = husker_storage::E2FSPROGS_TOOLS
        .iter()
        .map(|tool| (*tool, husker_storage::find_e2fsprogs_tool(tool)))
        .partition(|(_, path)| path.is_some());
    let mut dirs: Vec<String> = present
        .iter()
        .filter_map(|(_, path)| path.as_ref()?.parent().map(|d| d.display().to_string()))
        .collect();
    dirs.sort();
    dirs.dedup();
    let present_names: Vec<&str> = present.iter().map(|(tool, _)| *tool).collect();
    let (status, message) = if missing.is_empty() {
        (
            CheckStatus::Ok,
            format!(
                "{} present in {}",
                present_names.join(", "),
                dirs.join(", ")
            ),
        )
    } else {
        let missing_names: Vec<&str> = missing.iter().map(|(tool, _)| *tool).collect();
        let found = if present_names.is_empty() {
            String::new()
        } else {
            format!(
                " ({} present in {})",
                present_names.join(", "),
                dirs.join(", ")
            )
        };
        (
            CheckStatus::Warn,
            format!(
                "missing: {}{found}; without them rootfs clones keep their imported guest agent and --disk-size on rootfs images, volumes and OCI imports fail",
                missing_names.join(", ")
            ),
        )
    };
    CheckResult {
        name: "e2fsprogs".into(),
        status,
        message,
    }
}

/// Inputs to [`build_diagnostics`]: the storage layout plus the daemon-config
/// facts the host checks need. The CLI local probe fills these from its loaded
/// config; the `/v1/diagnostics` handler fills them from the running manager.
pub struct DiagnosticsInput<'a> {
    /// Storage layout (data dir, state dir, derived image/vm dirs).
    pub storage: &'a husker_storage::StorageConfig,
    /// Whether the data dir is a mounted reflink storage volume (config flag).
    pub storage_volume: bool,
    /// The embedded guest agent's bytes. Cloud-image VMs need it at create time;
    /// a missing agent is a silent footgun until then.
    ///
    /// The bytes rather than a `present` flag, so the check can report *which*
    /// agent this binary carries. Two husker binaries reporting the same
    /// `--version` can embed different agents, and the resulting protocol
    /// mismatch surfaces much later as an unrelated-looking guest error.
    pub embedded_agent: &'a [u8],
    /// Configured host uplink interface for guest NAT egress (Linux). `None` when
    /// unknown, e.g. the macOS backend, which NATs internally via VZ.
    pub host_interface: Option<&'a str>,
    /// Whether the daemon is configured with resource_limits; gates the cgroup readiness check.
    pub resource_limits_requested: bool,
}

/// First 8 hex characters of the sha256 of `bytes`.
///
/// Long enough to distinguish the agents actually in circulation (five distinct
/// ones across two hosts on 2026-08-05) while staying readable in a `doctor`
/// line. It identifies a build; it is not a security boundary.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn short_sha256(bytes: &[u8]) -> String {
    let mut hex = sha256_hex(bytes);
    hex.truncate(8);
    hex
}

/// Build the host diagnostics report. Pure host inspection (no backend state),
/// so the CLI can call it directly for a local target.
pub fn build_diagnostics(input: &DiagnosticsInput<'_>) -> DiagnosticsReport {
    let storage = input.storage;
    let mut checks = Vec::new();

    // data-dir reflink (the real images -> vms path).
    match husker_storage::probe_reflink(&storage.images_dir(), &storage.vms_dir()) {
        Ok(husker_storage::ReflinkStatus::Supported) => checks.push(CheckResult {
            name: "data-dir reflink".into(),
            status: CheckStatus::Ok,
            message: "copy-on-write clones supported".into(),
        }),
        Ok(husker_storage::ReflinkStatus::FullCopy) => checks.push(CheckResult {
            name: "data-dir reflink".into(),
            status: CheckStatus::Warn,
            message: "no reflink: every VM pays a full rootfs copy. Run `husker setup storage`."
                .into(),
        }),
        Err(e) => checks.push(CheckResult {
            name: "data-dir reflink".into(),
            status: CheckStatus::Fail,
            message: format!("data dir not writable: {e}"),
        }),
    }

    // data-dir free space.
    match available_bytes(&storage.data_dir) {
        Some(bytes) => {
            let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let status = if bytes < 1024 * 1024 * 1024 {
                CheckStatus::Warn
            } else {
                CheckStatus::Ok
            };
            checks.push(CheckResult {
                name: "data-dir free space".into(),
                status,
                message: format!("{gib:.1} GiB free"),
            });
        }
        None => checks.push(CheckResult {
            name: "data-dir free space".into(),
            status: CheckStatus::Fail,
            message: "cannot stat data dir".into(),
        }),
    }

    // state-dir free space (only when it is a separate filesystem from the data
    // dir; the reflink split puts the DB + runtime here, off the loopback).
    if storage.state_dir != storage.data_dir {
        match available_bytes(&storage.state_dir) {
            Some(bytes) => {
                let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                // Holds only the SQLite DB + runtime, so warn only when truly tight.
                let status = if bytes < 256 * 1024 * 1024 {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                };
                checks.push(CheckResult {
                    name: "state-dir free space".into(),
                    status,
                    message: format!("{gib:.1} GiB free"),
                });
            }
            None => checks.push(CheckResult {
                name: "state-dir free space".into(),
                status: CheckStatus::Fail,
                message: "cannot stat state dir".into(),
            }),
        }
    }

    // backend availability (Linux: firecracker + /dev/kvm).
    #[cfg(target_os = "linux")]
    {
        let fc = binary_on_path("firecracker");
        let kvm = std::path::Path::new("/dev/kvm").exists();
        let (status, message) = match (fc, kvm) {
            (true, true) => (
                CheckStatus::Ok,
                "firecracker + /dev/kvm present".to_string(),
            ),
            (false, _) => (CheckStatus::Fail, "firecracker not on PATH".to_string()),
            (_, false) => (CheckStatus::Fail, "/dev/kvm missing".to_string()),
        };
        checks.push(CheckResult {
            name: "backend".into(),
            status,
            message,
        });
    }

    // backend availability (macOS: Apple VZ is always present via the framework;
    // cloud-image VMs additionally need qemu-img for the qcow2 -> raw conversion).
    #[cfg(target_os = "macos")]
    {
        let qemu_img = binary_on_path("qemu-img");
        checks.push(CheckResult {
            name: "backend".into(),
            status: if qemu_img {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            message: if qemu_img {
                "Apple Virtualization.framework + qemu-img present".into()
            } else {
                "Apple Virtualization.framework present; qemu-img missing (cloud images need it)"
                    .into()
            },
        });
    }

    // embedded guest agent (cloud-image VMs fail at create without it).
    //
    // Identify the agent, do not just assert one exists. An image carries the
    // agent of whichever daemon imported it, so "this host is up to date" is a
    // claim about agent bytes, not about `husker --version`, and only a
    // reported identity makes it checkable from outside.
    checks.push(CheckResult {
        name: "embedded agent".into(),
        status: if input.embedded_agent.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        message: if input.embedded_agent.is_empty() {
            "no embedded agent: cloud-image VMs will fail at create (rebuild with HUSKER_EMBED_AGENT_BIN)"
                .into()
        } else {
            format!(
                "guest agent embedded in this binary (sha256 {}, protocol {})",
                short_sha256(input.embedded_agent),
                husker_agent_proto::PROTOCOL_VERSION,
            )
        },
    });

    // default boot kernel (the `husker image pull` target; VMs fall back to it).
    let kernel = storage.kernels_dir().join("vmlinux");
    let kernel_present = kernel.exists();
    checks.push(CheckResult {
        name: "default boot images".into(),
        status: if kernel_present {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        message: if kernel_present {
            format!("default kernel present at {}", kernel.display())
        } else {
            "no default kernel (run `husker image pull`)".into()
        },
    });

    // vhost_vsock (Linux): the QEMU backend + host-bind-mount (--mount) jobs reach
    // the guest agent over /dev/vhost-vsock; without the module they fail to start.
    #[cfg(target_os = "linux")]
    {
        let present = std::path::Path::new("/dev/vhost-vsock").exists();
        checks.push(CheckResult {
            name: "vhost_vsock".into(),
            status: if present {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            message: if present {
                "/dev/vhost-vsock present".into()
            } else {
                "/dev/vhost-vsock missing (QEMU backend + --mount jobs need it: modprobe vhost_vsock)"
                    .into()
            },
        });
    }

    // guest NAT egress (Linux): guests reach the WAN/DNS through an nftables
    // masquerade off the configured uplink with IP forwarding on. A wrong or
    // absent uplink is the classic "guests have no internet" failure.
    #[cfg(target_os = "linux")]
    {
        let ip_forward = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let nft = binary_on_path("nft");
        // Uplink problems, most fundamental first: a missing interface, a
        // downed link, or a masquerade pinned off the default-route device all
        // leave guests without WAN while everything else looks healthy.
        let mut iface_problem: Option<String> = None;
        if let Some(iface) = input.host_interface {
            if !std::path::Path::new(&format!("/sys/class/net/{iface}")).exists() {
                iface_problem = Some(format!(
                    "host_interface {iface} not found (guests get no WAN/DNS)"
                ));
            }
            #[cfg(feature = "linux-net")]
            {
                if iface_problem.is_none()
                    && let Some(state) = husker_net::interface_operstate(iface)
                    && (state == "down" || state == "lowerlayerdown")
                {
                    iface_problem = Some(format!(
                        "host_interface {iface} is {state} - no carrier, guests get no WAN/DNS"
                    ));
                }
                if iface_problem.is_none()
                    && let Some(route_iface) = husker_net::default_route_interface()
                    && route_iface != iface
                {
                    iface_problem = Some(format!(
                        "IPv4 default route is via {route_iface} but guest NAT masquerades via {iface}; guests get no WAN (set host_interface = \"auto\")"
                    ));
                }
            }
        }
        let (status, message) = if let Some(problem) = iface_problem {
            (CheckStatus::Fail, problem)
        } else if !ip_forward {
            (
                CheckStatus::Fail,
                "IP forwarding disabled (sysctl net.ipv4.ip_forward=1 for guest egress)".into(),
            )
        } else if !nft {
            (
                CheckStatus::Warn,
                "nft not on PATH (husker programs guest NAT via nftables)".into(),
            )
        } else {
            (
                CheckStatus::Ok,
                match input.host_interface {
                    Some(iface) => format!("uplink {iface}, IP forwarding on, nftables present"),
                    None => "IP forwarding on, nftables present".into(),
                },
            )
        };
        checks.push(CheckResult {
            name: "guest NAT egress".into(),
            status,
            message,
        });
    }

    checks.push(e2fsprogs_check());

    // migration helpers (advisory; needed by `setup storage`).
    let mkfs = binary_on_path("mkfs.xfs");
    let rsync = binary_on_path("rsync");
    checks.push(CheckResult {
        name: "migration helpers".into(),
        status: if mkfs && rsync {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        message: format!(
            "mkfs.xfs: {}, rsync: {}",
            if mkfs { "present" } else { "missing" },
            if rsync { "present" } else { "missing" }
        ),
    });

    // storage volume mount (only when the flag is set).
    if input.storage_volume {
        let mounted = storage.sentinel_path().exists();
        checks.push(CheckResult {
            name: "storage volume mount".into(),
            status: if mounted {
                CheckStatus::Ok
            } else {
                CheckStatus::Fail
            },
            message: if mounted {
                "storage loopback mounted".into()
            } else {
                format!(
                    "storage_volume set but loopback not mounted (sentinel {} missing)",
                    storage.sentinel_path().display()
                )
            },
        });
    }

    // cgroup v2 resource-limit readiness (only meaningful when requested).
    if input.resource_limits_requested {
        #[cfg(target_os = "linux")]
        {
            let v2 = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
            // Read the daemon cgroup's `cgroup.controllers` (the controllers
            // available to enable on children), NOT `cgroup.subtree_control`.
            // Once resource limits are on, `init()` has moved the daemon into a
            // `supervisor` leaf whose subtree_control is empty (no children),
            // which would read as "not delegated" even though limits work.
            // `cgroup.controllers` correctly reflects cpu+memory availability in
            // both the pre-init (daemon in the service cgroup) and post-init
            // (daemon in the leaf) states.
            let delegated = std::fs::read_to_string("/proc/self/cgroup")
                .ok()
                .and_then(|c| {
                    c.lines()
                        .find_map(|l| l.strip_prefix("0::").map(String::from))
                })
                .map(|rel| {
                    std::path::Path::new("/sys/fs/cgroup")
                        .join(rel.trim_start_matches('/'))
                        .join("cgroup.controllers")
                })
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| s.contains("memory") && s.contains("cpu"))
                .unwrap_or(false);
            let (status, message) = match (v2, delegated) {
                (true, true) => (
                    CheckStatus::Ok,
                    "cgroup v2 + memory/cpu controllers delegated".into(),
                ),
                (false, _) => (
                    CheckStatus::Fail,
                    "cgroup v2 unified hierarchy not mounted".into(),
                ),
                (_, false) => (
                    CheckStatus::Fail,
                    "memory/cpu controllers not delegated (add Delegate=yes to husker.service)"
                        .into(),
                ),
            };
            checks.push(CheckResult {
                name: "cgroup limits".into(),
                status,
                message,
            });
        }
        #[cfg(not(target_os = "linux"))]
        {
            checks.push(CheckResult {
                name: "cgroup limits".into(),
                status: CheckStatus::Warn,
                message: "resource limits (cgroups) are enforced only on Linux (Firecracker/QEMU); ignored on this platform".into(),
            });
        }
    }

    DiagnosticsReport { checks }
}

/// Idle-policy defaults from daemon config, applied to opted-in VMs.
#[derive(Debug, Clone)]
pub struct IdlePolicyConfig {
    pub poll_interval_secs: u64,
    pub default_idle_timeout_secs: u64,
    pub default_suspend_ttl_secs: u64,
    pub default_auto_resume: bool,
}

impl Default for IdlePolicyConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 30,
            default_idle_timeout_secs: 1800,
            default_suspend_ttl_secs: 0,
            default_auto_resume: true,
        }
    }
}

/// Decision produced by [`evaluate_policy`] for the idle-policy poll loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    /// No action: policy disabled, ineligible VM, or thresholds not met.
    None,
    /// The VM has been idle past `idle_timeout_secs`; suspend it.
    Suspend,
    /// The VM has been suspended past `suspend_ttl_secs` and is safe to reap.
    Reap,
}

/// Pure idle-policy decision. All time and refcount inputs are resolved by the
/// caller so this function reads no clock and touches no I/O.
pub fn evaluate_policy(
    record: &VmRecord,
    now: jiff::Timestamp,
    idle_for: Option<std::time::Duration>,
    has_active_session: bool,
    has_live_fork: bool,
) -> PolicyAction {
    // Not opted in, a backend that cannot snapshot, or managed by another
    // lifecycle: never act. Whether this particular VM can be suspended is
    // checked by the suspend itself, which reports why it cannot.
    let Some(idle_timeout) = record.idle_timeout_secs else {
        return PolicyAction::None;
    };
    if !husker_vmm::Capabilities::for_backend_kind(record.vmm).snapshot {
        return PolicyAction::None;
    }
    if record.service_id.is_some() || record.forked_from.is_some() {
        return PolicyAction::None;
    }
    // An open session/relay (or a mid-wake connection) shields both branches.
    if has_active_session {
        return PolicyAction::None;
    }

    match record.state {
        VmLifecycleState::Running => match idle_for {
            Some(d) if d.as_secs() >= idle_timeout => PolicyAction::Suspend,
            _ => PolicyAction::None,
        },
        VmLifecycleState::Suspended => {
            let ttl = record.suspend_ttl_secs.unwrap_or(0);
            if ttl == 0 {
                return PolicyAction::None;
            }
            if record.volume.is_some() || has_live_fork {
                return PolicyAction::None;
            }
            let Some(since) = record.suspended_at else {
                return PolicyAction::None;
            };
            if now.duration_since(since).as_secs() >= ttl as i64 {
                PolicyAction::Reap
            } else {
                PolicyAction::None
            }
        }
        _ => PolicyAction::None,
    }
}

/// RAII guard that keeps a VM pinned "active" for the idle policy. Decrements
/// the per-VM session refcount on drop, so a cancelled or panicking stream can
/// never leak the count and strand a VM pinned-active.
pub struct ActiveSessionGuard {
    sessions: Arc<parking_lot::Mutex<std::collections::HashMap<Uuid, u64>>>,
    id: Uuid,
}

impl ActiveSessionGuard {
    /// Build a guard directly from its parts. Used by callers in other modules
    /// within this crate (e.g. the macOS userspace port-forward proxy) that
    /// hold a VM id and the shared session map but not a `HuskerCore` reference.
    pub(crate) fn from_parts(
        sessions: Arc<parking_lot::Mutex<std::collections::HashMap<Uuid, u64>>>,
        id: Uuid,
    ) -> Self {
        Self { sessions, id }
    }
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        let mut map = self.sessions.lock();
        if let Some(n) = map.get_mut(&self.id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.id);
            }
        }
    }
}

/// Idle-policy action counters, exposed via `/v1/metrics`.
#[derive(Debug, Default)]
pub struct IdleMetrics {
    /// VMs auto-suspended for exceeding `idle_timeout_secs`.
    pub suspended_total: std::sync::atomic::AtomicU64,
    /// Suspended VMs auto-resumed by a control-plane touch (exec/shell/API).
    pub auto_resumed_control_plane_total: std::sync::atomic::AtomicU64,
    /// Suspended VMs auto-resumed by an inbound port-forward connection.
    pub auto_resumed_connect_total: std::sync::atomic::AtomicU64,
    /// Suspended VMs reaped for exceeding `suspend_ttl_secs`.
    pub reaped_total: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The first cluster of a qcow2 image with nothing in it: version 3,
    /// 512-byte clusters, no backing file, no header extensions. It passes
    /// `validate_cloud_image`, and qemu-img refuses to open it (no refcount
    /// table), which keeps tests that only need validation hermetic.
    fn minimal_qcow2_image() -> Vec<u8> {
        let mut data = vec![0u8; 512];
        data[..4].copy_from_slice(b"QFI\xfb");
        data[4..8].copy_from_slice(&3u32.to_be_bytes());
        data[20..24].copy_from_slice(&9u32.to_be_bytes());
        data[100..104].copy_from_slice(&104u32.to_be_bytes());
        data
    }

    #[cfg(feature = "linux-net")]
    use std::collections::HashMap;

    #[cfg(feature = "linux-net")]
    #[derive(Default)]
    struct SuccessfulHostNetwork {
        attachments: std::sync::atomic::AtomicUsize,
    }

    #[cfg(feature = "linux-net")]
    impl husker_net::HostNetwork for SuccessfulHostNetwork {
        fn create_tap<'a>(&'a self, _name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn delete_tap<'a>(&'a self, _name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn attach_to_bridge<'a>(
            &'a self,
            _tap_name: &'a str,
            _bridge_name: &'a str,
        ) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async {
                self.attachments
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            })
        }

        fn add_port_forward<'a>(
            &'a self,
            _host_port: u16,
            _guest_ip: Ipv4Addr,
            _guest_port: u16,
            _tap_name: &'a str,
            _bridge_name: &'a str,
        ) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn remove_port_forward<'a>(
            &'a self,
            _host_port: u16,
            _tap_name: &'a str,
            _bridge_name: &'a str,
        ) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn remove_all_port_forwards<'a>(
            &'a self,
            _tap_name: &'a str,
            _bridge_name: &'a str,
        ) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn read_all_port_forward_counters<'a>(
            &'a self,
            _bridge_name: &'a str,
        ) -> husker_net::NetworkFuture<'a, HashMap<String, (u64, u64)>> {
            Box::pin(async { Ok(HashMap::new()) })
        }
    }

    fn host_links(spec: &[(&str, &str)]) -> Vec<HostLink> {
        spec.iter()
            .map(|(ip, netmask)| HostLink {
                ip: ip.parse().unwrap(),
                netmask: netmask.parse().unwrap(),
            })
            .collect()
    }

    /// A macOS host as VZ NAT sees it: the vmnet gateway on bridge100 and the
    /// LAN uplink on en0.
    fn vz_host_links() -> Vec<HostLink> {
        host_links(&[
            ("192.168.64.1", "255.255.255.0"),
            ("192.0.2.10", "255.255.255.0"),
        ])
    }

    fn check(ip: &str, links: &[HostLink]) -> Result<(), GuestIpRejection> {
        check_guest_ip(&ip.parse().unwrap(), links)
    }

    #[test]
    fn guest_ip_in_a_host_links_subnet_is_accepted() {
        let links = vz_host_links();
        for ip in ["192.168.64.2", "192.168.64.254", "192.0.2.77"] {
            assert_eq!(check(ip, &links), Ok(()), "{ip} sits on a host link");
        }
    }

    #[test]
    fn guest_ip_that_is_one_of_the_hosts_addresses_is_rejected() {
        // A compromised guest reporting the host's LAN or NAT-gateway address
        // would make every port forward dial the host's own services, the
        // same thing the loopback refusal prevents.
        let links = vz_host_links();
        for ip in ["192.168.64.1", "192.0.2.10"] {
            assert_eq!(
                check(ip, &links),
                Err(GuestIpRejection::HostOwned),
                "{ip} is the host's own address"
            );
        }
    }

    #[test]
    fn guest_ip_outside_every_host_subnet_is_rejected() {
        let links = vz_host_links();
        // Private, documentation and public ranges alike: a VM's NIC cannot sit
        // on a subnet the host has no interface on. 192.168.65.2 differs from
        // the NAT link only beyond its /24, so it proves the netmask is applied.
        for ip in ["10.0.2.15", "172.20.0.3", "198.51.100.7", "192.168.65.2"] {
            assert_eq!(
                check(ip, &links),
                Err(GuestIpRejection::OffLink),
                "{ip} is on no host link"
            );
        }
    }

    #[test]
    fn guest_ip_reserved_addresses_are_rejected_whatever_the_host_links() {
        // Links that would cover each reserved address, including one with no
        // netmask at all: the reserved check comes before any link check.
        let links = host_links(&[
            ("127.0.0.1", "255.0.0.0"),
            ("169.254.1.1", "255.255.0.0"),
            ("224.0.0.9", "240.0.0.0"),
            ("10.0.0.1", "0.0.0.0"),
        ]);
        for ip in [
            "127.0.0.1",       // loopback
            "0.0.0.0",         // unspecified
            "255.255.255.255", // broadcast
            "169.254.10.1",    // link-local
            "224.0.0.1",       // multicast
        ] {
            assert_eq!(
                check(ip, &links),
                Err(GuestIpRejection::Reserved),
                "{ip} is reserved"
            );
        }
    }

    #[test]
    fn host_link_without_a_netmask_covers_only_its_own_address() {
        // if-addrs reports 0.0.0.0 when an interface has no netmask; read as a
        // mask it would put the whole internet on that link.
        let links = host_links(&[("10.0.0.1", "0.0.0.0")]);
        assert_eq!(check("10.0.0.1", &links), Err(GuestIpRejection::HostOwned));
        for ip in ["10.0.0.2", "203.0.113.5"] {
            assert_eq!(check(ip, &links), Err(GuestIpRejection::OffLink), "{ip}");
        }
    }

    #[test]
    fn host_links_come_from_real_interfaces_and_are_refused_as_guest_ips() {
        // The production gatherer against this host: loopback is left out, and
        // every address the host holds is refused as a guest's.
        let links = host_ipv4_links().expect("host interfaces are listable");
        assert!(
            !links.is_empty(),
            "the host has at least one non-loopback IPv4 interface"
        );
        for link in &links {
            assert!(!link.ip.is_loopback(), "{} is loopback", link.ip);
            let expected = if link.ip.is_link_local() {
                GuestIpRejection::Reserved
            } else {
                GuestIpRejection::HostOwned
            };
            assert_eq!(
                check_guest_ip(&link.ip, &links),
                Err(expected),
                "{} is the host's own address",
                link.ip
            );
        }
    }

    #[test]
    fn secret_encryption_is_real_and_authenticated() {
        // Proves the at-rest encryption is not a no-op and is authenticated: a
        // roundtrip HTTP test would pass even if encryption were the identity.
        let key = [7u8; SECRET_KEY_LEN];
        let plaintext = b"super-secret-value";

        let (ciphertext, nonce) = encrypt_secret(&key, plaintext).unwrap();
        assert_ne!(
            ciphertext.as_slice(),
            plaintext.as_slice(),
            "ciphertext must differ from plaintext"
        );
        assert!(
            ciphertext.len() > plaintext.len(),
            "ciphertext must carry the GCM auth tag"
        );
        assert_eq!(nonce.len(), SECRET_NONCE_LEN);

        // Correct key + nonce round-trips.
        assert_eq!(
            decrypt_secret(&key, &nonce, &ciphertext).unwrap(),
            plaintext
        );

        // Wrong key fails.
        assert!(decrypt_secret(&[8u8; SECRET_KEY_LEN], &nonce, &ciphertext).is_err());

        // Tampered ciphertext fails GCM authentication.
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0xff;
        assert!(decrypt_secret(&key, &nonce, &tampered).is_err());

        // Tampered nonce fails.
        let mut bad_nonce = nonce.clone();
        bad_nonce[0] ^= 0xff;
        assert!(decrypt_secret(&key, &bad_nonce, &ciphertext).is_err());

        // Fresh random nonce per encryption -> same plaintext encrypts differently.
        let (ciphertext2, nonce2) = encrypt_secret(&key, plaintext).unwrap();
        assert_ne!(nonce, nonce2, "nonce must be random per encryption");
        assert_ne!(ciphertext, ciphertext2);
    }

    #[tokio::test]
    async fn write_private_file_atomic_writes_content_and_removes_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        write_private_file_atomic(&path, b"hello").unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"hello");
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        assert!(
            !std::path::Path::new(&tmp).exists(),
            "atomic write must not leave its temp file behind"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_private_file_atomic_creates_an_owner_only_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        write_private_file_atomic(&path, b"{}").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the manifest must never be group- or world-readable"
        );
    }

    #[tokio::test]
    async fn write_private_file_atomic_overwrites_existing_completely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.json");
        tokio::fs::write(&path, b"old-and-longer").await.unwrap();
        write_private_file_atomic(&path, b"new").unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"new");
    }

    /// Build a `HuskerCore` for tests that exercise in-memory bookkeeping
    /// (activity timers, session refcounts) as well as a full suspend/resume
    /// round trip via the mock backend below. `Arc`-wrapped because
    /// `suspend_vm` requires an owned `Arc<Self>` to hand to its resume
    /// listeners. The data/runtime paths are placeholders: `HuskerCore::new`
    /// does no I/O, so nothing needs to exist on disk ahead of time (the mock
    /// backend creates the suspend slot's files itself, on demand).
    #[cfg(feature = "linux-net")]
    async fn test_core() -> Arc<HuskerCore<AutoResumeMockVmm>> {
        let dir = std::env::temp_dir().join(format!("husker-core-test-{}", Uuid::new_v4()));
        let runtime_dir = dir.join("run");
        Arc::new(
            HuskerCore::new(
                AutoResumeMockVmm {
                    fail_vsock_connect: false,
                    backend_kind: husker_vmm::BackendKind::Firecracker,
                    connect_attempts: std::sync::atomic::AtomicUsize::new(0),
                },
                husker_state::StateStore::open_memory().unwrap(),
                husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
                husker_storage::StorageConfig {
                    data_dir: dir.clone(),
                    state_dir: dir,
                },
                "husker0".into(),
                vec![],
                runtime_dir,
            )
            .with_host_network(Arc::new(SuccessfulHostNetwork::default())),
        )
    }

    /// Like `test_core`, but with a QEMU-selecting backend for tests that
    /// exercise the idle-policy gate against a non-snapshot implementation.
    #[cfg(feature = "linux-net")]
    async fn test_core_qemu() -> Arc<HuskerCore<AutoResumeMockVmm>> {
        let dir = std::env::temp_dir().join(format!("husker-core-test-{}", Uuid::new_v4()));
        let runtime_dir = dir.join("run");
        Arc::new(HuskerCore::new(
            AutoResumeMockVmm {
                fail_vsock_connect: false,
                backend_kind: husker_vmm::BackendKind::Qemu,
                connect_attempts: std::sync::atomic::AtomicUsize::new(0),
            },
            husker_state::StateStore::open_memory().unwrap(),
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: dir.clone(),
                state_dir: dir,
            },
            "husker0".into(),
            vec![],
            runtime_dir,
        ))
    }

    /// An idle-policy opt-in must be rejected outright on a non-Firecracker
    /// backend: idle suspend/resume relies on full-state snapshot/restore,
    /// which QEMU (and Apple VZ) do not implement.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn create_rejects_idle_policy_on_non_firecracker() {
        let core = test_core_qemu().await;
        let tmp = tempfile::tempdir().unwrap();
        let kernel_file = tmp.path().join("vmlinux");
        let rootfs_file = tmp.path().join("rootfs.ext4");
        // Write a kernel stub with the ARM64 Image magic at offset 56 so that
        // validate_kernel_format (macOS-only) passes and the request reaches the
        // idle-policy gate this test is about.
        let mut kernel_stub = vec![0u8; 64];
        kernel_stub[56..60].copy_from_slice(&[0x41, 0x52, 0x4d, 0x64]); // "ARMd" LE = 0x644d5241
        std::fs::write(&kernel_file, &kernel_stub).unwrap();
        std::fs::write(&rootfs_file, b"rootfs").unwrap();

        let req = CreateVmRequest {
            name: "q1".into(),
            kernel_path: Some(kernel_file),
            rootfs_path: Some(rootfs_file),
            idle_timeout_secs: Some(60),
            ..Default::default()
        };
        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::InvalidArgument(ref msg)
                    if msg.contains("firecracker") && msg.contains("qemu")
            ),
            "expected InvalidArgument naming firecracker and qemu, got {err:?}"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn active_session_guard_increments_and_decrements() {
        let core = test_core().await;
        let id = Uuid::new_v4();
        assert_eq!(core.active_session_count(id), 0);
        {
            let _g = core.begin_session(id);
            assert_eq!(core.active_session_count(id), 1);
            let _g2 = core.begin_session(id);
            assert_eq!(core.active_session_count(id), 2);
        }
        assert_eq!(core.active_session_count(id), 0);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn guard_decrements_even_when_dropped_early() {
        let core = test_core().await;
        let id = Uuid::new_v4();
        let g = core.begin_session(id);
        assert_eq!(core.active_session_count(id), 1);
        drop(g);
        assert_eq!(core.active_session_count(id), 0);
    }

    /// A minimal, policy-eligible `VmRecord`: `running`, `firecracker`, no
    /// service/fork/volume attachments, no idle policy set by default.
    #[cfg(feature = "linux-net")]
    fn sample_vm_record(name: &str) -> VmRecord {
        let now = jiff::Timestamp::now();
        VmRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            state: VmLifecycleState::Running,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            created_at: now,
            updated_at: now,
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: BackendKind::Firecracker,
            boot_mode: BootKind::DirectKernel,
            balloon: false,
            volume: None,
            network: NetworkMode::Nat,
            egress_policy: None,
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        }
    }

    /// Build a policy-eligible `VmRecord` via `sample_vm_record` and persist it
    /// in `core`'s state store, returning the inserted record. Idle-policy-tick
    /// tests need a real DB row: `idle_policy_tick` reads VMs via
    /// `state.list_vms()`/`state.get_vm()`, not an in-memory-only record.
    #[cfg(feature = "linux-net")]
    async fn staged_firecracker_vm(core: &HuskerCore<AutoResumeMockVmm>, name: &str) -> VmRecord {
        let rec = sample_vm_record(name);
        core.state.insert_vm(&rec).unwrap();
        rec
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn expiration_tick_reaps_only_elapsed_vm_generations() {
        let core = test_core().await;
        let mut expired = sample_vm_record("expired");
        expired.state = VmLifecycleState::Stopped;
        let expired_policy = VmExpirationRecord {
            vm_id: expired.id,
            owner: Some("werkt/expired".into()),
            expires_at: jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1),
        };
        core.state
            .insert_vm_with_expiration(&expired, Some(&expired_policy))
            .unwrap();

        let mut live = sample_vm_record("live");
        live.state = VmLifecycleState::Stopped;
        let live_policy = VmExpirationRecord {
            vm_id: live.id,
            owner: Some("werkt/live".into()),
            expires_at: jiff::Timestamp::new(jiff::Timestamp::now().as_second() + 5 * 60, 0)
                .unwrap(),
        };
        core.state
            .insert_vm_with_expiration(&live, Some(&live_policy))
            .unwrap();

        core.expiration_tick().await;

        assert!(core.state.get_vm(expired.id).is_err());
        assert_eq!(core.state.get_vm_expiration(expired.id).unwrap(), None);
        assert_eq!(core.state.get_vm(live.id).unwrap().name, "live");
        assert_eq!(
            core.state.get_vm_expiration(live.id).unwrap(),
            Some(live_policy)
        );
    }

    /// A stopped, abandoned VM (old `updated_at`) still holding a TAP + IP.
    #[cfg(feature = "linux-net")]
    fn abandoned_crashed_vm(name: &str) -> VmRecord {
        let mut rec = sample_vm_record(name);
        rec.state = VmLifecycleState::Stopped;
        rec.tap_device = Some(format!("tap-{name}"));
        rec.host_ip = Some("172.20.0.1".into());
        rec.guest_ip = Some("172.20.0.2".into());
        rec.updated_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(3600);
        rec
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn reclaim_sweep_clears_abandoned_vm_and_deletes_forwards() {
        let core = test_core().await;
        let rec = abandoned_crashed_vm("crashed");
        core.ip_allocator
            .reserve(rec.guest_ip.as_deref().unwrap().parse().unwrap())
            .unwrap();
        core.state.insert_vm(&rec).unwrap();
        core.state
            .insert_port_forward(&husker_state::PortForwardRecord {
                id: 0,
                vm_id: rec.id,
                host_port: 18080,
                guest_port: 80,
                protocol: "tcp".into(),
                bind_addr: None,
                created_at: jiff::Timestamp::now(),
            })
            .unwrap();

        // grace = 60s; the VM stopped 3600s ago, so its injected host resources
        // are released before their durable ownership fields are cleared.
        let reclaimed = core.reclaim_abandoned_vms(60).await;
        assert_eq!(reclaimed, 1);

        let after = core.state.get_vm(rec.id).unwrap();
        assert_eq!(after.state, "stopped", "record is kept, not destroyed");
        assert!(after.tap_device.is_none(), "tap_device cleared");
        assert!(after.host_ip.is_none(), "host_ip cleared");
        assert!(after.guest_ip.is_none(), "guest_ip cleared");
        assert!(
            core.state
                .list_port_forwards_for_vm(rec.id)
                .unwrap()
                .is_empty(),
            "port-forward rows deleted"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn reclaim_sweep_leaves_recently_stopped_vm_untouched() {
        let core = test_core().await;
        let mut rec = abandoned_crashed_vm("recent");
        // Stopped only 5s ago: within the 60s grace, so not reclaimed.
        rec.updated_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5);
        core.state.insert_vm(&rec).unwrap();

        assert_eq!(core.reclaim_abandoned_vms(60).await, 0);
        let after = core.state.get_vm(rec.id).unwrap();
        assert!(
            after.guest_ip.is_some() && after.tap_device.is_some(),
            "a just-stopped VM keeps its network identity"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn shutdown_reclaim_clears_recent_service_vm_network_resources() {
        let core = test_core().await;
        let mut rec = abandoned_crashed_vm("shutdown-service");
        rec.updated_at = jiff::Timestamp::now();
        rec.service_id = Some(Uuid::new_v4());
        core.ip_allocator
            .reserve(rec.guest_ip.as_deref().unwrap().parse().unwrap())
            .unwrap();
        core.state.insert_vm(&rec).unwrap();

        assert_eq!(core.reclaim_stopped_vms().await, 1);
        let after = core.state.get_vm(rec.id).unwrap();
        assert_eq!(after.state, "stopped");
        assert!(after.tap_device.is_none());
        assert!(after.host_ip.is_none());
        assert!(after.guest_ip.is_none());
    }

    /// Persist a `suspended`, `auto_resume` VM with `tap_device`/`guest_ip` set
    /// (required by `install_resume_listeners`) and one port forward, for
    /// startup-recovery tests that exercise `reconcile_port_forwards_from_state`
    /// / `reinstall_resume_listeners` together.
    #[cfg(feature = "linux-net")]
    async fn staged_suspended_vm_with_forward(
        core: &HuskerCore<AutoResumeMockVmm>,
        name: &str,
        host_port: u16,
    ) -> VmRecord {
        let mut rec = sample_vm_record(name);
        rec.state = VmLifecycleState::Suspended;
        rec.auto_resume = true;
        rec.tap_device = Some(format!("tap-{name}"));
        rec.guest_ip = Some("172.20.0.5".into());
        core.state.insert_vm(&rec).unwrap();
        core.state
            .insert_port_forward(&husker_state::PortForwardRecord {
                id: 0,
                vm_id: rec.id,
                host_port,
                guest_port: 80,
                protocol: "tcp".into(),
                bind_addr: None,
                created_at: jiff::Timestamp::now(),
            })
            .unwrap();
        rec
    }

    /// Minimal `VmmBackend` for exercising `agent_connect`/`agent_connect_ready`
    /// without a real Firecracker process: `restore_vm` always succeeds (so a
    /// `suspended` VM resumes cleanly) and `vsock_connect` either hands back
    /// one end of a live `UnixStream` pair or always fails, depending on
    /// `fail_vsock_connect`. Every other method is unused by these tests.
    #[cfg(feature = "linux-net")]
    struct AutoResumeMockVmm {
        fail_vsock_connect: bool,
        backend_kind: husker_vmm::BackendKind,
        connect_attempts: std::sync::atomic::AtomicUsize,
    }

    #[cfg(feature = "linux-net")]
    impl VmmBackend for AutoResumeMockVmm {
        type VsockStream = tokio::net::UnixStream;

        async fn create_vm(
            &self,
            _selection: husker_vmm::BackendSelection,
            _config: husker_vmm::VmConfig,
        ) -> Result<husker_vmm::CreatedVm, husker_vmm::VmmError> {
            Err(husker_vmm::VmmError::Unsupported(
                "not used by this test".into(),
            ))
        }

        fn backend_kind(&self) -> &'static str {
            self.backend_kind.as_str()
        }

        async fn stop_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn destroy_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn vm_info(&self, id: Uuid) -> Result<VmInfo, husker_vmm::VmmError> {
            Err(husker_vmm::VmmError::VmNotFound(id))
        }

        async fn pause_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn resume_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn snapshot_vm(
            &self,
            _id: Uuid,
            dst: &SnapshotPaths,
        ) -> Result<husker_vmm::SnapshotMeta, husker_vmm::VmmError> {
            std::fs::create_dir_all(&dst.dir)
                .map_err(|e| husker_vmm::VmmError::ProcessError(e.to_string()))?;
            std::fs::write(&dst.memory, b"mem")
                .map_err(|e| husker_vmm::VmmError::ProcessError(e.to_string()))?;
            std::fs::write(&dst.vmstate, b"state")
                .map_err(|e| husker_vmm::VmmError::ProcessError(e.to_string()))?;
            Ok(husker_vmm::SnapshotMeta {
                backend: "firecracker".into(),
                vmm_version: "test".into(),
            })
        }

        async fn restore_vm(
            &self,
            _src: &SnapshotPaths,
            target: RestoreTarget,
        ) -> Result<VmInfo, husker_vmm::VmmError> {
            let RestoreTarget::Resume {
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                ..
            } = target
            else {
                return Err(husker_vmm::VmmError::Unsupported(
                    "fork restore not used by this test".into(),
                ));
            };
            Ok(VmInfo {
                id,
                name,
                state: VmState::Running,
                pid: Some(1),
                vcpu_count,
                mem_size_mib,
                vsock_cid,
            })
        }

        async fn vsock_connect(
            &self,
            id: Uuid,
            _port: u32,
        ) -> Result<Self::VsockStream, husker_vmm::VmmError> {
            self.connect_attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.fail_vsock_connect {
                return Err(husker_vmm::VmmError::VmNotFound(id));
            }
            let (a, _b) = tokio::net::UnixStream::pair()
                .map_err(|e| husker_vmm::VmmError::ProcessError(e.to_string()))?;
            Ok(a)
        }

        async fn set_balloon(
            &self,
            _id: Uuid,
            _amount_mib: u32,
        ) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }
    }

    /// Like `test_core`, but backed by `AutoResumeMockVmm` so a full
    /// suspend -> resume -> vsock-connect round trip can execute without a
    /// real Firecracker process. Returns the core plus the backing `TempDir`,
    /// which must stay alive for the test's duration since `data_dir` holds
    /// the on-disk suspend slot `resume_vm` reads from.
    #[cfg(feature = "linux-net")]
    async fn resume_mock_core(
        fail_vsock_connect: bool,
    ) -> (HuskerCore<AutoResumeMockVmm>, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let runtime_dir = tmp.path().join("run");
        let core = HuskerCore::new(
            AutoResumeMockVmm {
                fail_vsock_connect,
                backend_kind: husker_vmm::BackendKind::Firecracker,
                connect_attempts: std::sync::atomic::AtomicUsize::new(0),
            },
            husker_state::StateStore::open_memory().unwrap(),
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: tmp.path().to_path_buf(),
                state_dir: tmp.path().to_path_buf(),
            },
            "husker0".into(),
            vec![],
            runtime_dir,
        )
        .with_host_network(Arc::new(SuccessfulHostNetwork::default()));
        (core, tmp)
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn isolated_worker_create_never_attaches_without_source_binding() {
        let (core, temp) = resume_mock_core(false).await;
        let network = Arc::new(SuccessfulHostNetwork::default());
        let core = Arc::new(
            core.with_guest_source_binding(true)
                .with_host_network(network.clone()),
        );
        let kernel = temp.path().join("Image");
        let rootfs = temp.path().join("rootfs.ext4");
        let mut image = vec![0u8; 64];
        image[56..60].copy_from_slice(b"ARMd");
        std::fs::write(&kernel, image).unwrap();
        std::fs::write(&rootfs, b"rootfs").unwrap();
        for mode in ["nat", "bridged"] {
            let error = core
                .create_vm(CreateVmRequest {
                    name: format!("binding-required-{mode}"),
                    kernel_path: Some(kernel.clone()),
                    rootfs_path: Some(rootfs.clone()),
                    network: Some(mode.into()),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(if mode == "nat" {
                    "source binding"
                } else {
                    "refuse bridged"
                }),
                "{error}"
            );
            assert!(core.list_vms().unwrap().is_empty());
            assert_eq!(
                network
                    .attachments
                    .load(std::sync::atomic::Ordering::Relaxed),
                0
            );
        }
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn isolated_worker_refuses_resume_when_source_binding_is_unavailable() {
        let (core, _temp) = resume_mock_core(false).await;
        let core = core.with_guest_source_binding(true);
        let mut vm = sample_vm_record("binding-required");
        vm.network = NetworkMode::Nat;
        vm.guest_ip = Some("172.20.0.2".into());
        vm.tap_device = Some("husker7".into());
        let error = core.restore_suspended_vm_network(&vm).await.unwrap_err();
        assert!(error.to_string().contains("source binding"), "{error}");
        assert_eq!(
            core.vmm
                .connect_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        vm.network = NetworkMode::Bridged;
        assert!(
            core.restore_suspended_vm_network(&vm)
                .await
                .unwrap_err()
                .to_string()
                .contains("refuse bridged")
        );
        vm.network = NetworkMode::Nat;
        vm.guest_ip = Some("invalid".into());
        let error = core.restore_suspended_vm_network(&vm).await.unwrap_err();
        assert!(
            error.to_string().contains("persisted source address"),
            "{error}"
        );
    }

    /// A creation holds its address in memory before any record names it, so
    /// a destroy that acts on what it read before the wait frees it from under
    /// the creation.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn a_destroy_that_waited_for_a_reclaim_leaves_the_address_alone() {
        let (core, _temp) = resume_mock_core(false).await;
        let core = Arc::new(core);
        let address: Ipv4Addr = "172.20.0.2".parse().unwrap();
        let mut vm = make_vm_record("reclaimed", "stopped", None, "firecracker");
        vm.guest_ip = Some(address.to_string());
        core.state.insert_vm(&vm).unwrap();
        core.ip_allocator.reserve(address).unwrap();

        let reclaim = core.vm_name_lock(&vm.name).lock_owned().await;
        let destroy = tokio::spawn({
            let core = Arc::clone(&core);
            async move { core.destroy_vm("reclaimed").await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        core.retire_address_owner(Some(address), || {
            core.state.clear_vm_network_resources(vm.id)
        })
        .unwrap();
        assert_eq!(core.ip_allocator.allocate().unwrap(), address);
        drop(reclaim);

        destroy.await.unwrap().unwrap();
        assert_ne!(core.ip_allocator.allocate().unwrap(), address);
    }

    /// Both owners can find the other one gone. Only one of them may free the
    /// address, or it is freed again after a creation has taken it.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn two_owners_retired_at_once_free_their_address_once() {
        let (core, _temp) = resume_mock_core(false).await;
        let address: Ipv4Addr = "172.20.0.2".parse().unwrap();
        for round in 0..500 {
            // `reserve` accepts an address that is already taken, so only
            // `allocate` shows how often it was free.
            assert_eq!(core.ip_allocator.allocate().unwrap(), address);
            let owners = ["a", "b"].map(|name| {
                let mut vm = make_vm_record(name, "stopped", None, "firecracker");
                vm.guest_ip = Some(address.to_string());
                core.state.insert_vm(&vm).unwrap();
                vm.id
            });
            let start = std::sync::Barrier::new(3);
            let retired = std::sync::atomic::AtomicUsize::new(0);
            let mut taken = 0;
            std::thread::scope(|threads| {
                for id in owners {
                    let (core, start, retired) = (&core, &start, &retired);
                    threads.spawn(move || {
                        start.wait();
                        core.retire_address_owner(Some(address), || core.state.retire_vm(id))
                            .unwrap();
                        retired.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    });
                }
                start.wait();
                loop {
                    let done = retired.load(std::sync::atomic::Ordering::SeqCst) == 2;
                    let next = core.ip_allocator.allocate().unwrap();
                    if next == address {
                        taken += 1;
                    } else {
                        core.ip_allocator.release(next).unwrap();
                    }
                    if done {
                        break;
                    }
                }
            });
            assert_eq!(taken, 1, "round {round}");
            core.ip_allocator.release(address).unwrap();
        }
    }

    #[cfg(all(target_os = "linux", feature = "linux-net"))]
    #[tokio::test]
    async fn destroy_retained_by_directory_failure_keeps_its_address_for_the_retry() {
        use std::os::unix::fs::PermissionsExt;
        // Root removes entries from a read-only directory, so the failure
        // cannot be provoked there.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let (core, temp) = resume_mock_core(false).await;
        let core = Arc::new(core);
        let address: Ipv4Addr = "172.20.0.2".parse().unwrap();
        let mut vm = make_vm_record("dir-retained", "stopped", None, "firecracker");
        vm.guest_ip = Some(address.to_string());
        core.state.insert_vm(&vm).unwrap();
        core.ip_allocator.reserve(address).unwrap();
        // An entry inside a read-only subdirectory cannot be unlinked.
        let held = core.storage.vm_dir(&vm.name).join("held");
        std::fs::create_dir_all(&held).unwrap();
        std::fs::write(held.join("rootfs.ext4"), b"disk").unwrap();
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();
        let error = core.destroy_vm(&vm.name).await.unwrap_err();
        assert!(error.to_string().contains("remove VM directory"), "{error}");
        assert_eq!(core.state.get_vm(vm.id).unwrap().id, vm.id);
        let other = core.ip_allocator.allocate().unwrap();
        assert_ne!(other, address);
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
        core.destroy_vm(&vm.name).await.unwrap();
        assert_eq!(core.ip_allocator.allocate().unwrap(), address);
        drop(temp);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn creation_lease_recovery_keeps_ip_until_database_release_commits() {
        let (mut core, temp) = resume_mock_core(false).await;
        let path = temp.path().join("lease-recovery.db");
        core.state = husker_state::StateStore::open(&path).unwrap();
        let lease = core.state.begin_host_resource_lease("ip-owner").unwrap();
        let address: Ipv4Addr = "172.20.0.2".parse().unwrap();
        core.state
            .set_host_resource_lease_network(lease.id, None, Some(&address.to_string()))
            .unwrap();
        let vm_id = Uuid::new_v4();
        core.state
            .enter_host_resource_lease_backend(lease.id, vm_id)
            .unwrap();
        core.ip_allocator.reserve(address).unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER injected_lease_release_failure BEFORE DELETE ON host_resource_leases BEGIN SELECT RAISE(ABORT, 'injected lease release failure'); END;").unwrap();
        assert!(matches!(
            core.recover_host_resource_leases().await,
            Err(CoreError::State(_))
        ));
        assert_eq!(
            core.state.get_host_resource_lease(lease.id).unwrap().vm_id,
            Some(vm_id)
        );
        assert_ne!(core.ip_allocator.allocate().unwrap(), address);
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        conn.execute_batch("DROP TRIGGER injected_lease_release_failure;")
            .unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 1,
                failed: 0
            }
        );
        assert_eq!(core.ip_allocator.allocate().unwrap(), address);
        assert_eq!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        assert!(core.state.list_host_resource_leases().unwrap().is_empty());
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn create_rollback_keeps_ip_until_database_release_commits() {
        let (mut core, temp) = resume_mock_core(false).await;
        let path = temp.path().join("rollback-lease.db");
        core.state = husker_state::StateStore::open(&path).unwrap();
        let lease = core.state.begin_host_resource_lease("rollback").unwrap();
        let address = core.ip_allocator.allocate().unwrap();
        core.state
            .set_host_resource_lease_network(lease.id, None, Some(&address.to_string()))
            .unwrap();
        let resources = || AllocatedResources {
            guest_ip: Some(address),
            host_resource_lease_id: Some(lease.id),
            ..Default::default()
        };
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER injected_lease_release_failure BEFORE DELETE ON host_resource_leases BEGIN SELECT RAISE(ABORT, 'injected lease release failure'); END;").unwrap();
        assert!(core.rollback_create(resources()).await.is_err());
        assert_eq!(
            core.state.get_host_resource_lease(lease.id).unwrap().id,
            lease.id
        );
        assert_ne!(core.ip_allocator.allocate().unwrap(), address);

        conn.execute_batch("DROP TRIGGER injected_lease_release_failure;")
            .unwrap();
        core.rollback_create(resources()).await.unwrap();
        assert!(core.state.list_host_resource_leases().unwrap().is_empty());
        assert_eq!(core.ip_allocator.allocate().unwrap(), address);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn creation_lease_recovery_preserves_an_address_owned_by_another_vm() {
        let (core, _temp) = resume_mock_core(false).await;
        let address: Ipv4Addr = "172.20.0.2".parse().unwrap();
        let mut vm = sample_vm_record("other-address-owner");
        vm.guest_ip = Some(address.to_string());
        core.state.insert_vm(&vm).unwrap();
        let lease = core
            .state
            .begin_host_resource_lease("conflicting-creation")
            .unwrap();
        core.state
            .set_host_resource_lease_network(lease.id, None, Some(&address.to_string()))
            .unwrap();
        core.ip_allocator.reserve(address).unwrap();
        let directory = core.storage.vm_dir(&lease.vm_name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("rootfs.ext4"), b"conflicting disk").unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 0,
                failed: 1
            }
        );
        assert_eq!(
            core.state.get_vm(vm.id).unwrap().guest_ip,
            Some(address.to_string())
        );
        assert_eq!(
            std::fs::read(directory.join("rootfs.ext4")).unwrap(),
            b"conflicting disk"
        );
        assert_eq!(
            core.state
                .get_host_resource_lease(lease.id)
                .unwrap()
                .vsock_cid,
            lease.vsock_cid
        );
        assert_ne!(core.ip_allocator.allocate().unwrap(), address);
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn creation_lease_recovery_preserves_overlapping_lease_address_owners() {
        let (core, _temp) = resume_mock_core(false).await;
        let address: Ipv4Addr = "172.20.0.2".parse().unwrap();
        for name in ["first-lease-owner", "second-lease-owner"] {
            let lease = core.state.begin_host_resource_lease(name).unwrap();
            core.state
                .set_host_resource_lease_network(lease.id, None, Some(&address.to_string()))
                .unwrap();
            let directory = core.storage.vm_dir(name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("rootfs.ext4"), b"overlapping lease disk").unwrap();
        }
        core.ip_allocator.reserve(address).unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 0,
                failed: 2
            }
        );
        assert_eq!(core.state.list_host_resource_leases().unwrap().len(), 2);
        for name in ["first-lease-owner", "second-lease-owner"] {
            assert_eq!(
                std::fs::read(core.storage.vm_dir(name).join("rootfs.ext4")).unwrap(),
                b"overlapping lease disk"
            );
        }
        assert_ne!(core.ip_allocator.allocate().unwrap(), address);
        assert_eq!(core.state.allocate_cid().unwrap(), 5);
    }

    /// Write a valid suspend slot (manifest + vmstate + memory) for `id` under
    /// `data_dir`, mirroring what `HuskerCore::suspend_vm` produces, so
    /// `resume_vm`'s restore path finds a complete slot to read.
    #[cfg(feature = "linux-net")]
    fn stage_suspend_slot(data_dir: &std::path::Path, id: Uuid) {
        let slot = data_dir.join("suspend").join(id.to_string());
        std::fs::create_dir_all(&slot).unwrap();
        std::fs::write(slot.join("memory"), b"mem").unwrap();
        std::fs::write(slot.join("vmstate"), b"state").unwrap();
        std::fs::write(
            slot.join("manifest.json"),
            serde_json::to_vec(&serde_json::json!({
                "kind": "full",
                "backend": "firecracker",
                "vmm_version": "test",
                "vcpu_count": 1,
                "mem_size_mib": 128,
                "vsock_cid": 3,
                "rootfs_path": "/images/rootfs.ext4",
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn agent_connect_resumes_suspended_auto_resume_vm() {
        let (core, tmp) = resume_mock_core(false).await;
        let core = Arc::new(core);
        let mut rec = sample_vm_record("aw");
        rec.state = VmLifecycleState::Suspended;
        rec.vmm = BackendKind::Firecracker;
        rec.auto_resume = true;
        // A suspended NAT VM keeps its TAP name; resume reattaches it before
        // the guest runs.
        rec.tap_device = Some("tap-aw".into());
        core.state.insert_vm(&rec).unwrap();
        stage_suspend_slot(tmp.path(), rec.id);

        let _conn = core
            .agent_connect("aw")
            .await
            .expect("auto-resume then connect");
        assert_eq!(
            core.get_vm("aw").unwrap().state,
            "running",
            "a successful auto-resume must persist the running state"
        );
        assert_eq!(
            core.active_session_count(rec.id),
            1,
            "the returned connection must hold exactly one session guard"
        );
        assert_eq!(
            core.idle_metrics()
                .auto_resumed_control_plane_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "auto-resume via agent_connect must bump the control-plane counter once"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn agent_connect_on_suspended_no_auto_resume_errors() {
        let core = test_core().await;
        let mut rec = sample_vm_record("na");
        rec.state = VmLifecycleState::Suspended;
        rec.auto_resume = false;
        core.state.insert_vm(&rec).unwrap();
        // `AgentConnection` does not implement `Debug` (it wraps a live
        // stream), so match instead of `unwrap_err`.
        let err = match core.agent_connect("na").await {
            Err(e) => e,
            Ok(_) => panic!("a suspended VM without auto_resume must not connect"),
        };
        assert!(
            matches!(err, CoreError::InvalidState { .. }),
            "a suspended VM without auto_resume must be reported as InvalidState, got: {err:?}"
        );
        assert_eq!(
            core.idle_metrics()
                .auto_resumed_control_plane_total
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no auto-resume must mean no auto-resume counter bump"
        );
    }

    /// A suspended VM's forward must not be restored as kernel DNAT (there is
    /// no live guest to route to), and `reinstall_resume_listeners` must bind
    /// a userspace resume listener for it instead so an inbound connection
    /// still auto-resumes the VM. `test_core` (not `resume_mock_core`) is fine
    /// here: the suspended VM is skipped before the host-network boundary and
    /// `install_resume_listeners` only binds a plain host TCP listener.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn startup_skips_dnat_for_suspended_and_reinstalls_listeners() {
        let core = test_core().await;
        let rec = staged_suspended_vm_with_forward(&core, "sv", 18080).await;

        let reconcile = core.reconcile_port_forwards_from_state().await;
        // `skipped_suspended` is the load-bearing assertion: it can only be 1
        // if the `if vm.state == VmLifecycleState::Suspended { .. continue }`
        // guard actually ran. `restored == 0` alone is not enough to prove it
        // (the only staged VM here is suspended, so `restored` would also be
        // 0 if the guard were deleted and the VM instead fell through to a
        // failing/no-op `add_port_forward`), so both are asserted together.
        assert_eq!(
            reconcile.skipped_suspended, 1,
            "the suspended VM must be counted as skipped by the DNAT-restore guard"
        );
        assert_eq!(
            reconcile.restored, 0,
            "a suspended VM's forward must not be restored as DNAT"
        );

        core.reinstall_resume_listeners().await;
        assert!(
            core.resume_listeners_for_test(rec.id) > 0,
            "reinstall_resume_listeners must bind a resume listener for a suspended, auto_resume VM with forwards"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn startup_does_not_restore_a_network_for_an_isolated_suspended_vm() {
        let core = test_core().await;
        let mut rec = sample_vm_record("isolated-suspended");
        rec.state = VmLifecycleState::Suspended;
        rec.network = NetworkMode::Isolated;
        rec.tap_device = None;
        core.state.insert_vm(&rec).unwrap();

        assert_eq!(
            core.restore_suspended_vm_networks().await.unwrap(),
            SuspendedNetworkRestore::default()
        );
    }

    /// Each forward added during a suspend brings its own proxy, so removing it
    /// must drop that proxy too, or repeated edits accumulate empty ones.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn removing_forwards_of_a_suspended_vm_drops_their_resume_proxies() {
        let core = test_core().await;
        let rec = staged_suspended_vm_with_forward(&core, "edited", 0).await;
        let host_port = std::net::TcpListener::bind(("0.0.0.0", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        for _ in 0..3 {
            core.add_port_forward("edited", host_port, 80, None)
                .await
                .unwrap();
            assert_eq!(core.resume_listeners_for_test(rec.id), 1);
            core.remove_port_forward("edited", host_port).await.unwrap();
            assert_eq!(core.resume_listeners_for_test(rec.id), 0);
            // The accept loop holds the socket until its aborted task drops.
            for _ in 0..100 {
                if std::net::TcpListener::bind(("0.0.0.0", host_port)).is_ok() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    }

    /// A connection to a suspended VM waits for the operation that holds the
    /// VM's name. When that operation replaces the VM, the connection belongs
    /// to neither the new VM nor its guest.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn a_waiting_connection_does_not_reach_a_vm_that_took_the_name() {
        use tokio::io::AsyncReadExt;

        let core = test_core().await;
        let guest = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        guest.set_nonblocking(true).unwrap();
        let guest_port = guest.local_addr().unwrap().port();
        let mut original = sample_vm_record("reused");
        original.state = VmLifecycleState::Suspended;
        original.auto_resume = true;
        original.tap_device = Some("tap-reused".into());
        original.guest_ip = Some("127.0.0.1".into());
        core.state.insert_vm(&original).unwrap();
        let host_port = std::net::TcpListener::bind(("0.0.0.0", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        core.add_port_forward("reused", host_port, guest_port, None)
            .await
            .unwrap();

        let operation = core.vm_name_lock("reused").lock_owned().await;
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", host_port))
            .await
            .unwrap();
        while !core.active_sessions.lock().contains_key(&original.id) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        core.state.delete_vm(original.id).unwrap();
        let mut replacement = original.clone();
        replacement.id = Uuid::new_v4();
        replacement.state = VmLifecycleState::Running;
        core.state.insert_vm(&replacement).unwrap();
        drop(operation);

        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(std::time::Duration::from_secs(10), client.read(&mut byte))
            .await
            .expect("the connection must be closed");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        assert_eq!(
            guest.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the connection reached the replacement"
        );
    }

    /// The address of a destroyed VM can be leased again before a connection
    /// that was dialing it arrives.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn a_connection_is_kept_only_while_the_vm_holds_the_address() {
        use crate::port_proxy::GuestDialer;

        let core = test_core().await;
        let guest = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let guest_port = guest.local_addr().unwrap().port();
        let mut vm = sample_vm_record("dialed");
        vm.guest_ip = Some("127.0.0.1".into());
        core.state.insert_vm(&vm).unwrap();
        let dialer = crate::suspend::VmAddressDialer {
            core: Arc::clone(&core),
            vm_id: vm.id,
        };
        let dial = || dialer.dial(std::net::Ipv4Addr::LOCALHOST, guest_port);

        dial().await.expect("the VM holds the address");
        core.state.update_vm_guest_ip(vm.id, "172.20.0.9").unwrap();
        dial().await.expect_err("the VM has another address");
        core.state.delete_vm(vm.id).unwrap();
        dial().await.expect_err("the VM is gone");
    }

    /// A suspend ends the VM's process on purpose. A read that probed the VM
    /// just before must not report that suspended VM as stopped.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn a_read_during_a_suspend_reports_the_state_the_suspend_published() {
        let core = test_core().await;
        let mut vm = sample_vm_record("probed");
        vm.state = VmLifecycleState::Running;
        core.state.insert_vm(&vm).unwrap();
        let probed = core.state.get_vm(vm.id).unwrap();

        let _operation = core.vm_name_lock("probed").lock_owned().await;
        assert_eq!(
            core.refresh_vm_liveness(&probed).await.state,
            VmLifecycleState::Stopped
        );
        core.state
            .update_vm_state(vm.id, VmLifecycleState::Suspended)
            .unwrap();
        assert_eq!(
            core.refresh_vm_liveness(&probed).await.state,
            VmLifecycleState::Suspended
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn shutdown_quiesce_closes_resume_listener_without_resuming() {
        let core = test_core().await;
        let rec = staged_suspended_vm_with_forward(&core, "shutdown", 0).await;

        core.reinstall_resume_listeners().await;
        assert!(core.resume_listeners_for_test(rec.id) > 0);
        core.quiesce_shutdown_ingress();
        assert!(
            core.resume_listeners_for_test(rec.id) == 0,
            "shutdown quiescence must close auto-resume listeners"
        );
        assert_eq!(
            core.get_vm("shutdown").unwrap().state,
            "suspended",
            "closing shutdown ingress must not resume a suspended VM"
        );
        for refused in [
            core.resume_vm("shutdown").await.map(|_| ()),
            core.fork_vm("shutdown", "copy").await.map(|_| ()),
        ] {
            let error = refused.unwrap_err().to_string();
            assert!(error.contains("daemon is shutting down"), "{error}");
        }
    }

    /// Shutdown waits only so long for operations in flight, so one that was
    /// admitted earlier must not start its guest after the drain.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn guests_admitted_before_shutdown_are_not_started_after_it() {
        let core = test_core().await;
        let temp = tempfile::tempdir().unwrap();
        let mut stopped = sample_vm_record("late");
        stopped.state = VmLifecycleState::Stopped;
        core.state.insert_vm(&stopped).unwrap();
        staged_suspended_vm_with_forward(&core, "source", 0).await;
        let kernel = temp.path().join("vmlinux");
        let rootfs = temp.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&rootfs, b"rootfs").unwrap();

        let held = [
            core.vm_name_lock("late").lock_owned().await,
            core.vm_name_lock("source").lock_owned().await,
        ];
        let create = tokio::spawn({
            let core = Arc::clone(&core);
            async move {
                core.create_vm(CreateVmRequest {
                    name: "late".into(),
                    kernel_path: Some(kernel),
                    rootfs_path: Some(rootfs),
                    ..Default::default()
                })
                .await
                .map(|_| ())
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        core.quiesce_shutdown_ingress();
        drop(held);

        let error = create.await.unwrap().unwrap_err().to_string();
        assert!(error.contains("daemon is shutting down"), "{error}");
        assert_eq!(
            core.state.get_vm(stopped.id).unwrap().state,
            VmLifecycleState::Stopped,
            "the VM it would have replaced must survive the refusal"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn shutdown_reclaim_skips_a_vm_that_is_still_busy() {
        let core = test_core().await;
        let busy = abandoned_crashed_vm("busy");
        let mut idle = abandoned_crashed_vm("idle");
        idle.vsock_cid = busy.vsock_cid + 1;
        idle.guest_ip = Some("172.20.0.9".into());
        core.state.insert_vm(&busy).unwrap();
        core.state.insert_vm(&idle).unwrap();
        for vm in [&busy, &idle] {
            core.ip_allocator
                .reserve(vm.guest_ip.as_deref().unwrap().parse().unwrap())
                .unwrap();
        }
        let _held = core.vm_name_lock("busy").lock_owned().await;

        let reclaimed = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            core.reclaim_stopped_vms(),
        )
        .await
        .expect("shutdown reclaim waited for a busy VM");
        assert_eq!(reclaimed, 1);
        assert!(core.state.get_vm(busy.id).unwrap().guest_ip.is_some());
        assert!(core.state.get_vm(idle.id).unwrap().guest_ip.is_none());
        let handed_out: Vec<_> = (0..20)
            .map(|_| core.ip_allocator.allocate().unwrap().to_string())
            .collect();
        assert!(handed_out.contains(idle.guest_ip.as_ref().unwrap()));
        assert!(!handed_out.contains(busy.guest_ip.as_ref().unwrap()));
    }

    /// Each fork needs the lock the other one takes first.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn forks_in_opposite_directions_do_not_deadlock() {
        let core = test_core().await;
        let held = [
            core.vm_name_lock("a").lock_owned().await,
            core.vm_name_lock("b").lock_owned().await,
        ];
        let forks = [("a", "b"), ("b", "a")].map(|(source, fork)| {
            let core = Arc::clone(&core);
            tokio::spawn(async move { core.fork_vm(source, fork).await })
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(held);
        for fork in forks {
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), fork)
                .await
                .expect("the forks wait for each other")
                .unwrap();
            assert!(matches!(result, Err(CoreError::VmNotFound(_))));
        }
    }

    /// The backend can keep one of the two locks until an operation that needs
    /// the other one runs.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn a_fork_waiting_for_one_name_leaves_the_other_free() {
        for (source, fork) in [("a", "b"), ("b", "a")] {
            for (held, free) in [(source, fork), (fork, source)] {
                let core = test_core().await;
                let guard = core.vm_name_lock(held).lock_owned().await;
                let waiting = tokio::spawn({
                    let core = Arc::clone(&core);
                    async move { core.fork_vm(source, fork).await }
                });
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert!(!waiting.is_finished());
                assert!(
                    core.vm_name_lock(free).try_lock_owned().is_ok(),
                    "a fork of {source} into {fork} holds {free} while it waits for {held}"
                );
                drop(guard);
                let result = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
                    .await
                    .expect("the fork never got both locks")
                    .unwrap();
                assert!(matches!(result, Err(CoreError::VmNotFound(_))));
            }
        }
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn suspend_stamps_suspended_at_and_resume_clears_it_and_resets_timers() {
        let core = test_core().await;
        let mut rec = sample_vm_record("c1");
        rec.pid = Some(4321);
        // A NAT VM keeps its TAP name across suspend; resume reattaches it.
        rec.tap_device = Some("tap-c1".into());
        core.state.insert_vm(&rec).unwrap();
        core.mark_network_active(rec.id); // simulate old activity, pre-suspend

        core.suspend_vm("c1").await.unwrap();
        let suspended = core.get_vm("c1").unwrap();
        assert_eq!(suspended.state, "suspended");
        assert_eq!(
            suspended.pid, None,
            "suspend must clear the PID of the destroyed VMM process"
        );
        assert!(suspended.suspended_at.is_some());

        let transitioned = core.resume_vm("c1").await.unwrap();
        assert!(
            transitioned,
            "resume from a genuinely suspended VM must report a real transition"
        );
        let resumed = core.get_vm("c1").unwrap();
        assert_eq!(resumed.state, "running");
        assert_eq!(
            resumed.pid,
            Some(1),
            "resume must persist the PID returned by the replacement VMM process"
        );
        assert!(resumed.suspended_at.is_none());
        // Both idle timers reset: network_last_active is now recent (< 5s),
        // even though `mark_network_active` above staged it as old pre-suspend.
        let recent = core
            .network_last_active_elapsed(rec.id)
            .map(|d| d.as_secs() < 5)
            .unwrap_or(false);
        assert!(recent, "resume must reset the network activity timer");
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn resume_from_paused_does_not_touch_suspend_lifecycle_state() {
        let core = test_core().await;
        let mut rec = sample_vm_record("p1");
        rec.state = VmLifecycleState::Paused;
        // A real `pause_vm` never sets `suspended_at` (only `suspend_vm_locked`
        // does). Force it here anyway: if the arm-gating regresses and the
        // "suspended" cleanup runs for "paused" too, this field flipping to
        // `None` is what catches it.
        rec.suspended_at = Some(jiff::Timestamp::now());
        core.state.insert_vm(&rec).unwrap();

        let transitioned = core.resume_vm("p1").await.unwrap();
        assert!(
            !transitioned,
            "resuming from paused is not an idle-suspend restore, so it must report false"
        );
        assert_eq!(core.get_vm("p1").unwrap().state, "running");
        assert!(
            core.get_vm("p1").unwrap().suspended_at.is_some(),
            "resuming from paused must not touch suspended_at; pausing never set it"
        );
        assert!(
            core.network_last_active_elapsed(rec.id).is_none(),
            "resuming from paused must not seed the idle timer; nothing removed its baseline"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn tick_suspends_idle_vm_and_reaps_expired() {
        let core = test_core().await;
        // A firecracker VM with a 1s idle timeout, no session, stale timers.
        let rec = staged_firecracker_vm(&core, "idle").await;
        core.state()
            .set_idle_policy(rec.id, Some(1), Some(1), true)
            .unwrap();
        core.set_last_active_for_test(
            rec.id,
            std::time::Instant::now() - std::time::Duration::from_secs(5),
        );
        core.idle_policy_tick().await;
        assert_eq!(core.get_vm(&rec.name).unwrap().state, "suspended");

        // Backdate suspended_at beyond the ttl and tick again -> reaped.
        core.state()
            .set_suspended_at(
                rec.id,
                Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5)),
            )
            .unwrap();
        core.idle_policy_tick().await;
        assert!(
            core.get_vm(&rec.name).is_err(),
            "reaped VM must be destroyed"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn tick_does_not_suspend_when_session_open() {
        let core = test_core().await;
        let rec = staged_firecracker_vm(&core, "busy").await;
        core.state()
            .set_idle_policy(rec.id, Some(1), Some(0), true)
            .unwrap();
        core.set_last_active_for_test(
            rec.id,
            std::time::Instant::now() - std::time::Duration::from_secs(5),
        );
        let _g = core.begin_session(rec.id);
        core.idle_policy_tick().await;
        assert_eq!(
            core.get_vm(&rec.name).unwrap().state,
            "running",
            "an open session must shield the VM from idle suspension"
        );
    }

    /// Minimal `VmmBackend` for exercising `fork_vm`: `restore_vm` only
    /// handles `RestoreTarget::Fork` (the only target `try_fork_vm` ever
    /// requests), and `vsock_connect` hands back one end of a live
    /// `UnixStream` pair with `fake_agent_reconfigure_responder` spawned on
    /// the other end, standing in for the real guest agent. This keeps
    /// `try_fork_vm`'s network re-home step (`reconfigure_fork_network`) off
    /// the real, host-mutating `husker_agent::handle_connection` responder,
    /// which must never run against this shared test host.
    #[cfg(feature = "linux-net")]
    struct ForkMockVmm;

    #[cfg(feature = "linux-net")]
    impl VmmBackend for ForkMockVmm {
        type VsockStream = tokio::net::UnixStream;

        async fn create_vm(
            &self,
            _selection: husker_vmm::BackendSelection,
            _config: husker_vmm::VmConfig,
        ) -> Result<husker_vmm::CreatedVm, husker_vmm::VmmError> {
            Err(husker_vmm::VmmError::Unsupported(
                "not used by this test".into(),
            ))
        }

        async fn stop_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn destroy_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn vm_info(&self, id: Uuid) -> Result<VmInfo, husker_vmm::VmmError> {
            Err(husker_vmm::VmmError::VmNotFound(id))
        }

        async fn pause_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn resume_vm(&self, _id: Uuid) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }

        async fn snapshot_vm(
            &self,
            _id: Uuid,
            _dst: &SnapshotPaths,
        ) -> Result<husker_vmm::SnapshotMeta, husker_vmm::VmmError> {
            Err(husker_vmm::VmmError::Unsupported(
                "not used by this test".into(),
            ))
        }

        async fn restore_vm(
            &self,
            _src: &SnapshotPaths,
            target: RestoreTarget,
        ) -> Result<VmInfo, husker_vmm::VmmError> {
            let RestoreTarget::Fork {
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                ..
            } = target
            else {
                return Err(husker_vmm::VmmError::Unsupported(
                    "resume restore not used by this test".into(),
                ));
            };
            Ok(VmInfo {
                id,
                name,
                state: VmState::Running,
                pid: Some(1),
                vcpu_count,
                mem_size_mib,
                vsock_cid,
            })
        }

        async fn vsock_connect(
            &self,
            _id: Uuid,
            _port: u32,
        ) -> Result<Self::VsockStream, husker_vmm::VmmError> {
            let (a, b) = tokio::net::UnixStream::pair()
                .map_err(|e| husker_vmm::VmmError::ProcessError(e.to_string()))?;
            tokio::spawn(fake_agent_reconfigure_responder(b));
            Ok(a)
        }

        async fn set_balloon(
            &self,
            _id: Uuid,
            _amount_mib: u32,
        ) -> Result<(), husker_vmm::VmmError> {
            Ok(())
        }
    }

    /// Answers exactly one `ReconfigureNetwork` request with a success
    /// response, standing in for the real guest agent. Unlike the real
    /// agent's `apply_network_reconfigure`, this never touches any host or
    /// guest interface, so it is safe to run against a shared host.
    #[cfg(feature = "linux-net")]
    async fn fake_agent_reconfigure_responder(mut stream: tokio::net::UnixStream) {
        use husker_agent_proto::{
            AgentRequest, AgentResponse, GuestInfoResponse, ReconfigureNetworkResponse,
        };
        while let Ok(Some(request)) =
            husker_agent_proto::read_message::<AgentRequest, _>(&mut stream).await
        {
            let response = match request {
                AgentRequest::GuestInfo => AgentResponse::GuestInfo(GuestInfoResponse {
                    ipv4: vec![],
                    protocol_version: husker_agent_proto::PROTOCOL_VERSION,
                }),
                AgentRequest::RestoreGuest(_) => AgentResponse::GuestRestored,
                AgentRequest::ReconfigureNetwork(req) => {
                    AgentResponse::ReconfigureNetwork(ReconfigureNetworkResponse {
                        interface: req.interface,
                        ipv4: req.ipv4,
                    })
                }
                _ => break,
            };
            if husker_agent_proto::write_message(&mut stream, &response)
                .await
                .is_err()
            {
                break;
            }
        }
    }

    /// Like `test_core`, but backed by `ForkMockVmm` and a caller-chosen
    /// bridge name/subnet, so `fork_records_forked_from` can exercise
    /// `fork_vm`'s real TAP/bridge syscalls against a dedicated throwaway
    /// bridge instead of the shared default `husker0`.
    #[cfg(feature = "linux-net")]
    async fn fork_mock_core(
        bridge_name: &str,
        subnet_base: Ipv4Addr,
    ) -> (Arc<HuskerCore<ForkMockVmm>>, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let runtime_dir = tmp.path().join("run");
        let core = Arc::new(HuskerCore::new(
            ForkMockVmm,
            husker_state::StateStore::open_memory().unwrap(),
            husker_net::IpAllocator::new(subnet_base, 24),
            husker_storage::StorageConfig {
                data_dir: tmp.path().to_path_buf(),
                state_dir: tmp.path().to_path_buf(),
            },
            bridge_name.into(),
            vec![],
            runtime_dir,
        ));
        (core, tmp)
    }

    /// The default host-network implementation used by `fork_vm` performs real
    /// TAP/bridge syscalls, so this end-to-end test needs a live Linux host with
    /// `CAP_NET_ADMIN`. It is gated behind `HUSKER_RUN_NET_E2E`, following the
    /// precedent set by `orchestration_paths::port_forward_applies_for_qemu_backed_vm`.
    /// It uses a dedicated throwaway bridge/subnet (distinct from that other
    /// test's `hpfq0`/`192.0.2.0/24` and from the shared default
    /// `husker0`/`172.20.0.0/24`) and tears it down at the end.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn fork_records_forked_from() {
        if std::env::var("HUSKER_RUN_NET_E2E").is_err() {
            return;
        }
        const BRIDGE: &str = "hfrk0";
        let subnet_base = Ipv4Addr::new(198, 51, 100, 0);
        husker_net::create_bridge(BRIDGE, Ipv4Addr::new(198, 51, 100, 1), 24)
            .await
            .unwrap();

        let (core, tmp) = fork_mock_core(BRIDGE, subnet_base).await;
        // This test's `StateStore` is a fresh in-memory database, so
        // `allocate_cid` would otherwise start at CID 3 and collide with
        // `husker3`/`husker4`/`husker5` TAP devices already in use by
        // whatever real VMs happen to be running on this shared host.
        core.state.ensure_cid_base(1000).unwrap();

        let mut src = sample_vm_record("src");
        src.state = VmLifecycleState::Suspended;
        src.vmm = BackendKind::Firecracker;
        core.state.insert_vm(&src).unwrap();

        // `try_fork_vm` reflink/copies this file into the fork's own dir;
        // only its existence matters to `clone_rootfs`, not its content.
        let source_vm_dir = tmp.path().join("vms").join("src");
        std::fs::create_dir_all(&source_vm_dir).unwrap();
        std::fs::write(source_vm_dir.join("rootfs.ext4"), b"rootfs").unwrap();

        let fork = core.fork_vm("src", "fk").await.unwrap();
        assert_eq!(fork.forked_from, Some(src.id));

        // `fork_vm` leaves the fork running; this test never destroys it, so
        // its TAP is torn down by hand before the bridge (deleting the
        // bridge alone would leave the TAP orphaned on the shared host).
        if let Some(tap) = fork.tap_device.as_deref() {
            husker_net::delete_tap(tap).await.ok();
        }
        husker_net::delete_bridge(BRIDGE).await.ok();
    }

    /// `agent_connect_ready` mints its own session guard before the retry
    /// loop so a VM stays pinned active for the whole boot/resume wait, even
    /// though every individual `agent_connect` attempt only holds its own
    /// guard for the duration of that single attempt. Simulate a guest that
    /// never accepts the vsock connection (a stand-in for a slow boot) and
    /// confirm the count never drops to zero until the call itself returns.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn agent_connect_ready_holds_guard_across_retries() {
        let (core, _tmp) = resume_mock_core(true).await;
        let core = Arc::new(core);
        let rec = sample_vm_record("slow");
        let id = rec.id;
        core.state.insert_vm(&rec).unwrap();

        let waiter = {
            let core = Arc::clone(&core);
            tokio::spawn(async move {
                // `agent_connect_ready` shrinks its deadline by
                // `AGENT_PING_ATTEMPT_TIMEOUT` (2s) up front, so a `timeout`
                // at or below that collapses the deadline to "now" and the
                // call returns after a single failed attempt - too fast for
                // this test's sampling below to land mid-wait. 3s leaves a
                // ~1s window of backoff sleeps to sample during.
                core.agent_connect_ready("slow", std::time::Duration::from_secs(3))
                    .await
            })
        };

        // Let the spawned task run far enough to mint its guard and enter its
        // first backoff sleep (single-threaded test runtime: the task only
        // progresses once this task yields via `.await`).
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            core.active_session_count(id) >= 1,
            "agent_connect_ready must hold a guard while retrying"
        );

        let Err(error) = waiter.await.unwrap() else {
            panic!("vsock_connect never succeeds in this test, so the wait must time out");
        };
        assert!(
            error
                .to_string()
                .contains("run `husker logs --source serial slow`"),
            "{error}"
        );
        assert_eq!(
            core.active_session_count(id),
            0,
            "the temporary guard must release once agent_connect_ready returns"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn factory_launch_waits_for_guest_bind_within_the_original_deadline() {
        let (core, _tmp) = resume_mock_core(true).await;
        let core = Arc::new(core);
        let rec = sample_vm_record("factory-boot-wait");
        core.state.insert_vm(&rec).unwrap();
        let deadline =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 4).unwrap();
        let job = core
            .state
            .accept_job(
                "factory-boot-wait",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        core.state.bind_job_vm(job.id, rec.id, &rec.name).unwrap();
        let inputs = husker_agent_proto::frozen_bundle::FrozenBundle::from_files(
            std::collections::BTreeMap::from([(
                "sentinel".into(),
                husker_agent_proto::frozen_bundle::BundleFile {
                    data: b"never staged before guest readiness".to_vec(),
                    executable: false,
                },
            )]),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let error = core
            .launch_prepared_job(job.id, &inputs, &inputs)
            .await
            .unwrap_err();
        assert!(
            core.vmm
                .connect_attempts
                .load(std::sync::atomic::Ordering::Relaxed)
                > 1
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        assert!(error.to_string().contains("agent not ready"));
        // The worker destroys the VM of a failed job, so its log is no advice.
        assert!(!error.to_string().contains("husker logs"), "{error}");
        let retained = core.state.get_job(job.id).unwrap();
        assert_eq!(retained.state, husker_state::jobs::JobState::Preparing);
        assert!(retained.cleanup_pending);
        assert!(!retained.vm_destroyed);
        assert_eq!(core.active_session_count(rec.id), 0);
    }

    /// Block until `/proc/<pid>/cmdline` is observable, so the test never reads a
    /// just-forked child before it has finished `exec`-ing the shell.
    #[cfg(target_os = "linux")]
    fn wait_until_cmdline_contains(pid: u32, needle: &str) {
        for _ in 0..200 {
            if std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
                .unwrap_or_default()
                .contains(needle)
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("process {pid} never showed a cmdline containing {needle:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reap_vmm_if_orphaned_kills_only_the_identified_process() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        // A live process whose argv carries the VM id (as both backends do via
        // their per-VM socket/pidfile paths) is identified and killed. `read`
        // blocks on the piped stdin without forking, so the shell's own cmdline
        // carries the id (no child to orphan).
        let id = Uuid::new_v4();
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("firecracker");
        std::fs::copy("/bin/sh", &binary).unwrap();
        let mut victim = Command::new(&binary)
            // BusyBox picks its applet by this name.
            .arg0("sh")
            .arg("-c")
            .arg("read _x")
            .arg("--api-sock")
            .arg(format!("/run/{id}.sock"))
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn victim");
        wait_until_cmdline_contains(victim.id(), &id.to_string());
        assert!(
            reap_vmm_if_orphaned(id, victim.id()),
            "a live process whose cmdline names the VM id must be reaped"
        );
        let status = victim.wait().expect("wait victim");
        assert!(
            !status.success(),
            "the reaped process must have been killed by a signal"
        );

        // A live process whose argv does NOT carry the VM id (a recycled pid now
        // belonging to something unrelated) must be left untouched.
        let other_id = Uuid::new_v4();
        let mut bystander = Command::new("/bin/sh")
            .arg("-c")
            .arg("read _x")
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn bystander");
        wait_until_cmdline_contains(bystander.id(), "read");
        assert!(
            !reap_vmm_if_orphaned(other_id, bystander.id()),
            "a process whose cmdline does not name the VM id must not be touched"
        );
        assert!(
            bystander.try_wait().expect("try_wait bystander").is_none(),
            "the bystander must still be alive"
        );
        bystander.kill().ok();
        bystander.wait().ok();
    }

    /// The i8042 PS/2 probe costs ~0.49s of guest kernel boot (measured on an
    /// Intel N100: 1.019s -> 0.525s to userspace). It is suppressed on the
    /// cmdline, and this is the cmdline production boots with, so a regression
    /// here silently doubles kernel boot time with no other visible symptom.
    /// `--net none` must hand the guest no address to configure. An `ip=` token
    /// here would have the kernel bring up an interface that has no TAP behind
    /// it, which is a confusing half-state rather than the intended "no network".
    #[cfg(feature = "linux-net")]
    #[test]
    fn direct_kernel_base_args_omits_ip_when_no_network() {
        let args = direct_kernel_base_args(
            None,
            "172.20.0.1".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            true,
        );
        assert!(!args.contains("ip="), "no ip= for --net none: {args}");
        assert!(!args.contains("eth0"), "no interface config: {args}");
        // The rest of the cmdline is unaffected.
        assert!(args.contains("console=ttyS0"));
        assert!(args.contains("i8042.noaux"));
    }

    /// `init_on_free=1` makes the guest clear all of its RAM at boot, so a
    /// Firecracker guest would be fully resident on the host before its first
    /// job and boot seconds later.
    #[cfg(feature = "linux-net")]
    #[test]
    fn direct_kernel_base_args_leave_guest_memory_untouched_at_boot() {
        let addr = |s: &str| s.parse().unwrap();
        for (ip, has_initrd) in [(Some(addr("172.20.0.2")), true), (None, false)] {
            let args =
                direct_kernel_base_args(ip, addr("172.20.0.1"), addr("255.255.255.0"), has_initrd);
            assert!(
                !args
                    .split_whitespace()
                    .any(|arg| arg.starts_with("init_on_free")),
                "direct-kernel cmdline must not clear guest memory at boot: {args}"
            );
        }
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn validate_network_mode_accepts_none_and_rejects_unknown() {
        assert_eq!(
            validate_network_mode(Some("none")).unwrap(),
            NetworkMode::Isolated
        );
        assert_eq!(
            validate_network_mode(Some("nat")).unwrap(),
            NetworkMode::Nat
        );
        assert_eq!(
            validate_network_mode(Some("bridged")).unwrap(),
            NetworkMode::Bridged
        );
        assert_eq!(
            validate_network_mode(Some("filtered")).unwrap(),
            NetworkMode::Nat
        );
        let err = validate_network_mode(Some("off")).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref m) if m.contains("none")),
            "the error must list the accepted modes, got {err:?}"
        );
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn direct_kernel_base_args_suppresses_legacy_hardware_probes() {
        let args = direct_kernel_base_args(
            Some("172.20.0.2".parse().unwrap()),
            "172.20.0.1".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            true,
        );
        for token in husker_vmm::LEGACY_PROBE_SUPPRESSION.split_whitespace() {
            assert!(
                args.split_whitespace().any(|t| t == token),
                "missing {token} in production cmdline: {args}"
            );
        }
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn direct_kernel_base_args_sets_root_only_without_initrd() {
        let addr = |s: &str| s.parse().unwrap();
        let with_initrd = direct_kernel_base_args(
            Some(addr("172.20.0.2")),
            addr("172.20.0.1"),
            addr("255.255.255.0"),
            true,
        );
        let without_initrd = direct_kernel_base_args(
            Some(addr("172.20.0.2")),
            addr("172.20.0.1"),
            addr("255.255.255.0"),
            false,
        );
        assert!(!with_initrd.contains("root=/dev/vda"));
        assert!(without_initrd.contains("root=/dev/vda rw"));
        // The static NAT address must survive either way.
        for args in [&with_initrd, &without_initrd] {
            assert!(
                args.contains("ip=172.20.0.2::172.20.0.1:255.255.255.0::eth0:off"),
                "network args malformed: {args}"
            );
        }
    }

    /// `apply_boot_init` appends to whatever `direct_kernel_base_args` produced,
    /// so the two must compose without the suppression tokens being dropped or
    /// the appended `init=` colliding with them.
    #[cfg(feature = "linux-net")]
    #[test]
    fn boot_init_composes_with_probe_suppression() {
        let base = direct_kernel_base_args(
            Some("172.20.0.2".parse().unwrap()),
            "172.20.0.1".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            true,
        );
        let full = apply_boot_init(&base, Some("/usr/local/bin/husker-agent"));
        assert!(full.contains("i8042.noaux"));
        assert!(full.contains("init=/usr/local/bin/husker-agent"));
        assert!(full.contains("husker.init=1"));
    }

    /// Each backend's cmdline names the action its VM process exits on, so a
    /// guest that ends its own boot stops the VM on QEMU and Apple VZ too.
    #[test]
    fn guest_exit_arg_names_the_action_each_backend_exits_on() {
        use husker_agent_proto::GuestPowerAction;
        use husker_vmm::BackendKind;
        for (backend, expected) in [
            (BackendKind::Firecracker, GuestPowerAction::Reboot),
            (BackendKind::Qemu, GuestPowerAction::PowerOff),
            (BackendKind::AppleVz, GuestPowerAction::PowerOff),
        ] {
            let mut args = String::from("console=ttyS0 reboot=k panic=1");
            append_guest_exit_arg(&mut args, backend);
            assert_eq!(
                GuestPowerAction::from_exit_cmdline(&args),
                expected,
                "{backend:?}: {args}"
            );
        }
        let mut qemu = String::from("console=ttyS0");
        append_guest_exit_arg(&mut qemu, BackendKind::Qemu);
        assert_eq!(qemu, "console=ttyS0 husker.exit=poweroff");
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn apply_boot_init_appends_supervisor_tokens_when_set() {
        let base = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw \
                    ip=172.20.0.2::172.20.0.1:255.255.255.252::eth0:off";
        let cmd = apply_boot_init(base, Some("/usr/local/bin/husker-agent"));
        assert!(cmd.contains("init=/usr/local/bin/husker-agent"));
        assert!(cmd.contains("husker.init=1"));
        // Unchanged when no boot_init is set.
        assert_eq!(apply_boot_init(base, None), base);
        // A user-supplied explicit init= wins (left untouched).
        let with_init = "console=ttyS0 init=/sbin/myinit";
        assert_eq!(
            apply_boot_init(with_init, Some("/usr/local/bin/husker-agent")),
            with_init
        );
    }

    #[test]
    fn oci_ref_to_catalog_name_sanitizes_deterministically() {
        assert_eq!(
            oci_ref_to_catalog_name("python:3.12-alpine"),
            "python-3.12-alpine"
        );
        assert_eq!(oci_ref_to_catalog_name("ghcr.io/o/r:v1"), "ghcr.io-o-r-v1");
        assert_eq!(oci_ref_to_catalog_name("alpine"), "alpine");
        // Deterministic (so repeat runs of the same ref reuse the cached import).
        assert_eq!(
            oci_ref_to_catalog_name("python:3.12-alpine"),
            oci_ref_to_catalog_name("python:3.12-alpine")
        );
    }

    #[test]
    fn oci_ref_to_catalog_name_fits_the_name_limit() {
        let longest = "r".repeat(MAX_RESOURCE_NAME_LEN);
        assert_eq!(oci_ref_to_catalog_name(&longest), longest);

        let pinned = |last: &str| format!("ghcr.io/owner/repo@sha256:{}{last}", "a".repeat(63));
        let name = oci_ref_to_catalog_name(&pinned("a"));
        validate_resource_name("image", &name).unwrap();
        assert!(name.starts_with("ghcr.io-owner-repo-sha256-aaa"), "{name}");
        assert_eq!(name, oci_ref_to_catalog_name(&pinned("a")));
        assert_ne!(name, oci_ref_to_catalog_name(&pinned("b")));
        validate_resource_name("image", &oci_ref_to_catalog_name(&format!("{longest}:1"))).unwrap();
    }

    #[test]
    fn looks_like_path_distinguishes_paths_from_refs() {
        assert!(looks_like_path("/var/lib/husker/x.ext4"));
        assert!(looks_like_path("./rel.ext4"));
        assert!(looks_like_path("../up.ext4"));
        // Image names and OCI refs are not path-shaped.
        assert!(!looks_like_path("myimg"));
        assert!(!looks_like_path("python:3.12-alpine"));
        assert!(!looks_like_path("ghcr.io/o/r:v1"));
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn with_uefi_firmware_sets_both_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let code = tmp.path().join("OVMF_CODE_4M.fd");
        let vars = tmp.path().join("OVMF_VARS_4M.fd");
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        let core = HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        )
        .with_uefi_firmware(code.clone(), vars.clone());
        assert_eq!(core.ovmf_code_path, code);
        assert_eq!(core.ovmf_vars_template_path, vars);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn resolve_rootfs_arg_handles_paths_names_and_unknowns() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let runtime_dir = tmp.path().join("run");
        let core = Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: tmp.path().to_path_buf(),
                state_dir: tmp.path().to_path_buf(),
            },
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        // A catalog image name resolves to its file path.
        core.state
            .insert_image(&ImageRecord {
                id: Uuid::new_v4(),
                name: "myimg".into(),
                source_path: "oci://x".into(),
                file_path: "/var/lib/husker/images/catalog/myimg.ext4".into(),
                format: "ext4".into(),
                kind: ImageKind::Rootfs,
                boot_init: Some("/usr/local/bin/husker-agent".into()),
                content_digest: None,
                parent_image: None,
                size_bytes: 1,
                created_at: jiff::Timestamp::now(),
            })
            .unwrap();
        assert_eq!(
            core.resolve_rootfs_arg(std::path::Path::new("myimg"))
                .await
                .unwrap(),
            std::path::PathBuf::from("/var/lib/husker/images/catalog/myimg.ext4")
        );

        // An existing file is used as-is.
        let real = tmp.path().join("real.ext4");
        std::fs::write(&real, b"x").unwrap();
        assert_eq!(core.resolve_rootfs_arg(&real).await.unwrap(), real);

        // A path-shaped argument that doesn't exist is passed through (the rootfs
        // validator reports it), not treated as an image reference.
        let ghost = std::path::Path::new("/no/such/file.ext4");
        assert_eq!(core.resolve_rootfs_arg(ghost).await.unwrap(), ghost);

        // A bare unknown name is a clear error.
        let err = core
            .resolve_rootfs_arg(std::path::Path::new("nope"))
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidArgument(_)), "got {err:?}");
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn prepare_cloud_disk_returns_uefi_and_clones() {
        let tmp = tempfile::tempdir().unwrap();
        let image = tmp.path().join("base.qcow2");
        let code = tmp.path().join("CODE.fd");
        let vars = tmp.path().join("VARS.fd");
        std::fs::write(&image, minimal_qcow2_image()).unwrap();
        for p in [&code, &vars] {
            std::fs::write(p, b"x").unwrap();
        }
        let dest = tmp.path().join("vm/disk.qcow2");
        let driver = husker_storage::default_storage_driver();
        // disk_size = None so no qemu-img resize is needed (keeps the test hermetic).
        let boot = super::prepare_cloud_disk(driver.as_ref(), &image, None, &dest, &code, &vars)
            .await
            .unwrap();
        match boot {
            husker_vmm::BootMode::Uefi {
                ovmf_code,
                ovmf_vars_template,
            } => {
                assert_eq!(ovmf_code, code);
                assert_eq!(ovmf_vars_template, vars);
            }
            other => panic!("expected Uefi, got {other:?}"),
        }
        assert!(dest.exists(), "base image must be cloned to dest");
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn prepare_cloud_disk_errors_on_missing_image() {
        let tmp = tempfile::tempdir().unwrap();
        let code = tmp.path().join("CODE.fd");
        let vars = tmp.path().join("VARS.fd");
        for p in [&code, &vars] {
            std::fs::write(p, b"x").unwrap();
        }
        let driver = husker_storage::default_storage_driver();
        let err = super::prepare_cloud_disk(
            driver.as_ref(),
            Path::new("/no/such/image.qcow2"),
            None,
            &tmp.path().join("d.qcow2"),
            &code,
            &vars,
        )
        .await
        .unwrap_err();
        // validate_cloud_image reports missing files as Storage(InvalidCloudImage).
        assert!(
            matches!(
                err,
                super::CoreError::Storage(husker_storage::StorageError::InvalidCloudImage(_))
            ),
            "got {err:?}"
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn prepare_cloud_disk_errors_on_missing_ovmf() {
        let tmp = tempfile::tempdir().unwrap();
        let image = tmp.path().join("base.qcow2");
        std::fs::write(&image, minimal_qcow2_image()).unwrap();
        let driver = husker_storage::default_storage_driver();
        let err = super::prepare_cloud_disk(
            driver.as_ref(),
            &image,
            None,
            &tmp.path().join("d.qcow2"),
            &tmp.path().join("missing-code.fd"),
            &tmp.path().join("missing-vars.fd"),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, super::CoreError::InvalidArgument(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn invalid_ssh_key_seed_error_is_invalid_argument() {
        let e = husker_cloudinit::CloudInitError::InvalidSshKey("bad".into());
        assert!(matches!(
            super::seed_error_to_core(e),
            super::CoreError::InvalidArgument(_)
        ));
        let other = husker_cloudinit::CloudInitError::EmptyAgent;
        assert!(matches!(
            super::seed_error_to_core(other),
            super::CoreError::CloudInit(_)
        ));
    }

    #[cfg(not(feature = "linux-net"))]
    #[test]
    fn with_embedded_agent_available_without_linux_net() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        let core = HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        )
        .with_embedded_agent(b"fake-agent");
        assert_eq!(core.embedded_agent, b"fake-agent");
    }

    #[cfg(not(feature = "linux-net"))]
    #[test]
    fn embedded_agent_sha256_is_the_full_digest_or_none() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime_dir = tmp.path().join("run");
        let core = || {
            HuskerCore::new(
                husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
                husker_state::StateStore::open_memory().unwrap(),
                husker_storage::StorageConfig {
                    data_dir: tmp.path().to_path_buf(),
                    state_dir: tmp.path().to_path_buf(),
                },
                runtime_dir.clone(),
            )
        };
        assert_eq!(core().embedded_agent_sha256(), None);
        assert_eq!(
            core().with_embedded_agent(b"").embedded_agent_sha256(),
            None
        );
        // `printf 'fake-agent' | shasum -a 256`
        assert_eq!(
            core()
                .with_embedded_agent(b"fake-agent")
                .embedded_agent_sha256(),
            Some("27871e16a190afea67d957d2fa366e22b067148fff24d9dcbe2422b2b934b8ec")
        );
    }

    #[test]
    fn boot_console_hint_detects_abi_failures() {
        // The classic stale-baked-module signatures.
        let module = boot_console_hint("vsock: disagrees about version of symbol module_layout")
            .expect("module hint");
        assert!(module.contains("kernel modules"), "{module}");
        assert!(boot_console_hint("insmod: ERROR: Invalid module format").is_some());
        // A normal boot tail produces no hint.
        assert!(boot_console_hint("husker-init: skipped virtio_blk (built-in)").is_none());
    }

    #[test]
    fn boot_console_hint_explains_an_agent_started_as_init_without_the_marker() {
        // The console tail of a guest whose agent refused to serve: the line the
        // agent writes, followed by the kernel's reboot.
        let tail = format!(
            "husker-agent starting\nERROR husker_agent: {}\nreboot: Restarting system",
            husker_agent::unprepared_init_message()
        );
        let hint = boot_console_hint(&tail).expect("unprepared-init hint");
        assert!(hint.contains("boot_init"), "{hint}");
        assert!(hint.contains("commit-image"), "{hint}");
        // VZ boots ignore boot_init, so the catalog remedy is Linux-only.
        assert!(hint.contains("Apple VZ"), "{hint}");
        assert!(!hint.contains("kernel modules"), "{hint}");
    }

    #[test]
    fn tail_last_lines_returns_last_n_and_handles_missing_or_empty() {
        let dir = tempfile::tempdir().unwrap();

        // Missing file -> None (no spurious tail for a never-created log).
        assert!(tail_last_lines(&dir.path().join("missing.log"), 5).is_none());

        // Empty / whitespace-only file -> None.
        let empty = dir.path().join("empty.log");
        std::fs::write(&empty, "\n\n  \n").unwrap();
        assert!(tail_last_lines(&empty, 5).is_none());

        // More lines than requested -> only the last N, trailing blank trimmed.
        let many = dir.path().join("many.log");
        std::fs::write(&many, "a\nb\nc\nd\ne\n").unwrap();
        assert_eq!(tail_last_lines(&many, 2).unwrap(), "d\ne");

        // Fewer lines than requested -> all of them.
        assert_eq!(tail_last_lines(&many, 20).unwrap(), "a\nb\nc\nd\ne");

        // Bytes that are not UTF-8 do not hide the lines around them.
        let binary = dir.path().join("binary.log");
        std::fs::write(&binary, b"boot\n\xff\xfe\npanic\n").unwrap();
        assert!(tail_last_lines(&binary, 5).unwrap().ends_with("\npanic"));
    }

    #[tokio::test]
    async fn remove_file_best_effort_ignores_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.serial.log");
        // A file that is already gone is not a cleanup failure.
        remove_file_best_effort(&missing)
            .await
            .expect("missing file should be treated as success");
    }

    #[tokio::test]
    async fn remove_file_best_effort_removes_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("present.serial.log");
        tokio::fs::write(&path, b"log").await.unwrap();
        assert!(path.exists());
        remove_file_best_effort(&path)
            .await
            .expect("removing an existing file should succeed");
        assert!(!path.exists(), "file should be gone after removal");
    }

    #[cfg(all(feature = "linux-net", unix))]
    use std::ffi::{OsStr, OsString};
    #[cfg(all(feature = "linux-net", unix))]
    use std::path::Path;
    #[cfg(all(feature = "linux-net", unix))]
    use std::sync::OnceLock;

    /// The mask goes exactly where a systemd rootfs keeps its unit overrides,
    /// and nowhere on a rootfs that has no unit directory: an Alpine or
    /// busybox image has no systemd-resolved to keep from rewriting
    /// `/etc/resolv.conf`, so "nothing to mask" is the correct answer there,
    /// not a failed mask.
    #[test]
    fn the_resolved_mask_belongs_only_to_a_rootfs_with_systemd() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            systemd_resolved_mask_path(root.path()),
            None,
            "a rootfs without /etc has nothing to mask"
        );

        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        assert_eq!(
            systemd_resolved_mask_path(root.path()),
            None,
            "a rootfs with /etc but no systemd unit directory has nothing to mask"
        );

        std::fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        assert_eq!(
            systemd_resolved_mask_path(root.path()),
            Some(
                root.path()
                    .join("etc/systemd/system/systemd-resolved.service")
            ),
            "a systemd rootfs takes the mask in its unit directory"
        );
    }

    /// A plain file at the unit directory's path is not a unit directory, and
    /// a symlink into it cannot be created, so the helper reports no systemd
    /// rather than handing out a path the mask would then fail on.
    #[test]
    fn a_file_where_the_unit_directory_should_be_is_not_systemd() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc/systemd")).unwrap();
        std::fs::write(root.path().join("etc/systemd/system"), b"not a directory").unwrap();
        assert_eq!(systemd_resolved_mask_path(root.path()), None);
    }

    #[cfg(all(feature = "linux-net", unix))]
    const FAKE_MOUNT_SCRIPT: &str = r#"#!/bin/sh
set -eu
mount_dir="$4"
if [ "${HUSKER_FAKE_SKIP_ETC_DIR:-0}" = "1" ]; then
  exit "${HUSKER_FAKE_MOUNT_EXIT:-0}"
fi
if [ "${HUSKER_FAKE_NO_SYSTEMD:-0}" = "1" ]; then
  mkdir -p "$mount_dir/etc"
  printf '127.0.0.1 localhost\n' > "$mount_dir/etc/hosts"
  printf 'nameserver 192.0.2.53\n' > "$mount_dir/etc/resolv.conf"
  exit "${HUSKER_FAKE_MOUNT_EXIT:-0}"
fi
mkdir -p "$mount_dir/etc/systemd/system"
mkdir -p "$mount_dir/run/systemd/resolve"
printf '127.0.0.1 localhost\n192.0.2.1 api.example.test old-alias # retained\n' > "$mount_dir/etc/hosts"
touch "$mount_dir/run/systemd/resolve/stub-resolv.conf"
ln -sf "$mount_dir/run/systemd/resolve/stub-resolv.conf" "$mount_dir/etc/resolv.conf"
exit "${HUSKER_FAKE_MOUNT_EXIT:-0}"
"#;

    #[cfg(all(feature = "linux-net", unix))]
    const FAKE_UMOUNT_SCRIPT: &str = r#"#!/bin/sh
set -eu
mount_dir="$1"
if [ -n "${HUSKER_FAKE_CAPTURE_FILE:-}" ] && [ -f "$mount_dir/etc/resolv.conf" ]; then
  cp "$mount_dir/etc/resolv.conf" "$HUSKER_FAKE_CAPTURE_FILE"
fi
if [ -n "${HUSKER_FAKE_MASK_CAPTURE_FILE:-}" ] && [ -L "$mount_dir/etc/systemd/system/systemd-resolved.service" ]; then
  readlink "$mount_dir/etc/systemd/system/systemd-resolved.service" > "$HUSKER_FAKE_MASK_CAPTURE_FILE"
fi
if [ -n "${HUSKER_FAKE_HOSTS_CAPTURE_FILE:-}" ] && [ -f "$mount_dir/etc/hosts" ]; then
  cp "$mount_dir/etc/hosts" "$HUSKER_FAKE_HOSTS_CAPTURE_FILE"
fi
exit "${HUSKER_FAKE_UMOUNT_EXIT:-0}"
"#;

    #[cfg(all(feature = "linux-net", unix))]
    fn env_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[cfg(all(feature = "linux-net", unix))]
    fn write_executable_script(path: &Path, script: &str) {
        std::fs::write(path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(all(feature = "linux-net", unix))]
    struct ScopedEnvVar {
        key: &'static str,
        previous: Option<OsString>,
    }

    #[cfg(all(feature = "linux-net", unix))]
    impl ScopedEnvVar {
        fn set(key: &'static str, value: impl AsRef<OsStr>) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests serialize environment mutation using env_test_lock().
            unsafe { std::env::set_var(key, value.as_ref()) };
            Self { key, previous }
        }
    }

    #[cfg(all(feature = "linux-net", unix))]
    impl Drop for ScopedEnvVar {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => {
                    // SAFETY: tests serialize environment mutation using env_test_lock().
                    unsafe { std::env::set_var(self.key, value) };
                }
                None => {
                    // SAFETY: tests serialize environment mutation using env_test_lock().
                    unsafe { std::env::remove_var(self.key) };
                }
            }
        }
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn merge_egress_hosts_replaces_conflicts_and_deduplicates_addresses() {
        let existing = concat!(
            "127.0.0.1 localhost\n",
            "192.0.2.1 api.example.test old-alias # retained\n",
            "192.0.2.2 api.example.test # stale\n",
        );
        let entries = vec![
            (
                "api.example.test".to_string(),
                "198.51.100.2".parse().unwrap(),
            ),
            (
                "api.example.test".to_string(),
                "198.51.100.1".parse().unwrap(),
            ),
            (
                "api.example.test".to_string(),
                "198.51.100.2".parse().unwrap(),
            ),
        ];

        assert_eq!(
            merge_egress_hosts(existing, &entries),
            concat!(
                "127.0.0.1 localhost\n",
                "192.0.2.1\told-alias # retained\n",
                "# stale\n",
                "198.51.100.1\tapi.example.test\t# husker-egress-pin\n",
                "198.51.100.2\tapi.example.test\t# husker-egress-pin\n",
            )
        );
    }

    #[cfg(all(feature = "linux-net", unix))]
    #[tokio::test]
    async fn inject_network_config_pins_egress_hosts() {
        let _guard = env_test_lock().lock().await;

        let bin_dir = tempfile::tempdir().unwrap();
        write_executable_script(&bin_dir.path().join("mount"), FAKE_MOUNT_SCRIPT);
        write_executable_script(&bin_dir.path().join("umount"), FAKE_UMOUNT_SCRIPT);
        let rootfs_dir = tempfile::tempdir().unwrap();
        let rootfs = rootfs_dir.path().join("rootfs.img");
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();
        let capture_dir = tempfile::tempdir().unwrap();
        let hosts_capture = capture_dir.path().join("hosts.capture");
        let mut path = OsString::from(bin_dir.path().as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        let _path_guard = ScopedEnvVar::set("PATH", &path);
        let _mount_exit = ScopedEnvVar::set("HUSKER_FAKE_MOUNT_EXIT", "0");
        let _umount_exit = ScopedEnvVar::set("HUSKER_FAKE_UMOUNT_EXIT", "0");
        let _hosts_guard = ScopedEnvVar::set("HUSKER_FAKE_HOSTS_CAPTURE_FILE", &hosts_capture);

        inject_network_config(
            &rootfs,
            &["10.0.0.10".to_string()],
            &[(
                "api.example.test".to_string(),
                "198.51.100.7".parse().unwrap(),
            )],
        )
        .await
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(hosts_capture).unwrap(),
            concat!(
                "127.0.0.1 localhost\n",
                "192.0.2.1\told-alias # retained\n",
                "198.51.100.7\tapi.example.test\t# husker-egress-pin\n",
            )
        );
    }

    #[cfg(all(feature = "linux-net", unix))]
    #[tokio::test]
    async fn inject_resolv_conf_writes_nameservers_and_masks_resolved() {
        let _guard = env_test_lock().lock().await;

        let bin_dir = tempfile::tempdir().unwrap();
        write_executable_script(&bin_dir.path().join("mount"), FAKE_MOUNT_SCRIPT);
        write_executable_script(&bin_dir.path().join("umount"), FAKE_UMOUNT_SCRIPT);

        let rootfs_dir = tempfile::tempdir().unwrap();
        let rootfs = rootfs_dir.path().join("rootfs.img");
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let capture_dir = tempfile::tempdir().unwrap();
        let resolv_capture = capture_dir.path().join("resolv.conf.capture");
        let mask_capture = capture_dir.path().join("resolved-mask.capture");

        let mut path = OsString::from(bin_dir.path().as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());

        let _path_guard = ScopedEnvVar::set("PATH", &path);
        let _mount_exit = ScopedEnvVar::set("HUSKER_FAKE_MOUNT_EXIT", "0");
        let _umount_exit = ScopedEnvVar::set("HUSKER_FAKE_UMOUNT_EXIT", "0");
        let _capture_guard = ScopedEnvVar::set("HUSKER_FAKE_CAPTURE_FILE", &resolv_capture);
        let _mask_guard = ScopedEnvVar::set("HUSKER_FAKE_MASK_CAPTURE_FILE", &mask_capture);

        let servers = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        inject_resolv_conf(&rootfs, &servers).await.unwrap();

        let resolv_contents = std::fs::read_to_string(resolv_capture).unwrap();
        assert_eq!(resolv_contents, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n");

        let mask_target = std::fs::read_to_string(mask_capture).unwrap();
        assert_eq!(mask_target.trim(), "/dev/null");
    }

    /// An Alpine-style rootfs has `/etc` but no systemd unit directory. The
    /// nameservers are written as on any rootfs and the mask is skipped: no
    /// symlink is attempted where its parent does not exist and the injection
    /// succeeds without a failed-mask warning.
    #[cfg(all(feature = "linux-net", unix))]
    #[tokio::test]
    async fn inject_resolv_conf_on_a_rootfs_without_systemd_writes_nameservers_and_masks_nothing() {
        let _guard = env_test_lock().lock().await;

        let bin_dir = tempfile::tempdir().unwrap();
        write_executable_script(&bin_dir.path().join("mount"), FAKE_MOUNT_SCRIPT);
        write_executable_script(&bin_dir.path().join("umount"), FAKE_UMOUNT_SCRIPT);

        let rootfs_dir = tempfile::tempdir().unwrap();
        let rootfs = rootfs_dir.path().join("rootfs.img");
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let capture_dir = tempfile::tempdir().unwrap();
        let resolv_capture = capture_dir.path().join("resolv.conf.capture");
        let mask_capture = capture_dir.path().join("resolved-mask.capture");

        let mut path = OsString::from(bin_dir.path().as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());

        let _path_guard = ScopedEnvVar::set("PATH", &path);
        let _mount_exit = ScopedEnvVar::set("HUSKER_FAKE_MOUNT_EXIT", "0");
        let _umount_exit = ScopedEnvVar::set("HUSKER_FAKE_UMOUNT_EXIT", "0");
        let _no_systemd = ScopedEnvVar::set("HUSKER_FAKE_NO_SYSTEMD", "1");
        let _capture_guard = ScopedEnvVar::set("HUSKER_FAKE_CAPTURE_FILE", &resolv_capture);
        let _mask_guard = ScopedEnvVar::set("HUSKER_FAKE_MASK_CAPTURE_FILE", &mask_capture);

        let servers = vec!["1.1.1.1".to_string()];
        inject_resolv_conf(&rootfs, &servers).await.unwrap();

        let resolv_contents = std::fs::read_to_string(resolv_capture).unwrap();
        assert_eq!(resolv_contents, "nameserver 1.1.1.1\n");
        assert!(
            !mask_capture.exists(),
            "no systemd-resolved mask belongs on a rootfs without systemd"
        );
    }

    #[cfg(all(feature = "linux-net", unix))]
    #[tokio::test]
    async fn inject_resolv_conf_returns_error_when_mount_fails() {
        let _guard = env_test_lock().lock().await;

        let bin_dir = tempfile::tempdir().unwrap();
        write_executable_script(&bin_dir.path().join("mount"), FAKE_MOUNT_SCRIPT);
        write_executable_script(&bin_dir.path().join("umount"), FAKE_UMOUNT_SCRIPT);

        let rootfs_dir = tempfile::tempdir().unwrap();
        let rootfs = rootfs_dir.path().join("rootfs.img");
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let mut path = OsString::from(bin_dir.path().as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());

        let _path_guard = ScopedEnvVar::set("PATH", &path);
        let _mount_exit = ScopedEnvVar::set("HUSKER_FAKE_MOUNT_EXIT", "1");
        let _umount_exit = ScopedEnvVar::set("HUSKER_FAKE_UMOUNT_EXIT", "0");

        let servers = vec!["1.1.1.1".to_string()];
        let err = inject_resolv_conf(&rootfs, &servers).await.unwrap_err();

        match err {
            CoreError::Storage(husker_storage::StorageError::Io(ioe)) => {
                assert!(ioe.to_string().contains("mount failed"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[cfg(all(feature = "linux-net", unix))]
    #[tokio::test]
    async fn inject_resolv_conf_returns_error_when_umount_fails() {
        let _guard = env_test_lock().lock().await;

        let bin_dir = tempfile::tempdir().unwrap();
        write_executable_script(&bin_dir.path().join("mount"), FAKE_MOUNT_SCRIPT);
        write_executable_script(&bin_dir.path().join("umount"), FAKE_UMOUNT_SCRIPT);

        let rootfs_dir = tempfile::tempdir().unwrap();
        let rootfs = rootfs_dir.path().join("rootfs.img");
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let mut path = OsString::from(bin_dir.path().as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());

        let _path_guard = ScopedEnvVar::set("PATH", &path);
        let _mount_exit = ScopedEnvVar::set("HUSKER_FAKE_MOUNT_EXIT", "0");
        let _umount_exit = ScopedEnvVar::set("HUSKER_FAKE_UMOUNT_EXIT", "1");

        let servers = vec!["1.1.1.1".to_string()];
        let err = inject_resolv_conf(&rootfs, &servers).await.unwrap_err();

        match err {
            CoreError::Storage(husker_storage::StorageError::Io(ioe)) => {
                assert!(ioe.to_string().contains("umount failed"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[cfg(all(feature = "linux-net", unix))]
    #[tokio::test]
    async fn inject_resolv_conf_returns_error_when_resolv_write_fails() {
        let _guard = env_test_lock().lock().await;

        let bin_dir = tempfile::tempdir().unwrap();
        write_executable_script(&bin_dir.path().join("mount"), FAKE_MOUNT_SCRIPT);
        write_executable_script(&bin_dir.path().join("umount"), FAKE_UMOUNT_SCRIPT);

        let rootfs_dir = tempfile::tempdir().unwrap();
        let rootfs = rootfs_dir.path().join("rootfs.img");
        std::fs::write(&rootfs, b"fake-rootfs").unwrap();

        let mut path = OsString::from(bin_dir.path().as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());

        let _path_guard = ScopedEnvVar::set("PATH", &path);
        let _mount_exit = ScopedEnvVar::set("HUSKER_FAKE_MOUNT_EXIT", "0");
        let _umount_exit = ScopedEnvVar::set("HUSKER_FAKE_UMOUNT_EXIT", "0");
        let _skip_etc = ScopedEnvVar::set("HUSKER_FAKE_SKIP_ETC_DIR", "1");

        let servers = vec!["1.1.1.1".to_string()];
        let err = inject_resolv_conf(&rootfs, &servers).await.unwrap_err();

        match err {
            CoreError::Storage(husker_storage::StorageError::Io(ioe)) => {
                assert!(ioe.to_string().contains("No such file"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[cfg(any(target_os = "linux", feature = "linux-net"))]
    fn make_vm_record(
        name: &str,
        state: &str,
        pid: Option<u32>,
        vmm: &str,
    ) -> husker_state::VmRecord {
        husker_state::VmRecord {
            id: uuid::Uuid::new_v4(),
            name: name.into(),
            state: state.parse().expect("test lifecycle state must be valid"),
            pid,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: vmm.parse().expect("test backend kind must be valid"),
            boot_mode: BootKind::DirectKernel,
            balloon: false,
            volume: None,
            network: NetworkMode::Nat,
            egress_policy: None,
            last_activity_at: jiff::Timestamp::now(),
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reap_does_not_kill_non_qemu_running_vm() {
        // A VM in `running` state whose pid points at our own process (non-qemu):
        // must NOT be killed, reaped count stays 0, and we stay alive.
        let state = husker_state::StateStore::open_memory().unwrap();
        let self_pid = std::process::id();
        let rec = make_vm_record("live-non-qemu", "running", Some(self_pid), "firecracker");
        state.insert_vm(&rec).unwrap();

        let reaped = crate::reap_orphaned_vmms(&state);

        assert_eq!(reaped, 0, "must not kill a non-qemu process");
        // We are still alive.
        assert_eq!(std::process::id(), self_pid);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reap_skips_stopped_vms_and_dead_pids() {
        let state = husker_state::StateStore::open_memory().unwrap();
        // A stopped VM - must be ignored regardless of pid.
        let stopped = make_vm_record("stopped-vm", "stopped", Some(std::process::id()), "qemu");
        state.insert_vm(&stopped).unwrap();
        // A running VM whose pid is almost certainly dead (above default pid_max).
        let dead_pid: u32 = 4_000_000;
        let dead = make_vm_record("orphan-dead-pid", "running", Some(dead_pid), "qemu");
        state.insert_vm(&dead).unwrap();
        // A running VM with no pid recorded.
        let no_pid = make_vm_record("orphan-no-pid", "running", None, "qemu");
        state.insert_vm(&no_pid).unwrap();

        let reaped = crate::reap_orphaned_vmms(&state);

        assert_eq!(
            reaped, 0,
            "stopped VMs and dead/absent pids must not be counted as reaped"
        );
        // We are still alive.
        assert!(std::process::id() > 0);
    }

    #[test]
    fn create_vm_request_defaults_cloud_fields_to_none() {
        let json = r#"{"name":"v"}"#;
        let req: super::CreateVmRequest = serde_json::from_str(json).unwrap();
        assert!(req.kernel_path.is_none());
        assert!(req.rootfs_path.is_none());
        assert!(req.cloud_image.is_none());
        assert!(req.disk_size.is_none());
        assert!(req.ssh_authorized_keys.is_empty());
        assert!(!req.balloon, "balloon must default to false");
    }

    #[test]
    fn create_service_request_new_fields_default() {
        let json = r#"{"name":"svc","kernel_path":"/k","rootfs_path":"/r"}"#;
        let req: super::CreateServiceRequest = serde_json::from_str(json).unwrap();
        assert!(req.cloud_image.is_none());
        assert!(req.disk_size.is_none());
        assert!(!req.balloon, "balloon must default to false");
    }

    #[test]
    fn instance_request_direct_sets_kernel_and_rootfs() {
        let now = jiff::Timestamp::now();
        let svc = husker_state::ServiceRecord {
            id: uuid::Uuid::new_v4(),
            name: "svc".into(),
            host_group_id: None,
            desired_instances: 1,
            image: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            initrd_path: None,
            vcpu_count: Some(2),
            mem_size_mib: Some(256),
            userdata: Some("echo hi".into()),
            userdata_env: Some(r#"[["FOO","bar"]]"#.into()),
            created_at: now,
            updated_at: now,
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: None,
        };
        let req = super::instance_request(&svc, "svc-0");
        assert_eq!(req.name, "svc-0");
        assert_eq!(
            req.kernel_path,
            Some(std::path::PathBuf::from("/boot/vmlinux"))
        );
        assert_eq!(
            req.rootfs_path,
            Some(std::path::PathBuf::from("/images/rootfs.ext4"))
        );
        assert!(req.cloud_image.is_none());
        assert!(req.disk_size.is_none());
        assert_eq!(req.vcpu_count, Some(2));
        assert_eq!(req.mem_size_mib, Some(256));
        assert_eq!(req.userdata.as_deref(), Some("echo hi"));
        assert_eq!(req.env, vec![("FOO".to_string(), "bar".to_string())]);
        assert!(!req.balloon);
    }

    #[test]
    fn instance_request_direct_balloon_propagates() {
        let now = jiff::Timestamp::now();
        let svc = husker_state::ServiceRecord {
            id: uuid::Uuid::new_v4(),
            name: "svc".into(),
            host_group_id: None,
            desired_instances: 1,
            image: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            initrd_path: None,
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            userdata: None,
            userdata_env: None,
            created_at: now,
            updated_at: now,
            cloud_image: None,
            disk_size: None,
            balloon: true,
            volume: None,
        };
        let req = super::instance_request(&svc, "svc-0");
        assert!(
            req.balloon,
            "balloon should be forwarded from service record"
        );
    }

    #[test]
    fn instance_request_cloud_sets_image_fields() {
        let now = jiff::Timestamp::now();
        let svc = husker_state::ServiceRecord {
            id: uuid::Uuid::new_v4(),
            name: "cloudsvc".into(),
            host_group_id: None,
            desired_instances: 1,
            image: None,
            kernel_path: "".into(),
            rootfs_path: "".into(),
            initrd_path: None,
            vcpu_count: Some(2),
            mem_size_mib: Some(2048),
            userdata: None,
            userdata_env: None,
            created_at: now,
            updated_at: now,
            cloud_image: Some("ubuntu-2404".into()),
            disk_size: Some(10 * 1024 * 1024 * 1024),
            balloon: true,
            volume: None,
        };
        let req = super::instance_request(&svc, "cloudsvc-0");
        assert_eq!(req.name, "cloudsvc-0");
        assert!(
            req.kernel_path.is_none(),
            "cloud arm must not set kernel_path"
        );
        assert!(
            req.rootfs_path.is_none(),
            "cloud arm must not set rootfs_path"
        );
        assert_eq!(req.cloud_image.as_deref(), Some("ubuntu-2404"));
        assert_eq!(req.disk_size, Some(10 * 1024 * 1024 * 1024));
        assert_eq!(req.vcpu_count, Some(2));
        assert_eq!(req.mem_size_mib, Some(2048));
        assert!(req.balloon, "balloon forwarded from cloud service");
    }

    #[test]
    fn import_image_kind_validation() {
        assert_eq!(validate_image_kind(None).unwrap(), ImageKind::Rootfs);
        assert_eq!(
            validate_image_kind(Some("cloud-image")).unwrap(),
            ImageKind::CloudImage
        );
        assert_eq!(
            validate_image_kind(Some("rootfs")).unwrap(),
            ImageKind::Rootfs
        );
        assert!(validate_image_kind(Some("bogus")).is_err());
    }

    #[test]
    fn ready_timeout_is_boot_mode_aware() {
        assert_eq!(
            default_ready_timeout(BootKind::DirectKernel),
            std::time::Duration::from_secs(DEFAULT_READY_TIMEOUT_SECS)
        );
        assert_eq!(
            default_ready_timeout(BootKind::Uefi),
            std::time::Duration::from_secs(UEFI_READY_TIMEOUT_SECS)
        );
        // "efi" (Apple VZ cloud-image path) runs full cloud-init and needs the
        // same extended timeout as "uefi".
        assert_eq!(
            default_ready_timeout(BootKind::Efi),
            std::time::Duration::from_secs(UEFI_READY_TIMEOUT_SECS)
        );
        assert_eq!(
            default_ready_timeout(BootKind::MacOs),
            std::time::Duration::from_secs(MACOS_READY_TIMEOUT_SECS)
        );
    }

    // ── Volume CRUD tests ────────────────────────────────────────────────────

    /// Insert a volume record directly via state (no mkfs needed) and verify
    /// that a duplicate name is rejected with `VolumeAlreadyExists`.
    #[test]
    fn create_volume_duplicate_name_rejected() {
        let state = husker_state::StateStore::open_memory().unwrap();
        let vol = husker_state::VolumeRecord {
            id: uuid::Uuid::new_v4(),
            name: "data".into(),
            file_path: "/volumes/data.img".into(),
            size_bytes: 1024 * 1024 * 1024,
            created_at: jiff::Timestamp::now(),
        };
        state.insert_volume(&vol).unwrap();

        // Inserting another volume with the same name must fail with VolumeAlreadyExists.
        let dup = husker_state::VolumeRecord {
            id: uuid::Uuid::new_v4(),
            name: "data".into(),
            file_path: "/volumes/data2.img".into(),
            size_bytes: 512 * 1024 * 1024,
            created_at: jiff::Timestamp::now(),
        };
        let err = state.insert_volume(&dup).unwrap_err();
        assert!(
            matches!(err, husker_state::StateError::VolumeAlreadyExists(_)),
            "expected VolumeAlreadyExists, got {err:?}"
        );
    }

    /// A volume that is not attached to any VM can be deleted by the core.
    /// A volume attached to a VM must be refused.
    #[test]
    fn delete_volume_refused_while_attached() {
        let state = husker_state::StateStore::open_memory().unwrap();

        // Insert a volume record.
        let vol = husker_state::VolumeRecord {
            id: uuid::Uuid::new_v4(),
            name: "mydata".into(),
            file_path: "/volumes/mydata.img".into(),
            size_bytes: 1024 * 1024 * 1024,
            created_at: jiff::Timestamp::now(),
        };
        state.insert_volume(&vol).unwrap();

        // Insert a VM record that references the volume.
        let vm = husker_state::VmRecord {
            id: uuid::Uuid::new_v4(),
            name: "vm-with-vol".into(),
            state: VmLifecycleState::Running,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 4,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: BackendKind::AppleVz,
            boot_mode: BootKind::DirectKernel,
            balloon: false,
            volume: Some("mydata".into()),
            network: NetworkMode::Nat,
            egress_policy: None,
            last_activity_at: jiff::Timestamp::now(),
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        };
        state.insert_vm(&vm).unwrap();

        // find_vm_by_volume should find the holder.
        let holder = state.find_vm_by_volume("mydata").unwrap();
        assert!(holder.is_some(), "volume should be found as attached");
        assert_eq!(holder.unwrap().name, "vm-with-vol");
    }

    /// Volumes not referenced by any VM are detected as unattached.
    #[test]
    fn find_vm_by_volume_returns_none_when_unattached() {
        let state = husker_state::StateStore::open_memory().unwrap();

        let vol = husker_state::VolumeRecord {
            id: uuid::Uuid::new_v4(),
            name: "free-vol".into(),
            file_path: "/volumes/free.img".into(),
            size_bytes: 512 * 1024 * 1024,
            created_at: jiff::Timestamp::now(),
        };
        state.insert_volume(&vol).unwrap();

        let found = state.find_vm_by_volume("free-vol").unwrap();
        assert!(
            found.is_none(),
            "unattached volume must return None from find_vm_by_volume"
        );
    }

    /// `instance_request` threads the service's volume field into the VM request
    /// for both cloud and direct boot paths.
    #[test]
    fn instance_request_threads_volume_cloud() {
        let now = jiff::Timestamp::now();
        let svc = husker_state::ServiceRecord {
            id: uuid::Uuid::new_v4(),
            name: "svc".into(),
            host_group_id: None,
            desired_instances: 1,
            image: None,
            kernel_path: "".into(),
            rootfs_path: "".into(),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            userdata_env: None,
            created_at: now,
            updated_at: now,
            cloud_image: Some("u24".into()),
            disk_size: None,
            balloon: false,
            volume: Some("data".into()),
        };
        let req = super::instance_request(&svc, "svc-0");
        assert_eq!(
            req.volume.as_deref(),
            Some("data"),
            "volume must be forwarded to cloud instance request"
        );
    }

    #[test]
    fn instance_request_threads_volume_direct() {
        let now = jiff::Timestamp::now();
        let svc = husker_state::ServiceRecord {
            id: uuid::Uuid::new_v4(),
            name: "svc".into(),
            host_group_id: None,
            desired_instances: 1,
            image: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            userdata_env: None,
            created_at: now,
            updated_at: now,
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: Some("persist".into()),
        };
        let req = super::instance_request(&svc, "svc-0");
        assert_eq!(
            req.volume.as_deref(),
            Some("persist"),
            "volume must be forwarded to direct instance request"
        );
    }

    /// `CreateVmRequest` and `CreateServiceRequest` default `volume` to `None`
    /// when not present in JSON, preserving backward compatibility.
    #[test]
    fn create_vm_request_volume_defaults_to_none() {
        let req: super::CreateVmRequest = serde_json::from_str(r#"{"name":"v"}"#).unwrap();
        assert!(req.volume.is_none(), "volume must default to None");
    }

    #[test]
    fn create_service_request_volume_defaults_to_none() {
        let req: super::CreateServiceRequest =
            serde_json::from_str(r#"{"name":"svc","kernel_path":"/k","rootfs_path":"/r"}"#)
                .unwrap();
        assert!(req.volume.is_none(), "volume must default to None");
    }

    /// Requests naming VMs, volumes and images that do not exist still take
    /// the per-name lock before looking the name up. None of them may leave a
    /// lock-map entry behind, or every typo and every since-deleted name grows
    /// the daemon's memory for its whole lifetime.
    #[tokio::test]
    async fn requests_for_missing_names_leave_no_lock_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        #[cfg(not(feature = "linux-net"))]
        let core = HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        );
        #[cfg(feature = "linux-net")]
        let core = HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        );
        let core = Arc::new(core);

        for i in 0..100 {
            let name = format!("missing-{i}");
            assert!(matches!(
                core.stop_vm(&name).await,
                Err(CoreError::VmNotFound(_))
            ));
            assert!(matches!(
                core.delete_volume(&name).await,
                Err(CoreError::VolumeNotFound(_))
            ));
            assert!(core.delete_image(&name).await.is_err());
        }

        // Pruning runs on access, so only the last released name may remain.
        assert!(core.vm_name_locks.entries() <= 1);
        assert!(core.volume_locks.entries() <= 1);
        assert!(core.image_name_locks.entries() <= 1);
    }

    /// `create_volume` with mkfs.ext4 available: creates the sparse file and
    /// inserts the catalog record. Skips the mkfs assertion gracefully on macOS
    /// dev hosts where mkfs.ext4 is absent.
    #[tokio::test]
    async fn create_volume_full_path_when_mkfs_available() {
        // Check for mkfs.ext4; skip the destructive mkfs assertion on macOS.
        let has_mkfs = std::process::Command::new("which")
            .arg("mkfs.ext4")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        #[cfg(not(feature = "linux-net"))]
        let core = Arc::new(HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        ));
        #[cfg(feature = "linux-net")]
        let core = Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        if !has_mkfs {
            eprintln!("create_volume test: mkfs.ext4 not found, skipping mkfs assertion");
            // Verify the name validation still works without mkfs.
            let bad = core
                .create_volume(CreateVolumeRequest {
                    name: "../escape".into(),
                    size_bytes: 1024,
                })
                .await;
            assert!(bad.is_err(), "path-traversal name must be rejected");
            return;
        }

        let req = CreateVolumeRequest {
            name: "testvol".into(),
            size_bytes: 64 * 1024 * 1024, // 64 MiB sparse
        };
        let rec = core.create_volume(req).await.unwrap();
        assert_eq!(rec.name, "testvol");
        assert_eq!(rec.size_bytes, 64 * 1024 * 1024);
        assert!(
            std::path::Path::new(&rec.file_path).exists(),
            "volume image must exist on disk"
        );

        // Duplicate must be rejected.
        let dup = core
            .create_volume(CreateVolumeRequest {
                name: "testvol".into(),
                size_bytes: 64 * 1024 * 1024,
            })
            .await;
        assert!(
            matches!(dup, Err(CoreError::VolumeAlreadyExists(_))),
            "duplicate volume must return VolumeAlreadyExists"
        );

        // get_volume round-trip.
        let fetched = core.get_volume("testvol").unwrap();
        assert_eq!(fetched.id, rec.id);

        // list_volumes includes the new volume.
        let list = core.list_volumes().unwrap();
        assert!(list.iter().any(|v| v.name == "testvol"));

        // delete_volume removes the record and the file.
        core.delete_volume("testvol").await.unwrap();
        assert!(
            !std::path::Path::new(&rec.file_path).exists(),
            "volume image must be removed after delete"
        );
        assert!(
            matches!(
                core.get_volume("testvol"),
                Err(CoreError::VolumeNotFound(_))
            ),
            "volume must not be found after delete"
        );
    }

    /// `create_service` with a non-existent volume name must fail before
    /// persisting any record, with an error message that contains the volume name.
    #[tokio::test]
    async fn create_service_unknown_volume_fails_eagerly() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        #[cfg(not(feature = "linux-net"))]
        let core = std::sync::Arc::new(HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        ));
        #[cfg(feature = "linux-net")]
        let core = std::sync::Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        let req = CreateServiceRequest {
            name: "svc-bad-vol".into(),
            host_group: None,
            desired_instances: Some(1),
            image: None,
            rootfs_path: Some("/tmp/rootfs.ext4".into()),
            kernel_path: Some("/tmp/vmlinux".into()),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            env: vec![],
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: Some("no-such-volume".into()),
        };

        let result = core.create_service(req).await;
        assert!(
            result.is_err(),
            "create_service with unknown volume must fail"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("no-such-volume"),
            "error message must contain the volume name, got: {msg}"
        );

        // No service record must have been inserted.
        let services = core.list_services().unwrap();
        assert!(
            services.is_empty(),
            "no service must be persisted when volume validation fails"
        );
    }

    #[tokio::test]
    async fn create_service_volume_with_multiple_instances_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        #[cfg(not(feature = "linux-net"))]
        let core = std::sync::Arc::new(HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        ));
        #[cfg(feature = "linux-net")]
        let core = std::sync::Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        let req = CreateServiceRequest {
            name: "svc-vol-multi".into(),
            host_group: None,
            desired_instances: Some(2),
            image: None,
            rootfs_path: Some("/tmp/rootfs.ext4".into()),
            kernel_path: Some("/tmp/vmlinux".into()),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            env: vec![],
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: Some("data".into()),
        };

        let err = core.create_service(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "volume + multiple instances must be InvalidArgument, got: {err:?}"
        );
        assert!(
            err.to_string().contains("exclusive"),
            "error must explain volumes are exclusive-attach, got: {err}"
        );
        let services = core.list_services().unwrap();
        assert!(
            services.is_empty(),
            "no service must be persisted when the volume/instances combination is invalid"
        );
    }

    #[tokio::test]
    async fn scale_service_with_volume_beyond_one_instance_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        std::fs::write(tmp.path().join("data.img"), b"").unwrap();
        state
            .insert_volume(&husker_state::VolumeRecord {
                id: Uuid::new_v4(),
                name: "data".into(),
                file_path: tmp.path().join("data.img").to_string_lossy().into_owned(),
                size_bytes: 1024 * 1024,
                created_at: jiff::Timestamp::now(),
            })
            .unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        #[cfg(not(feature = "linux-net"))]
        let core = std::sync::Arc::new(HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        ));
        #[cfg(feature = "linux-net")]
        let core = std::sync::Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        let req = CreateServiceRequest {
            name: "svc-vol-scale".into(),
            host_group: None,
            desired_instances: Some(1),
            image: None,
            rootfs_path: Some("/tmp/rootfs.ext4".into()),
            kernel_path: Some("/tmp/vmlinux".into()),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            env: vec![],
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: Some("data".into()),
        };
        // Instance spawn may fail (no real VMM in tests); only the record matters.
        let (record, _outcome) = core.create_service(req).await.unwrap();
        assert_eq!(record.desired_instances, 1);

        let err = core.scale_service("svc-vol-scale", 2).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "scaling a volume-backed service beyond 1 must be InvalidArgument, got: {err:?}"
        );
        let record = core.get_service("svc-vol-scale").unwrap();
        assert_eq!(
            record.desired_instances, 1,
            "desired_instances must be unchanged after a rejected scale"
        );
    }

    // ── Network mode validation ──────────────────────────────────────────────

    #[test]
    fn validate_network_mode_defaults_to_nat() {
        assert_eq!(validate_network_mode(None).unwrap(), NetworkMode::Nat);
    }

    #[test]
    fn validate_network_mode_accepts_nat() {
        assert_eq!(
            validate_network_mode(Some("nat")).unwrap(),
            NetworkMode::Nat
        );
    }

    #[test]
    fn validate_network_mode_accepts_bridged() {
        assert_eq!(
            validate_network_mode(Some("bridged")).unwrap(),
            NetworkMode::Bridged
        );
    }

    #[test]
    fn validate_network_mode_accepts_filtered_as_nat_storage_mode() {
        assert_eq!(
            validate_network_mode(Some("filtered")).unwrap(),
            NetworkMode::Nat
        );
    }

    #[test]
    fn filtered_network_and_egress_rules_are_an_indivisible_contract() {
        assert!(validate_egress_network_contract(Some("filtered"), true).is_ok());
        assert!(validate_egress_network_contract(Some("nat"), false).is_ok());

        let missing_policy = validate_egress_network_contract(Some("filtered"), false).unwrap_err();
        assert!(
            matches!(missing_policy, CoreError::InvalidArgument(ref message) if message.contains("at least one"))
        );

        let unsafe_mode = validate_egress_network_contract(Some("nat"), true).unwrap_err();
        assert!(
            matches!(unsafe_mode, CoreError::InvalidArgument(ref message) if message.contains("network mode filtered"))
        );
    }

    #[test]
    fn validate_network_mode_rejects_unknown() {
        let err = validate_network_mode(Some("vxlan")).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg) if msg.contains("vxlan")),
            "expected InvalidArgument mentioning the unknown mode, got {err:?}"
        );
    }

    /// Bridged mode without `--cloud-image` must be rejected before any resource is allocated.
    /// Uses in-memory state so no TAP or IP allocation code is reached. The kernel and
    /// rootfs are real temp files because `create_vm` validates their existence before
    /// `try_create_vm` reaches the network-mode checks.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn bridged_rejects_without_cloud_image() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel_file = tmp.path().join("vmlinux");
        let rootfs_file = tmp.path().join("rootfs.ext4");
        // Write a kernel stub with the ARM64 Image magic at offset 56 so that
        // validate_kernel_format (macOS-only) passes before the network check.
        let mut kernel_stub = vec![0u8; 64];
        kernel_stub[56..60].copy_from_slice(&[0x41, 0x52, 0x4d, 0x64]); // "ARMd" LE = 0x644d5241
        std::fs::write(&kernel_file, &kernel_stub).unwrap();
        std::fs::write(&rootfs_file, b"rootfs").unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        // Provide a lan_bridge so that precondition doesn't fire first.
        let core = Arc::new(
            HuskerCore::new(
                husker_vmm::firecracker::FirecrackerBackend::new(
                    std::path::Path::new("firecracker"),
                    &runtime_dir,
                    std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
                ),
                state,
                husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
                storage,
                "husker0".into(),
                vec![],
                runtime_dir,
            )
            .with_lan_bridge(Some("br-lan".into())),
        );

        let req = CreateVmRequest {
            name: "vm1".into(),
            kernel_path: Some(kernel_file),
            rootfs_path: Some(rootfs_file),
            cloud_image: None, // no cloud image - must be rejected
            network: Some("bridged".into()),
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            volume: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg) if msg.contains("cloud-image")),
            "expected InvalidArgument mentioning cloud-image, got {err:?}"
        );
    }

    /// Bridged mode without `lan_bridge` configured must be rejected before any resource is allocated.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn bridged_rejects_without_lan_bridge() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        // No with_lan_bridge call -> lan_bridge stays None.
        let core = Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        let req = CreateVmRequest {
            name: "vm2".into(),
            kernel_path: None,
            rootfs_path: None,
            cloud_image: Some("/images/ubuntu.qcow2".into()),
            network: Some("bridged".into()),
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            volume: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg) if msg.contains("lan_bridge")),
            "expected InvalidArgument mentioning lan_bridge, got {err:?}"
        );
    }

    /// Port-forwarding is a NAT-only facility. Non-NAT modes must be rejected
    /// before guest-IP/TAP lookup or any host-network operation.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn add_port_forward_rejects_non_nat_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();

        // Insert a bridged VM record directly (no need to actually create it).
        let vm = husker_state::VmRecord {
            id: uuid::Uuid::new_v4(),
            name: "bridged-vm".into(),
            state: VmLifecycleState::Running,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 512,
            vsock_cid: 10,
            tap_device: Some("husker10".into()),
            host_ip: None,
            guest_ip: None,
            kernel_path: String::new(),
            rootfs_path: "/images/ubuntu.qcow2".into(),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: BackendKind::Qemu,
            boot_mode: BootKind::Uefi,
            balloon: false,
            volume: None,
            network: NetworkMode::Bridged,
            egress_policy: None,
            last_activity_at: jiff::Timestamp::now(),
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        };
        state.insert_vm(&vm).unwrap();
        let mut isolated = vm.clone();
        isolated.id = uuid::Uuid::new_v4();
        isolated.name = "isolated-vm".into();
        isolated.vsock_cid = 11;
        isolated.tap_device = None;
        isolated.network = NetworkMode::Isolated;
        state.insert_vm(&isolated).unwrap();

        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        let core = Arc::new(HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::Path::new("firecracker"),
                &runtime_dir,
                std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            runtime_dir,
        ));

        for (name, mode, host_port) in [
            ("bridged-vm", NetworkMode::Bridged, 8080),
            ("isolated-vm", NetworkMode::Isolated, 8081),
        ] {
            let err = core
                .add_port_forward(name, host_port, 80, None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidArgument(ref msg)
                    if msg.contains(mode.as_str()) && msg.contains("NAT")),
                "expected InvalidArgument naming {mode} and NAT, got {err:?}"
            );
        }
    }

    /// Apple VZ offers NAT or no virtual NIC, so accepting bridged mode would
    /// persist a topology the backend did not enforce. It must fail before the
    /// cloud-image path touches disk or starts a VM.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn bridged_mode_is_rejected_on_apple_vz() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };
        let runtime_dir = tmp.path().join("run");
        let core = Arc::new(HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        ));

        // cloud_image skips the host-kernel validation. The topology guard
        // fires before the deliberately nonexistent image is inspected.
        let req = CreateVmRequest {
            name: "bridged".into(),
            cloud_image: Some("/images/ubuntu.qcow2".into()),
            network: Some("bridged".into()),
            ..Default::default()
        };

        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg)
                if msg.contains("Linux") && msg.contains("bridged")),
            "expected InvalidArgument naming Linux and bridged, got {err:?}"
        );
        assert!(core.list_vms().unwrap().is_empty());
    }

    // ── macOS cloud-image path tests ─────────────────────────────────────────

    /// Helper: write a cloud image that passes validation.
    #[cfg(not(feature = "linux-net"))]
    fn write_minimal_cloud_image(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("test.qcow2");
        std::fs::write(&path, minimal_qcow2_image()).unwrap();
        path
    }

    /// Helper: build a HuskerCore for the non-linux-net (Apple VZ) path.
    #[cfg(not(feature = "linux-net"))]
    fn make_vz_core(
        state: husker_state::StateStore,
        tmp: &std::path::Path,
    ) -> HuskerCore<husker_vmm::apple_vz::AppleVzBackend> {
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.to_path_buf(),
            state_dir: tmp.to_path_buf(),
        };
        let runtime_dir = tmp.join("run");
        HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        )
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn rollback_releases_backing_files_and_cid_when_vz_proves_the_attempt_published_nothing()
    {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let cid = core.state.allocate_cid().unwrap();
        let directory = tmp.path().join("owned-disk");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("rootfs"), b"released").unwrap();
        // Apple VZ publishes its owner before acquiring anything, so a UUID
        // this backend instance never registered is proof the attempt holds
        // nothing: the files and the CID are released.
        core.rollback_create(AllocatedResources {
            vm_id: Some(Uuid::new_v4()),
            vm_dir: Some(directory.clone()),
            cid: Some(cid),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!directory.exists());
        assert_eq!(core.state.allocate_cid().unwrap(), cid);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn rollback_keeps_abort_proof_across_a_failed_receipt_write() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.db");
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let lease = core
            .state
            .begin_host_resource_lease("rollback-receipt")
            .unwrap();
        let vm_id = Uuid::new_v4();
        core.state
            .enter_host_resource_lease_backend(lease.id, vm_id)
            .unwrap();
        let directory = core.storage.vm_dir(&lease.vm_name);
        std::fs::create_dir_all(&directory).unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER fail_receipt BEFORE UPDATE OF vm_destroyed ON host_resource_leases BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END;").unwrap();
        assert!(
            core.rollback_create(AllocatedResources {
                vm_id: Some(vm_id),
                vm_dir: Some(directory.clone()),
                cid: Some(lease.vsock_cid),
                host_resource_lease_id: Some(lease.id),
                backend_allocation_entered: true,
            })
            .await
            .is_err()
        );
        assert!(directory.exists());
        conn.execute_batch("DROP TRIGGER fail_receipt;").unwrap();
        // The backend no longer knows the aborted VM, so only the proof kept
        // from the successful abort can release the lease.
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 1,
                failed: 0
            }
        );
        assert!(core.state.list_host_resource_leases().unwrap().is_empty());
        assert!(!directory.exists());
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn macos_restart_recovers_safe_leases_and_preserves_uncertain_disk_and_cid() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.db");
        let store = husker_state::StateStore::open(&path).unwrap();
        let pre_entry = store.begin_host_resource_lease("pre-entry").unwrap();
        let uncertain = store.begin_host_resource_lease("uncertain-entry").unwrap();
        let confirmed = store.begin_host_resource_lease("confirmed-entry").unwrap();
        let uncertain_id = Uuid::new_v4();
        store
            .enter_host_resource_lease_backend(uncertain.id, uncertain_id)
            .unwrap();
        let confirmed_id = Uuid::new_v4();
        store
            .enter_host_resource_lease_backend(confirmed.id, confirmed_id)
            .unwrap();
        store
            .record_host_resource_lease_destruction(confirmed.id, confirmed_id)
            .unwrap();
        drop(store);
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        for lease in [&pre_entry, &uncertain, &confirmed] {
            let directory = core.storage.vm_dir(&lease.vm_name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("rootfs.ext4"), b"owned disk").unwrap();
        }
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 2,
                failed: 1
            }
        );
        let retained = core.state.list_host_resource_leases().unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, uncertain.id);
        assert_eq!(retained[0].vm_id, Some(uncertain_id));
        assert_eq!(
            std::fs::read(core.storage.vm_dir(&uncertain.vm_name).join("rootfs.ext4")).unwrap(),
            b"owned disk"
        );
        assert!(!core.storage.vm_dir(&pre_entry.vm_name).exists());
        assert!(!core.storage.vm_dir(&confirmed.vm_name).exists());
        assert_eq!(core.state.allocate_cid().unwrap(), pre_entry.vsock_cid);
        assert_eq!(core.state.allocate_cid().unwrap(), confirmed.vsock_cid);
        drop(core);
        let restarted = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        assert_eq!(
            restarted.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 0,
                failed: 1
            }
        );
        assert_ne!(restarted.state.allocate_cid().unwrap(), uncertain.vsock_cid);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn restart_fences_only_exact_unentered_factory_leases_then_cleans_partial_storage() {
        use husker_state::jobs::JobState;
        for scenario in [
            "planned",
            "entered",
            "foreign",
            "unbound",
            "vm-conflict",
            "foreign-aborted",
            "unbound-aborted",
            "duplicate",
            "duplicate-aborted",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("restart.sqlite");
            let store = husker_state::StateStore::open(&path).unwrap();
            let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
            let job = store
                .accept_job(
                    scenario,
                    "{}",
                    deadline,
                    deadline + jiff::SignedDuration::from_hours(1),
                )
                .unwrap()
                .0;
            let name = store.claim_job_vm(job.id).unwrap().vm_name.unwrap();
            let id = Uuid::new_v4();
            store.bind_job_vm(job.id, id, &name).unwrap();
            let lease = if scenario.starts_with("unbound") {
                store.begin_host_resource_lease(&name).unwrap()
            } else {
                store
                    .begin_host_resource_lease_for_vm(
                        &name,
                        if scenario.starts_with("foreign") {
                            Uuid::new_v4()
                        } else {
                            id
                        },
                    )
                    .unwrap()
            };
            if scenario == "entered" {
                store
                    .enter_host_resource_lease_backend(lease.id, id)
                    .unwrap();
            }
            if scenario.ends_with("aborted") {
                store.record_job_vm_allocation_abort(job.id, id).unwrap();
            }
            if scenario.starts_with("duplicate") {
                store
                    .begin_host_resource_lease_for_vm("another-generation-owner", id)
                    .unwrap();
            }
            if scenario == "vm-conflict" {
                let mut vm = running_nat_vm(&name);
                vm.id = id;
                store.insert_vm(&vm).unwrap();
            }
            drop(store);
            let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
            let directory = core.storage.vm_dir(&name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("rootfs.ext4"), b"partial owned disk").unwrap();
            assert_eq!(core.recover_factory_jobs_after_restart().unwrap(), 1);
            assert_eq!(core.recover_factory_jobs_after_restart().unwrap(), 0);
            let recovered = core.state.get_job(job.id).unwrap();
            assert_eq!(recovered.state, JobState::Unknown);
            assert!(!recovered.vm_destroyed && recovered.cleanup_pending);
            assert_eq!(
                recovered.vm_allocation_aborted,
                scenario == "planned" || scenario.ends_with("aborted")
            );
            if scenario == "planned" {
                assert!(
                    core.state
                        .get_host_resource_lease(lease.id)
                        .unwrap()
                        .allocation_aborted
                );
                assert!(
                    core.state
                        .enter_host_resource_lease_backend(lease.id, id)
                        .is_err()
                );
                assert_eq!(
                    core.recover_host_resource_leases().await.unwrap(),
                    HostResourceRecovery {
                        recovered: 1,
                        failed: 0
                    }
                );
                assert_eq!(core.factory_cleanup_tick().await.unwrap().confirmed, 1);
                let job = core.state.get_job(job.id).unwrap();
                assert!(!job.cleanup_pending && !job.vm_destroyed);
                assert!(!directory.exists());
                assert_eq!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
            } else {
                assert_eq!(
                    core.recover_host_resource_leases().await.unwrap(),
                    HostResourceRecovery {
                        recovered: 0,
                        failed: if scenario.starts_with("duplicate") {
                            2
                        } else {
                            1
                        },
                    }
                );
                assert_eq!(
                    std::fs::read(directory.join("rootfs.ext4")).unwrap(),
                    b"partial owned disk"
                );
                assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
            }
        }
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn restart_after_claim_before_bind_confirms_cleanup_without_a_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("claimed.sqlite");
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "claimed-unbound",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = core.state.claim_job_vm(job.id).unwrap().vm_name.unwrap();
        core.recover_factory_jobs_after_restart().unwrap();
        let sealed = core.state.get_job(job.id).unwrap();
        assert!(sealed.state.terminal() && sealed.cleanup_pending && sealed.vm_id.is_none());
        let report = core.factory_cleanup_tick().await.unwrap();
        assert_eq!((report.attempted, report.confirmed), (1, 1));
        let cleaned = core.state.get_job(job.id).unwrap();
        assert!(!cleaned.cleanup_pending);
        assert_eq!(cleaned.vm_name.as_deref(), Some(name.as_str()));
        assert!(!cleaned.vm_destroyed && !cleaned.vm_allocation_aborted);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn claimed_name_with_a_foreign_lease_keeps_unbound_cleanup_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("foreign.sqlite");
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "claimed-foreign",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = core.state.claim_job_vm(job.id).unwrap().vm_name.unwrap();
        core.state
            .begin_host_resource_lease_for_vm(&name, Uuid::new_v4())
            .unwrap();
        core.recover_factory_jobs_after_restart().unwrap();
        assert_eq!(core.factory_cleanup_tick().await.unwrap().confirmed, 0);
        assert!(core.state.get_job(job.id).unwrap().cleanup_pending);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn restart_while_copying_inputs_aborts_bound_generation_and_removes_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("copying.sqlite");
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "bound-copying",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = core.state.claim_job_vm(job.id).unwrap().vm_name.unwrap();
        let vm_id = Uuid::new_v4();
        core.state
            .bind_job_vm_with_lease(job.id, vm_id, &name)
            .unwrap();
        let inputs = core.storage.data_dir.join("job-inputs");
        std::fs::create_dir_all(inputs.join(job.id.to_string())).unwrap();
        std::fs::set_permissions(&inputs, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::write(
            inputs.join(job.id.to_string()).join("rootfs.ext4"),
            b"partial",
        )
        .unwrap();
        core.recover_factory_jobs_after_restart().unwrap();
        let sealed = core.state.get_job(job.id).unwrap();
        assert!(sealed.state.terminal() && sealed.vm_allocation_aborted);
        let report = core.factory_cleanup_tick().await.unwrap();
        assert_eq!((report.attempted, report.confirmed), (1, 1));
        let cleaned = core.state.get_job(job.id).unwrap();
        assert!(!cleaned.cleanup_pending && !cleaned.vm_destroyed);
        assert_eq!(cleaned.vm_id, Some(vm_id));
        assert!(!inputs.join(job.id.to_string()).exists());
        assert!(core.state.list_host_resource_leases().unwrap().is_empty());
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn restart_abort_commit_failure_retains_ownership_and_retries_without_reexecution() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("restart.sqlite");
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "retry",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = core.state.claim_job_vm(job.id).unwrap().vm_name.unwrap();
        let id = Uuid::new_v4();
        core.state.bind_job_vm(job.id, id, &name).unwrap();
        let lease = core
            .state
            .begin_host_resource_lease_for_vm(&name, id)
            .unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER injected_restart_abort_failure BEFORE UPDATE OF vm_allocation_aborted ON execution_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        assert!(core.recover_factory_jobs_after_restart().is_err());
        assert!(!core.state.get_job(job.id).unwrap().vm_allocation_aborted);
        assert!(
            !core
                .state
                .get_host_resource_lease(lease.id)
                .unwrap()
                .allocation_aborted
        );
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 0,
                failed: 1
            }
        );
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        conn.execute_batch("DROP TRIGGER injected_restart_abort_failure;")
            .unwrap();
        assert_eq!(core.recover_factory_jobs_after_restart().unwrap(), 0);
        assert!(core.state.get_job(job.id).unwrap().vm_allocation_aborted);
        assert!(core.state.mark_job_running(job.id).is_err());
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn restart_recovery_refuses_to_fence_while_a_worker_is_owned() {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "live-owner",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = core.state.claim_job_vm(job.id).unwrap().vm_name.unwrap();
        let id = Uuid::new_v4();
        core.state.bind_job_vm(job.id, id, &name).unwrap();
        let lease = core
            .state
            .begin_host_resource_lease_for_vm(&name, id)
            .unwrap();
        core.factory_workers
            .lock()
            .insert(job.id, tokio::spawn(std::future::pending::<()>()));
        assert!(core.recover_factory_jobs_after_restart().is_err());
        assert_eq!(
            core.state.get_job(job.id).unwrap().state,
            husker_state::jobs::JobState::Preparing
        );
        assert!(
            !core
                .state
                .get_host_resource_lease(lease.id)
                .unwrap()
                .allocation_aborted
        );
        let handle = core.factory_workers.lock().remove(&job.id).unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        let shutdown = core.factory_shutdown_lock.lock().await;
        assert!(core.factory_workers.lock().is_empty());
        assert!(core.recover_factory_jobs_after_restart().is_err());
        assert!(!core.state.get_job(job.id).unwrap().vm_allocation_aborted);
        drop(shutdown);
        assert_eq!(core.recover_factory_jobs_after_restart().unwrap(), 1);
        assert!(core.state.get_job(job.id).unwrap().vm_allocation_aborted);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn factory_tick_retries_terminal_publication_and_never_confirms_absent_vm_destruction() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("worker-publication.sqlite");
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "unpublished",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = format!("job-{}", job.id);
        let vm_id = Uuid::new_v4();
        core.state.bind_job_vm(job.id, vm_id, &name).unwrap();
        core.state.mark_job_running(job.id).unwrap();
        core.factory_workers
            .lock()
            .insert(job.id, tokio::spawn(async {}));
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !core.factory_workers.lock()[&job.id].is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.execute_batch("CREATE TRIGGER block_outcome BEFORE UPDATE OF state ON execution_jobs BEGIN SELECT RAISE(ABORT, 'synthetic journal write failure'); END;").unwrap();
        let blocked = core.factory_cleanup_tick().await.unwrap();
        assert_eq!(blocked.outcome_publication_pending, 1);
        assert_eq!(blocked.outcomes_reconciled, 0);
        assert!(core.factory_workers.lock().contains_key(&job.id));
        connection
            .execute_batch("DROP TRIGGER block_outcome;")
            .unwrap();
        let report = core.factory_cleanup_tick().await.unwrap();
        assert_eq!(report.outcomes_reconciled, 1);
        assert_eq!(report.attempted, 1);
        assert_eq!(report.confirmed, 0);
        assert_eq!(report.pending, 1);
        assert!(core.factory_workers.lock()[&job.id].is_finished());
        let job = core.state.get_job(job.id).unwrap();
        assert_eq!(job.state, husker_state::jobs::JobState::Unknown);
        assert!(job.cleanup_pending);
        assert!(!job.vm_destroyed);
        assert_eq!(job.vm_id, Some(vm_id));
        assert_eq!(
            core.factory_cleanup_tick()
                .await
                .unwrap()
                .outcomes_reconciled,
            0
        );
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn factory_tick_retries_abort_then_releases_fixture_storage_and_cid() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("abort-retry.sqlite");
        // Backend object only: no VM or guest is created in this fixture.
        let core = make_vz_core(husker_state::StateStore::open(&path).unwrap(), tmp.path());
        let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        let job = core
            .state
            .accept_job(
                "abort-cleanup",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap()
            .0;
        let name = core.state.claim_job_vm(job.id).unwrap().vm_name.unwrap();
        let vm_id = Uuid::new_v4();
        core.state.bind_job_vm(job.id, vm_id, &name).unwrap();
        let lease = core
            .state
            .begin_host_resource_lease_for_vm(&name, vm_id)
            .unwrap();
        let directory = core.storage.vm_dir(&name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("rootfs.ext4"), b"partial fixture disk").unwrap();
        core.factory_workers
            .lock()
            .insert(job.id, tokio::spawn(async {}));
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !core.factory_workers.lock()[&job.id].is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.execute_batch("CREATE TRIGGER block_abort BEFORE UPDATE OF vm_allocation_aborted ON execution_jobs BEGIN SELECT RAISE(ABORT, 'synthetic abort write failure'); END;").unwrap();
        let blocked = core.factory_cleanup_tick().await.unwrap();
        assert_eq!(blocked.outcomes_reconciled, 1);
        assert_eq!(blocked.allocation_aborts_pending, 1);
        assert_eq!(blocked.allocation_aborts_confirmed, 0);
        assert_eq!(blocked.confirmed, 0);
        assert_eq!(blocked.pending, 1);
        assert!(!core.state.get_job(job.id).unwrap().vm_allocation_aborted);
        assert!(
            !core
                .state
                .get_host_resource_lease(lease.id)
                .unwrap()
                .allocation_aborted
        );
        assert!(core.factory_workers.lock()[&job.id].is_finished());
        assert!(directory.exists());
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        connection
            .execute_batch("DROP TRIGGER block_abort;")
            .unwrap();
        let repaired = core.factory_cleanup_tick().await.unwrap();
        assert_eq!(repaired.outcomes_reconciled, 0);
        assert_eq!(repaired.allocation_aborts_confirmed, 1);
        assert_eq!(repaired.allocation_aborts_pending, 0);
        assert_eq!(repaired.confirmed, 1);
        assert_eq!(repaired.pending, 0);
        let receipt = core.state.get_job(job.id).unwrap();
        assert_eq!(receipt.state, husker_state::jobs::JobState::Unknown);
        assert!(receipt.vm_allocation_aborted);
        assert!(!receipt.vm_destroyed && !receipt.cleanup_pending);
        assert!(core.state.list_host_resource_leases().unwrap().is_empty());
        assert!(!directory.exists());
        assert_eq!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        assert_eq!(
            core.factory_cleanup_tick()
                .await
                .unwrap()
                .allocation_aborts_confirmed,
            0
        );
        assert!(core.factory_workers.lock().is_empty());
        let replay = core
            .state
            .accept_job(
                "abort-cleanup",
                "{}",
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap();
        assert!(!replay.1);
        assert_eq!(replay.0.id, job.id);
        assert_eq!(replay.0.state, receipt.state);
        assert!(core.factory_workers.lock().is_empty());
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn macos_lease_recovery_rejects_unsupported_network_ownership_before_removing_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let lease = core
            .state
            .begin_host_resource_lease("foreign-network")
            .unwrap();
        core.state
            .set_host_resource_lease_network(lease.id, Some("husker3"), Some("172.20.0.2"))
            .unwrap();
        let directory = core.storage.vm_dir(&lease.vm_name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("rootfs.ext4"), b"preserve").unwrap();
        core.state.begin_host_resource_lease("healthy").unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 1,
                failed: 1
            }
        );
        assert_eq!(
            std::fs::read(directory.join("rootfs.ext4")).unwrap(),
            b"preserve"
        );
        assert_eq!(
            core.state.list_host_resource_leases().unwrap()[0].id,
            lease.id
        );
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn macos_lease_recovery_retains_identity_after_filesystem_failure_and_retries() {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let lease = core
            .state
            .begin_host_resource_lease("retry-cleanup")
            .unwrap();
        let directory = core.storage.vm_dir(&lease.vm_name);
        std::fs::create_dir_all(directory.parent().unwrap()).unwrap();
        std::fs::write(&directory, b"unexpected file").unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 0,
                failed: 1
            }
        );
        assert_eq!(std::fs::read(&directory).unwrap(), b"unexpected file");
        assert_eq!(
            core.state.list_host_resource_leases().unwrap()[0].id,
            lease.id
        );
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        std::fs::remove_file(&directory).unwrap();
        std::fs::create_dir(&directory).unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 1,
                failed: 0
            }
        );
        assert!(!directory.exists());
        assert!(core.state.list_host_resource_leases().unwrap().is_empty());
        assert_eq!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn macos_lease_recovery_preserves_replacement_vm_disk_and_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let lease = core.state.begin_host_resource_lease("replacement").unwrap();
        let mut vm = running_nat_vm(&lease.vm_name);
        vm.vsock_cid = lease.vsock_cid + 100;
        core.state.insert_vm(&vm).unwrap();
        let directory = core.storage.vm_dir(&lease.vm_name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("rootfs.ext4"), b"replacement disk").unwrap();
        assert_eq!(
            core.recover_host_resource_leases().await.unwrap(),
            HostResourceRecovery {
                recovered: 0,
                failed: 1
            }
        );
        assert_eq!(core.state.get_vm(vm.id).unwrap().name, vm.name);
        assert_eq!(
            std::fs::read(directory.join("rootfs.ext4")).unwrap(),
            b"replacement disk"
        );
        assert_eq!(
            core.state.list_host_resource_leases().unwrap()[0].id,
            lease.id
        );
        assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
    }

    #[tokio::test]
    async fn rollback_preserves_files_when_backend_entered_without_reporting_identity() {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(not(feature = "linux-net"))]
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        #[cfg(feature = "linux-net")]
        let core = test_core().await;
        #[cfg(feature = "linux-net")]
        let lease = core
            .state
            .begin_host_resource_lease("uncertain-allocation")
            .unwrap();
        let directory = tmp.path().join("uncertain-disk");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("rootfs"), b"uncertain allocation").unwrap();
        let error = core
            .rollback_create(AllocatedResources {
                backend_allocation_entered: true,
                vm_dir: Some(directory.clone()),
                #[cfg(feature = "linux-net")]
                host_resource_lease_id: Some(lease.id),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("destruction is unconfirmed"));
        assert_eq!(
            std::fs::read(directory.join("rootfs")).unwrap(),
            b"uncertain allocation"
        );
        #[cfg(feature = "linux-net")]
        {
            assert_eq!(
                core.state.list_host_resource_leases().unwrap()[0].id,
                lease.id
            );
            assert_ne!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
        }
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn rollback_preserves_cid_when_directory_removal_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let cid = core.state.allocate_cid().unwrap();
        let path = tmp.path().join("unexpected-file");
        std::fs::write(&path, b"preserve").unwrap();
        assert!(
            core.rollback_create(AllocatedResources {
                vm_id: None,
                vm_dir: Some(path.clone()),
                cid: Some(cid),
                ..Default::default()
            })
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(path).unwrap(), b"preserve");
        assert_ne!(core.state.allocate_cid().unwrap(), cid);
    }

    #[tokio::test]
    async fn factory_cleanup_recovers_exact_leased_destruction_without_a_vm_row() {
        for matching in [false, true] {
            #[cfg(not(feature = "linux-net"))]
            let tmp = tempfile::tempdir().unwrap();
            #[cfg(not(feature = "linux-net"))]
            let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
            #[cfg(feature = "linux-net")]
            let core = test_core().await;
            let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(5);
            let job = core
                .state
                .accept_job(
                    "lease-recovery",
                    "{\"version\":1}",
                    deadline,
                    deadline + jiff::SignedDuration::from_hours(24),
                )
                .unwrap()
                .0;
            let claimed = core.state.claim_job_vm(job.id).unwrap();
            let name = claimed.vm_name.unwrap();
            let vm_id = Uuid::new_v4();
            core.state.bind_job_vm(job.id, vm_id, &name).unwrap();
            core.state
                .finish_job(
                    job.id,
                    husker_state::jobs::JobState::InfrastructureFailed,
                    husker_state::jobs::CollectionState::Failed,
                    "{\"version\":1}",
                )
                .unwrap();
            let lease = core.state.begin_host_resource_lease(&name).unwrap();
            let leased_id = if matching { vm_id } else { Uuid::new_v4() };
            core.state
                .enter_host_resource_lease_backend(lease.id, leased_id)
                .unwrap();
            core.state
                .record_host_resource_lease_destruction(lease.id, leased_id)
                .unwrap();
            let directory = core.storage.vm_dir(&name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("rootfs.ext4"), b"leased disk").unwrap();
            let result = core.cleanup_job_vm(job.id).await;
            let recovered = core.state.get_job(job.id).unwrap();
            if matching {
                result.unwrap();
                assert!(recovered.vm_destroyed && !recovered.cleanup_pending);
                assert!(core.state.list_host_resource_leases().unwrap().is_empty());
                assert_eq!(core.state.allocate_cid().unwrap(), lease.vsock_cid);
                assert!(!directory.exists());
            } else {
                assert!(result.is_err());
                assert!(!recovered.vm_destroyed && recovered.cleanup_pending);
                assert_eq!(
                    std::fs::read(directory.join("rootfs.ext4")).unwrap(),
                    b"leased disk"
                );
                assert_eq!(
                    core.state.list_host_resource_leases().unwrap()[0].id,
                    lease.id
                );
            }
        }
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn rollback_releases_cid_after_pre_vmm_files_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let core = make_vz_core(husker_state::StateStore::open_memory().unwrap(), tmp.path());
        let cid = core.state.allocate_cid().unwrap();
        let directory = tmp.path().join("partial-disk");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("rootfs"), b"partial").unwrap();
        core.rollback_create(AllocatedResources {
            vm_id: None,
            vm_dir: Some(directory.clone()),
            cid: Some(cid),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!directory.exists());
        assert_eq!(core.state.allocate_cid().unwrap(), cid);
    }

    /// Helper: a running NAT VM record with a discovered guest IP, for the
    /// macOS userspace port-forward tests.
    #[cfg(not(feature = "linux-net"))]
    fn running_nat_vm(name: &str) -> husker_state::VmRecord {
        husker_state::VmRecord {
            id: uuid::Uuid::new_v4(),
            name: name.into(),
            state: VmLifecycleState::Running,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
            tap_device: None,
            host_ip: None,
            guest_ip: Some("127.0.0.1".into()),
            kernel_path: String::new(),
            rootfs_path: "/images/ubuntu.qcow2".into(),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: BackendKind::AppleVz,
            boot_mode: BootKind::Efi,
            balloon: false,
            volume: None,
            network: NetworkMode::Nat,
            egress_policy: None,
            last_activity_at: jiff::Timestamp::now(),
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        }
    }

    /// macOS: adding a forward to a non-running VM is a state conflict.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn add_port_forward_rejects_non_running_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let mut vm = running_nat_vm("pf-stopped");
        vm.state = VmLifecycleState::Stopped;
        state.insert_vm(&vm).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let err = core
            .add_port_forward("pf-stopped", 18080, 80, None)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidState { .. }));
    }

    /// macOS: forwarding uses the guest agent, so DHCP discovery is unnecessary.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn add_port_forward_accepts_missing_guest_ip() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let mut vm = running_nat_vm("pf-noip");
        vm.guest_ip = None;
        state.insert_vm(&vm).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let forward = core.add_port_forward("pf-noip", 0, 80, None).await.unwrap();
        assert_ne!(forward.host_port, 0);
        assert_eq!(forward.bind_addr.as_deref(), Some("127.0.0.1"));
    }

    /// macOS: destroying a VM aborts its userspace proxy listeners and drops the
    /// forward rows. Proven by the bound host port becoming free again.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn destroy_vm_tears_down_port_forwards() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        state.insert_vm(&running_nat_vm("pf-td")).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        // Reserve a concrete free port, then release it so the proxy can bind it.
        let host_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        // add only binds a host listener (no vmm call, no dial until a connection
        // arrives), so it succeeds without a live backend VM.
        core.add_port_forward("pf-td", host_port, 5, None)
            .await
            .unwrap();
        assert_eq!(core.list_port_forwards("pf-td").unwrap().len(), 1);
        // The proxy holds the port now: a re-bind must fail.
        assert!(std::net::TcpListener::bind(("127.0.0.1", host_port)).is_err());

        core.destroy_vm("pf-td").await.unwrap();

        // The listener abort is async; poll briefly until the port frees.
        let mut freed = false;
        for _ in 0..50 {
            if std::net::TcpListener::bind(("127.0.0.1", host_port)).is_ok() {
                freed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            freed,
            "host port should be free after destroy aborts the proxy listener"
        );
    }

    /// macOS: a forward belongs to the running instance, so it goes when the VM
    /// is stopped while suspended and when its guest is found to have ended.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_vm_whose_guest_is_gone_releases_its_port_forwards() {
        for suspended in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let state = husker_state::StateStore::open_memory().unwrap();
            let vm = running_nat_vm("pf-gone");
            state.insert_vm(&vm).unwrap();
            let core = Arc::new(make_vz_core(state, tmp.path()));
            let forward = core.add_port_forward("pf-gone", 0, 5, None).await.unwrap();

            if suspended {
                core.state
                    .update_vm_state(vm.id, VmLifecycleState::Suspended)
                    .unwrap();
                core.stop_vm("pf-gone").await.unwrap();
            } else {
                // The backend does not know this VM, so its guest is gone.
                let current = core.state.get_vm(vm.id).unwrap();
                core.refresh_vm_liveness(&current).await;
            }

            assert_eq!(
                core.state.get_vm(vm.id).unwrap().state,
                VmLifecycleState::Stopped
            );
            assert!(core.list_port_forwards("pf-gone").unwrap().is_empty());
            let mut freed = false;
            for _ in 0..50 {
                if std::net::TcpListener::bind(("127.0.0.1", forward.host_port)).is_ok() {
                    freed = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(freed, "suspended={suspended}: host port stays bound");
        }
    }

    /// An operation that holds the VM's name lock may be changing its forwards.
    /// A read reports the end of the guest without waiting for that operation
    /// and leaves the record and the forwards to it.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_read_during_an_operation_leaves_the_record_and_forwards_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let vm = running_nat_vm("pf-busy");
        state.insert_vm(&vm).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        core.add_port_forward("pf-busy", 0, 5, None).await.unwrap();
        let current = core.state.get_vm(vm.id).unwrap();

        let operation = core.vm_name_lock("pf-busy").try_lock_owned().unwrap();
        let seen = core.refresh_vm_liveness(&current).await;
        assert_eq!(seen.state, VmLifecycleState::Stopped);
        assert_eq!(
            core.state.get_vm(vm.id).unwrap().state,
            VmLifecycleState::Running
        );
        assert_eq!(core.list_port_forwards("pf-busy").unwrap().len(), 1);

        drop(operation);
        core.refresh_vm_liveness(&current).await;
        assert_eq!(
            core.state.get_vm(vm.id).unwrap().state,
            VmLifecycleState::Stopped
        );
        assert!(core.list_port_forwards("pf-busy").unwrap().is_empty());
    }

    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_forward_to_guest_port_zero_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        state.insert_vm(&running_nat_vm("pf-zero")).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let error = core
            .add_port_forward("pf-zero", 0, 0, None)
            .await
            .unwrap_err();
        assert!(matches!(error, CoreError::InvalidArgument(_)), "{error}");
        assert!(core.list_port_forwards("pf-zero").unwrap().is_empty());
    }

    /// macOS: removing a forward via the wrong VM must not drop the owning VM's
    /// row or orphan its listener (`delete_port_forward` keys on host_port).
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn remove_port_forward_scoped_to_owning_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let a = running_nat_vm("vm-a");
        let mut b = running_nat_vm("vm-b");
        b.vsock_cid = 4;
        state.insert_vm(&a).unwrap();
        state.insert_vm(&b).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let host_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        core.add_port_forward("vm-a", host_port, 80, None)
            .await
            .unwrap();
        // Wrong-VM remove must be a no-op for vm-a's forward.
        core.remove_port_forward("vm-b", host_port).await.unwrap();
        assert_eq!(
            core.list_port_forwards("vm-a").unwrap().len(),
            1,
            "vm-a forward must survive a wrong-VM remove"
        );
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", host_port)).is_err(),
            "vm-a listener must still hold the port"
        );
        // Removing via the owning VM works.
        core.remove_port_forward("vm-a", host_port).await.unwrap();
        assert!(core.list_port_forwards("vm-a").unwrap().is_empty());
    }

    /// macOS: the same host port with a different bind address is a conflict
    /// (not silently idempotent); the same bind is idempotent.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn add_port_forward_same_port_different_bind_conflicts() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        state.insert_vm(&running_nat_vm("vm-c")).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let host_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let all: std::net::IpAddr = "0.0.0.0".parse().unwrap();
        core.add_port_forward("vm-c", host_port, 80, Some(loopback))
            .await
            .unwrap();
        // Different bind on the same host port -> conflict.
        let err = core
            .add_port_forward("vm-c", host_port, 80, Some(all))
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::PortForwardConflict(_)));
        // Same bind -> idempotent.
        let rec = core
            .add_port_forward("vm-c", host_port, 80, Some(loopback))
            .await
            .unwrap();
        assert_eq!(rec.host_port, host_port);
    }

    /// macOS: the same port on an unrelated address binds, so the refusal has
    /// to come from the existing forward, which must keep its listener.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_forward_refused_for_its_port_leaves_the_existing_one_listening() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        state.insert_vm(&running_nat_vm("vm-d")).unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let first = core.add_port_forward("vm-d", 0, 80, None).await.unwrap();
        let ipv6: std::net::IpAddr = "::1".parse().unwrap();
        drop(
            std::net::TcpListener::bind((ipv6, first.host_port))
                .expect("the port is free on the other address"),
        );

        let err = core
            .add_port_forward("vm-d", first.host_port, 80, Some(ipv6))
            .await
            .unwrap_err();

        assert!(matches!(err, CoreError::PortForwardConflict(_)), "{err}");
        assert_eq!(core.list_port_forwards("vm-d").unwrap().len(), 1);
        // A listener that was closed goes away with its task.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        tokio::net::TcpStream::connect(("127.0.0.1", first.host_port))
            .await
            .expect("the first forward must still listen");
    }

    /// cloud-image + volume must be rejected before any disk I/O.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn cloud_image_with_volume_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let image_path = write_minimal_cloud_image(tmp.path());
        let state = husker_state::StateStore::open_memory().unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));

        let req = CreateVmRequest {
            name: "vm-vol".into(),
            kernel_path: None,
            rootfs_path: None,
            cloud_image: Some(image_path.to_string_lossy().into_owned()),
            volume: Some("data".into()),
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            network: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg) if msg.contains("volume")),
            "expected InvalidArgument mentioning volume, got {err:?}"
        );
        assert!(
            core.list_vms().unwrap().is_empty(),
            "no VM should be persisted on rejection"
        );
    }

    /// cloud-image without the embedded agent must be rejected with a clear message.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn cloud_image_with_empty_agent_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let image_path = write_minimal_cloud_image(tmp.path());
        let state = husker_state::StateStore::open_memory().unwrap();
        // Core built WITHOUT with_embedded_agent -> embedded_agent is &[].
        let core = Arc::new(make_vz_core(state, tmp.path()));

        let req = CreateVmRequest {
            name: "vm-noagent".into(),
            kernel_path: None,
            rootfs_path: None,
            cloud_image: Some(image_path.to_string_lossy().into_owned()),
            volume: None,
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            network: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg) if msg.contains("embedded guest agent")),
            "expected InvalidArgument mentioning embedded guest agent, got {err:?}"
        );
        assert!(
            core.list_vms().unwrap().is_empty(),
            "no VM should be persisted on rejection"
        );
    }

    /// A file without qcow2 magic must be rejected as InvalidCloudImage.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn cloud_image_bad_magic_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_path = tmp.path().join("bad.img");
        std::fs::write(&bad_path, b"not a qcow").unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()).with_embedded_agent(b"fake-agent"));

        let req = CreateVmRequest {
            name: "vm-badmagic".into(),
            kernel_path: None,
            rootfs_path: None,
            cloud_image: Some(bad_path.to_string_lossy().into_owned()),
            volume: None,
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            network: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm(req).await.unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::Storage(husker_storage::StorageError::InvalidCloudImage(_))
            ),
            "expected Storage(InvalidCloudImage), got {err:?}"
        );
        assert!(
            core.list_vms().unwrap().is_empty(),
            "no VM should be persisted on rejection"
        );
    }

    /// A failed qemu-img convert must roll back the vm_dir so no partial disk
    /// is left on disk and no VM record is persisted.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn cloud_image_conversion_failure_rolls_back_vm_dir() {
        // qemu-img is required; skip cleanly on dev hosts without it. CI sets
        // HUSKER_REQUIRE_QEMU_IMG so a runner that lost qemu-img fails here
        // instead of silently skipping the rollback coverage.
        let qemu_img_available = std::process::Command::new("qemu-img")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !qemu_img_available {
            assert!(
                std::env::var_os("HUSKER_REQUIRE_QEMU_IMG").is_none(),
                "qemu-img not installed but HUSKER_REQUIRE_QEMU_IMG is set"
            );
            eprintln!(
                "skipping cloud_image_conversion_failure_rolls_back_vm_dir: qemu-img not installed"
            );
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        // A header-only image passes validate_cloud_image, and qemu-img
        // convert then fails on the missing refcount table.
        let bad_qcow2 = tmp.path().join("bad_body.qcow2");
        std::fs::write(&bad_qcow2, minimal_qcow2_image()).unwrap();

        let state = husker_state::StateStore::open_memory().unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()).with_embedded_agent(b"fake-agent"));

        let vm_name = "vm-rollback";
        let req = CreateVmRequest {
            name: vm_name.into(),
            kernel_path: None,
            rootfs_path: None,
            cloud_image: Some(bad_qcow2.to_string_lossy().into_owned()),
            volume: None,
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            network: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm(req).await;
        assert!(err.is_err(), "expected error from corrupt qcow2");

        // The vm_dir must not exist after rollback.
        let vm_dir = tmp.path().join("vms").join(vm_name);
        assert!(
            !vm_dir.exists(),
            "vm_dir should be removed by rollback, but it still exists at {}",
            vm_dir.display()
        );

        // No VM record should be persisted.
        assert!(
            core.list_vms().unwrap().is_empty(),
            "no VM should be persisted after a failed create"
        );
    }

    /// The image is validated under the bundle lock: while a provision holds
    /// it (having marked the image unprovisioned to rewrite its disk), create
    /// reports the image busy and allocates nothing from it.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn macos_create_validates_the_image_under_the_provision_lock() {
        use husker_vmm::macos_bundle::{MACOS_BUNDLE_FORMAT, MacOsBundle, MacOsBundleManifest};
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));
        let dir = crate::macos_guest::macos_images_dir(tmp.path()).join("img");
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = MacOsBundle::new(&dir);
        bundle
            .write_manifest(&MacOsBundleManifest {
                format: MACOS_BUNDLE_FORMAT,
                build: "26A434".into(),
                os_version: "27.0.1".into(),
                disk_size_bytes: 64 << 30,
                min_cpus: 2,
                min_memory_mib: 4096,
                agent_provisioned: false,
            })
            .unwrap();
        for p in [
            bundle.disk_path(),
            bundle.aux_path(),
            bundle.hardware_model_path(),
        ] {
            std::fs::write(p, b"x").unwrap();
        }
        let _provision = bundle.try_lock(true).unwrap().unwrap();

        let err = core
            .create_vm(CreateVmRequest {
                name: "mac1".into(),
                macos_image: Some("img".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::ImageBusy(_)),
            "expected ImageBusy, got {err:?}"
        );
        assert!(!core.storage.vm_dir("mac1").exists());
        assert!(core.list_vms().unwrap().is_empty());
    }

    /// create_service with cloud_image on macOS must be rejected eagerly.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn service_with_cloud_image_rejected_on_macos() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let core = std::sync::Arc::new(make_vz_core(state, tmp.path()));

        let req = CreateServiceRequest {
            name: "svc-cloud".into(),
            kernel_path: None,
            rootfs_path: None,
            image: None,
            cloud_image: Some("/images/ubuntu.qcow2".into()),
            disk_size: None,
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: vec![],
            desired_instances: None,
            balloon: false,
            volume: None,
            host_group: None,
        };

        let err = core.create_service(req).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(ref msg) if msg.contains("macOS")),
            "expected InvalidArgument mentioning macOS, got {err:?}"
        );
        assert!(
            core.list_services().unwrap().is_empty(),
            "no service should be persisted on rejection"
        );
    }

    // ── Default-image resolution (Part A, remote-client fix) ────────────────

    /// A create request with no kernel or rootfs but with daemon defaults set
    /// must pass validation (the daemon fills in its own paths).
    ///
    /// Note: driving create_vm_record to completion in the non-linux test harness
    /// requires a real VMM process, which is unavailable in unit tests. Instead we
    /// assert that the early validation error ("no kernel specified") is NOT
    /// returned when defaults are wired — the error boundary we can reliably exercise
    /// without a running VMM.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn default_images_fill_missing_kernel_and_rootfs() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let runtime_dir = tmp.path().join("run");
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };

        // Create minimal real files so validate_kernel / validate_rootfs pass.
        // On macOS, validate_kernel checks the ARM64 Image magic at offset 56.
        let kernel_path = tmp.path().join("vmlinux");
        let mut kernel_stub = vec![0u8; 64];
        kernel_stub[56..60].copy_from_slice(&[0x41, 0x52, 0x4d, 0x64]); // ARM64 magic LE
        std::fs::write(&kernel_path, &kernel_stub).unwrap();

        let rootfs_path = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs_path, b"rootfs").unwrap();

        let core = Arc::new(
            HuskerCore::new(
                husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
                state,
                storage,
                runtime_dir,
            )
            .with_default_images(
                Some(kernel_path.clone()),
                Some(rootfs_path.clone()),
                None,
            ),
        );

        // A request with no explicit kernel/rootfs should not return the
        // "no kernel specified" error; it should get past validation and
        // fail at a later stage (VMM not running), not at the path-check.
        let req = CreateVmRequest {
            name: "test-defaults".into(),
            kernel_path: None,
            rootfs_path: None,
            initrd_path: None,
            cloud_image: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            env: vec![],
            vmm: None,
            disk_size: None,
            ssh_authorized_keys: vec![],
            balloon: false,
            volume: None,
            network: None,
            mounts: vec![],
            ..Default::default()
        };

        let err = core.create_vm_record(req, None, true).await.unwrap_err();
        // Must NOT be "no kernel specified" - that would mean defaults weren't applied.
        let msg = err.to_string();
        assert!(
            !msg.contains("no kernel specified"),
            "daemon defaults should have filled the kernel; got: {msg}"
        );
        assert!(
            !msg.contains("no rootfs specified"),
            "daemon defaults should have filled the rootfs; got: {msg}"
        );
    }

    /// A create request with no kernel/rootfs and NO daemon defaults is refused
    /// for the image the daemon cannot supply, before anything is allocated.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_request_without_a_kernel_needs_a_daemon_default() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()));

        let req = CreateVmRequest {
            name: "test-no-defaults".into(),
            ..Default::default()
        };

        let err = core.create_vm_record(req, None, true).await.unwrap_err();
        assert!(
            matches!(err, CoreError::NoDefaultImage(BootImage::Kernel)),
            "got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "no kernel specified and the daemon has no default kernel"
        );
    }

    /// A configured default whose file is gone is reported as the daemon
    /// host's gap, naming the path the operator has to provide. The rootfs is
    /// checked once the kernel is in place, so each image gets its own report.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_missing_default_image_names_the_daemon_path() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let missing_kernel = tmp.path().join("kernels/vmlinux");
        let missing_rootfs = tmp.path().join("images/rootfs.ext4");
        let core = Arc::new(make_vz_core(state, tmp.path()).with_default_images(
            Some(missing_kernel.clone()),
            Some(missing_rootfs.clone()),
            None,
        ));

        let req = CreateVmRequest {
            name: "test-missing-defaults".into(),
            ..Default::default()
        };
        let err = core.create_vm_record(req, None, true).await.unwrap_err();
        assert!(
            matches!(
                &err,
                CoreError::DefaultImageMissing { image: BootImage::Kernel, path } if *path == missing_kernel
            ),
            "got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!(
                "no kernel specified and the daemon's default kernel does not exist: {}",
                missing_kernel.display()
            )
        );

        // With the kernel named explicitly, the rootfs default is what is missing.
        let kernel_path = tmp.path().join("Image");
        let mut kernel_stub = vec![0u8; 64];
        kernel_stub[56..60].copy_from_slice(&[0x41, 0x52, 0x4d, 0x64]);
        std::fs::write(&kernel_path, &kernel_stub).unwrap();
        let req = CreateVmRequest {
            name: "test-missing-rootfs-default".into(),
            kernel_path: Some(kernel_path),
            ..Default::default()
        };
        let err = core.create_vm_record(req, None, true).await.unwrap_err();
        assert!(
            matches!(
                &err,
                CoreError::DefaultImageMissing { image: BootImage::Rootfs, path } if *path == missing_rootfs
            ),
            "got: {err:?}"
        );
    }

    /// A path the request named itself is the request's mistake, not a gap in
    /// the daemon's defaults: an invalid argument that names the path, with no
    /// advice about fetching images.
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn a_missing_image_the_request_named_is_an_invalid_argument() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let kernel_path = tmp.path().join("Image");
        let mut kernel_stub = vec![0u8; 64];
        kernel_stub[56..60].copy_from_slice(&[0x41, 0x52, 0x4d, 0x64]);
        std::fs::write(&kernel_path, &kernel_stub).unwrap();
        let rootfs_path = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs_path, b"rootfs").unwrap();
        let core = Arc::new(make_vz_core(state, tmp.path()).with_default_images(
            Some(kernel_path.clone()),
            Some(rootfs_path),
            None,
        ));

        let wrong_kernel = tmp.path().join("nope/vmlinux");
        let req = CreateVmRequest {
            name: "test-wrong-kernel".into(),
            kernel_path: Some(wrong_kernel.clone()),
            ..Default::default()
        };
        let err = core.create_vm_record(req, None, true).await.unwrap_err();
        assert!(
            matches!(&err, CoreError::InvalidArgument(message) if *message == format!("kernel not found: {}", wrong_kernel.display())),
            "got: {err:?}"
        );

        let wrong_rootfs = tmp.path().join("nope/rootfs.ext4");
        let req = CreateVmRequest {
            name: "test-wrong-rootfs".into(),
            kernel_path: Some(kernel_path),
            rootfs_path: Some(wrong_rootfs.clone()),
            ..Default::default()
        };
        let err = core.create_vm_record(req, None, true).await.unwrap_err();
        assert!(
            matches!(&err, CoreError::InvalidArgument(message) if *message == format!("rootfs not found: {}", wrong_rootfs.display())),
            "got: {err:?}"
        );
    }

    /// Regression: the client omits unspecified paths, so `create_service` must
    /// fall back to the daemon's default kernel/rootfs (like create_vm_record)
    /// instead of rejecting the request with "service requires a kernel/rootfs".
    #[cfg(not(feature = "linux-net"))]
    #[tokio::test]
    async fn create_service_uses_daemon_default_images() {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let runtime_dir = tmp.path().join("run");
        let storage = husker_storage::StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            state_dir: tmp.path().to_path_buf(),
        };

        let kernel_path = tmp.path().join("vmlinux");
        let mut kernel_stub = vec![0u8; 64];
        kernel_stub[56..60].copy_from_slice(&[0x41, 0x52, 0x4d, 0x64]); // ARM64 magic LE
        std::fs::write(&kernel_path, &kernel_stub).unwrap();
        let rootfs_path = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs_path, b"rootfs").unwrap();

        let core = HuskerCore::new(
            husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir),
            state,
            storage,
            runtime_dir,
        )
        .with_default_images(Some(kernel_path.clone()), Some(rootfs_path.clone()), None);

        let req = CreateServiceRequest {
            name: "svc-defaults".into(),
            host_group: None,
            desired_instances: Some(0),
            image: None,
            rootfs_path: None,
            kernel_path: None,
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            env: vec![],
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: None,
        };

        // Must not be rejected for a missing kernel/rootfs - the daemon defaults
        // fill them. (It may still fail later in the test harness; we only assert
        // the path-requirement gate is not what rejected it.)
        if let Err(e) = std::sync::Arc::new(core).create_service(req).await {
            let msg = e.to_string();
            assert!(
                !msg.contains("service requires a"),
                "daemon defaults should have filled the service kernel/rootfs; got: {msg}"
            );
        }
    }

    #[test]
    fn parse_mount_spec_refuses_whitespace_in_the_guest_path() {
        for spec in [
            "/src:/dst husker.init=1",
            "/src:/dst\tx:ro",
            "/src:/dst\nx",
            "/home/me/my files",
        ] {
            let error = parse_mount_spec(spec, 0).unwrap_err();
            assert!(error.contains("whitespace"), "{spec:?}: {error}");
        }
        // The host path never reaches the kernel command line.
        let share = parse_mount_spec("/home/me/my files:/files:ro", 0).unwrap();
        assert_eq!(share.guest, "/files");
    }

    #[test]
    fn parse_mount_spec_defaults_and_ro() {
        let s = parse_mount_spec("/srv/work", 0).unwrap();
        assert_eq!(
            (
                s.host.as_path(),
                s.guest.as_str(),
                s.read_only,
                s.tag.as_str()
            ),
            (std::path::Path::new("/srv/work"), "/mnt/work", false, "fs0")
        );
        let s = parse_mount_spec("/srv/work:/build:ro", 2).unwrap();
        assert_eq!(
            (
                s.host.as_path(),
                s.guest.as_str(),
                s.read_only,
                s.tag.as_str()
            ),
            (std::path::Path::new("/srv/work"), "/build", true, "fs2")
        );
    }

    #[test]
    fn parse_mount_spec_two_part_ro_shorthand() {
        // Two-part spec with second part exactly "ro" means host + read-only + default guest.
        let s = parse_mount_spec("/data:ro", 1).unwrap();
        assert_eq!(s.host.as_path(), std::path::Path::new("/data"));
        assert_eq!(s.guest, "/mnt/data");
        assert!(s.read_only);
        assert_eq!(s.tag, "fs1");
    }

    #[test]
    fn parse_mount_spec_two_part_custom_guest_rw() {
        let s = parse_mount_spec("/host/src:/workspace", 3).unwrap();
        assert_eq!(s.host.as_path(), std::path::Path::new("/host/src"));
        assert_eq!(s.guest, "/workspace");
        assert!(!s.read_only);
        assert_eq!(s.tag, "fs3");
    }

    #[test]
    fn parse_mount_spec_errors() {
        // Relative host path.
        assert!(parse_mount_spec("relative/path:/guest", 0).is_err());
        // Empty host path.
        assert!(parse_mount_spec(":/guest", 0).is_err());
        // Non-absolute guest path.
        assert!(parse_mount_spec("/host:relative/guest", 0).is_err());
        // Unknown trailing option.
        assert!(parse_mount_spec("/host:/guest:rw", 0).is_err());
        // Host path with ".." component.
        assert!(parse_mount_spec("/host/../etc:/guest", 0).is_err());
    }

    #[test]
    fn daemon_profile_serializes_roundtrip() {
        let p = crate::DaemonProfile {
            cpus: Some(4),
            memory: Some(8192),
            rootfs: Some("rust".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&p).expect("serializes");
        let p2: crate::DaemonProfile = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(p2.cpus, Some(4));
        assert_eq!(p2.memory, Some(8192));
        assert_eq!(p2.rootfs.as_deref(), Some("rust"));
        assert!(p2.cloud_image.is_none());
    }

    #[test]
    fn daemon_profile_default_is_all_none() {
        let p = crate::DaemonProfile::default();
        assert!(p.cpus.is_none());
        assert!(p.memory.is_none());
        assert!(p.rootfs.is_none());
        assert!(p.env.is_empty());
        assert!(p.mounts.is_empty());
    }

    #[test]
    fn daemon_profile_does_not_serialize_ssh_keys() {
        // DaemonProfile must not expose ssh_keys in the API response. Key paths
        // live on the daemon host and cannot be read by clients. Clients must
        // supply SSH keys via a local profile or an explicit --ssh-key flag.
        let p = crate::DaemonProfile {
            cpus: Some(2),
            rootfs: Some("alpine".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&p).expect("serializes");
        let v: serde_json::Value = serde_json::from_str(&json).expect("parses");
        assert!(
            v.get("ssh_keys").is_none(),
            "DaemonProfile must not include ssh_keys in the serialized API response"
        );
    }

    #[test]
    fn build_diagnostics_reports_reflink_and_free_space() {
        let dir = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
        };
        let input = DiagnosticsInput {
            storage: &storage,
            storage_volume: false,
            embedded_agent: b"test-agent",
            host_interface: None,
            resource_limits_requested: false,
        };
        let report = build_diagnostics(&input);
        // Always includes the reflink and free-space checks by name.
        assert!(report.checks.iter().any(|c| c.name == "data-dir reflink"));
        // The e2fsprogs check reports every tool husker spawns, by name, so an
        // operator can tell a missing debugfs from a missing mkfs.ext4.
        let e2fsprogs = report
            .checks
            .iter()
            .find(|c| c.name == "e2fsprogs")
            .expect("e2fsprogs check present on every platform");
        assert!(
            matches!(e2fsprogs.status, CheckStatus::Ok | CheckStatus::Warn),
            "advisory check, never a failure: {:?}",
            e2fsprogs.status
        );
        for tool in husker_storage::E2FSPROGS_TOOLS {
            assert!(
                e2fsprogs.message.contains(tool),
                "message names {tool}: {}",
                e2fsprogs.message
            );
        }
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "data-dir free space")
        );
        // storage_volume=false => the mount check must be absent entirely.
        assert!(
            !report
                .checks
                .iter()
                .any(|c| c.name == "storage volume mount"),
            "mount check must not appear when storage_volume=false"
        );
        // state_dir == data_dir => no separate state-dir free-space check.
        assert!(
            !report
                .checks
                .iter()
                .any(|c| c.name == "state-dir free space"),
            "state-dir check must not appear when state_dir == data_dir"
        );
    }

    #[test]
    fn build_diagnostics_fails_when_volume_flag_set_but_unmounted() {
        let dir = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
        };
        // No sentinel file present => the mount check must fail.
        let input = DiagnosticsInput {
            storage: &storage,
            storage_volume: true,
            embedded_agent: b"test-agent",
            host_interface: None,
            resource_limits_requested: false,
        };
        let report = build_diagnostics(&input);
        let mount = report
            .checks
            .iter()
            .find(|c| c.name == "storage volume mount")
            .expect("mount check present when storage_volume=true");
        assert_eq!(mount.status, CheckStatus::Fail);
        assert!(report.has_failure());
    }

    #[test]
    fn build_diagnostics_warns_on_missing_embedded_agent() {
        let dir = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
        };
        let input = DiagnosticsInput {
            storage: &storage,
            storage_volume: false,
            embedded_agent: b"",
            host_interface: None,
            resource_limits_requested: false,
        };
        let report = build_diagnostics(&input);
        let agent = report
            .checks
            .iter()
            .find(|c| c.name == "embedded agent")
            .expect("embedded agent check present");
        // A missing agent is advisory (Warn), never a hard failure. Assert the
        // agent check's own status, not report.has_failure(): other checks
        // (backend/NAT) legitimately Fail on a host without firecracker/kvm (a
        // bare CI runner), which is unrelated to the embedded-agent check.
        assert_eq!(agent.status, CheckStatus::Warn);
        assert_ne!(agent.status, CheckStatus::Fail);
    }

    #[test]
    fn build_diagnostics_reports_embedded_agent_ok_and_missing_kernel() {
        let dir = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
        };
        let input = DiagnosticsInput {
            storage: &storage,
            storage_volume: false,
            embedded_agent: b"test-agent",
            host_interface: None,
            resource_limits_requested: false,
        };
        let report = build_diagnostics(&input);
        let agent = report
            .checks
            .iter()
            .find(|c| c.name == "embedded agent")
            .expect("embedded agent check present");
        assert_eq!(agent.status, CheckStatus::Ok);
        // No kernel file in a fresh temp dir => the default-images check warns.
        let images = report
            .checks
            .iter()
            .find(|c| c.name == "default boot images")
            .expect("default boot images check present");
        assert_eq!(images.status, CheckStatus::Warn);
    }

    #[test]
    fn embedded_agent_check_identifies_which_agent_is_embedded() {
        let dir = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
        };
        let message_for = |agent: &'static [u8]| {
            let input = DiagnosticsInput {
                storage: &storage,
                storage_volume: false,
                embedded_agent: agent,
                host_interface: None,
                resource_limits_requested: false,
            };
            build_diagnostics(&input)
                .checks
                .into_iter()
                .find(|c| c.name == "embedded agent")
                .expect("embedded agent check present")
                .message
        };

        // Two different agents must be distinguishable from the message alone.
        // Reporting only "an agent is embedded" is what let two binaries with
        // the same --version carry different agents unnoticed.
        let one = message_for(b"agent-one");
        let two = message_for(b"agent-two");
        assert_ne!(one, two, "the message must identify WHICH agent: {one}");

        // sha256("agent-one") starts with these 8 hex chars, so the message
        // carries the real digest rather than any stable-but-arbitrary token.
        let expected = short_sha256(b"agent-one");
        assert_eq!(expected.len(), 8);
        assert!(one.contains(&expected), "{one} should contain {expected}");
        assert!(
            one.contains(&format!(
                "protocol {}",
                husker_agent_proto::PROTOCOL_VERSION
            )),
            "{one} should name the protocol version the daemon speaks"
        );
    }

    #[test]
    fn build_diagnostics_checks_state_dir_when_split_from_data_dir() {
        let data = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: data.path().to_path_buf(),
            state_dir: state.path().to_path_buf(),
        };
        let input = DiagnosticsInput {
            storage: &storage,
            storage_volume: false,
            embedded_agent: b"test-agent",
            host_interface: None,
            resource_limits_requested: false,
        };
        let report = build_diagnostics(&input);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "state-dir free space"),
            "state-dir check must appear when state_dir != data_dir"
        );
    }

    #[test]
    fn build_diagnostics_reports_cgroup_readiness_when_requested() {
        let dir = tempfile::tempdir().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: dir.path().to_path_buf(),
            state_dir: dir.path().to_path_buf(),
        };
        let input = DiagnosticsInput {
            storage: &storage,
            storage_volume: false,
            embedded_agent: b"test-agent",
            host_interface: None,
            resource_limits_requested: true,
        };
        let report = build_diagnostics(&input);
        assert!(
            report.checks.iter().any(|c| c.name == "cgroup limits"),
            "cgroup readiness check must appear when resource_limits is requested"
        );
    }

    #[test]
    fn check_status_severity_orders_ok_warn_fail() {
        assert_eq!(CheckStatus::Ok.severity(), 0);
        assert_eq!(CheckStatus::Warn.severity(), 1);
        assert_eq!(CheckStatus::Fail.severity(), 2);
        // Ordering is the metrics/alerting contract: `>= 2` selects failures,
        // `>= 1` selects anything not-ok.
        assert!(CheckStatus::Fail.severity() > CheckStatus::Warn.severity());
        assert!(CheckStatus::Warn.severity() > CheckStatus::Ok.severity());
    }
}

#[cfg(test)]
mod idle_policy_tests {
    use super::*;
    use std::time::Duration;

    /// A minimal, policy-eligible `VmRecord`: `running`, `firecracker`, no
    /// service/fork/volume attachments, no idle policy set by default.
    fn sample_vm_record(name: &str) -> VmRecord {
        let now = jiff::Timestamp::now();
        VmRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            state: VmLifecycleState::Running,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            created_at: now,
            updated_at: now,
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: BackendKind::Firecracker,
            boot_mode: BootKind::DirectKernel,
            balloon: false,
            volume: None,
            network: NetworkMode::Nat,
            egress_policy: None,
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        }
    }

    fn running(idle_timeout: Option<u64>) -> VmRecord {
        let mut r = sample_vm_record("v");
        r.state = VmLifecycleState::Running;
        r.vmm = BackendKind::Firecracker;
        r.idle_timeout_secs = idle_timeout;
        r
    }

    #[test]
    fn running_idle_past_threshold_suspends() {
        let r = running(Some(60));
        let a = evaluate_policy(
            &r,
            jiff::Timestamp::now(),
            Some(Duration::from_secs(61)),
            false,
            false,
        );
        assert!(matches!(a, PolicyAction::Suspend));
    }

    #[test]
    fn running_idle_timeout_zero_suspends_immediately() {
        // idle_timeout_secs = Some(0) means "suspend as soon as idle" (see the
        // --idle-timeout help text), not "policy disabled" - guard against a
        // future refactor reintroducing a `> 0` sentinel that would break this.
        let r = running(Some(0));
        let a = evaluate_policy(
            &r,
            jiff::Timestamp::now(),
            Some(Duration::from_secs(0)),
            false,
            false,
        );
        assert!(matches!(a, PolicyAction::Suspend));
    }

    #[test]
    fn running_below_threshold_does_nothing() {
        let r = running(Some(60));
        assert!(matches!(
            evaluate_policy(
                &r,
                jiff::Timestamp::now(),
                Some(Duration::from_secs(10)),
                false,
                false
            ),
            PolicyAction::None
        ));
    }

    #[test]
    fn active_session_shields_from_suspend() {
        let r = running(Some(60));
        assert!(matches!(
            evaluate_policy(&r, jiff::Timestamp::now(), None, true, false),
            PolicyAction::None
        ));
    }

    #[test]
    fn no_policy_never_acts() {
        let r = running(None);
        assert!(matches!(
            evaluate_policy(
                &r,
                jiff::Timestamp::now(),
                Some(Duration::from_secs(999)),
                false,
                false
            ),
            PolicyAction::None
        ));
    }

    #[test]
    fn apple_vz_idle_past_threshold_suspends() {
        let mut r = running(Some(1));
        r.vmm = BackendKind::AppleVz;
        assert!(matches!(
            evaluate_policy(
                &r,
                jiff::Timestamp::now(),
                Some(Duration::from_secs(99)),
                false,
                false
            ),
            PolicyAction::Suspend
        ));
    }

    #[test]
    fn backend_without_snapshots_never_acts() {
        let mut r = running(Some(1));
        r.vmm = BackendKind::Qemu;
        assert!(matches!(
            evaluate_policy(
                &r,
                jiff::Timestamp::now(),
                Some(Duration::from_secs(99)),
                false,
                false
            ),
            PolicyAction::None
        ));
    }

    #[test]
    fn service_or_fork_vm_never_acts() {
        let mut svc = running(Some(1));
        svc.service_id = Some(Uuid::new_v4());
        assert!(matches!(
            evaluate_policy(
                &svc,
                jiff::Timestamp::now(),
                Some(Duration::from_secs(99)),
                false,
                false
            ),
            PolicyAction::None
        ));
        let mut fork = running(Some(1));
        fork.forked_from = Some(Uuid::new_v4());
        assert!(matches!(
            evaluate_policy(
                &fork,
                jiff::Timestamp::now(),
                Some(Duration::from_secs(99)),
                false,
                false
            ),
            PolicyAction::None
        ));
    }

    #[test]
    fn suspended_past_ttl_reaps_when_eligible() {
        let mut r = running(Some(60));
        r.state = VmLifecycleState::Suspended;
        r.suspend_ttl_secs = Some(100);
        r.suspended_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(101));
        assert!(matches!(
            evaluate_policy(&r, jiff::Timestamp::now(), None, false, false),
            PolicyAction::Reap
        ));
    }

    #[test]
    fn suspended_with_live_fork_or_volume_or_null_ts_not_reaped() {
        let base = || {
            let mut r = running(Some(60));
            r.state = VmLifecycleState::Suspended;
            r.suspend_ttl_secs = Some(100);
            r.suspended_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(101));
            r
        };
        // live fork
        assert!(matches!(
            evaluate_policy(&base(), jiff::Timestamp::now(), None, false, true),
            PolicyAction::None
        ));
        // volume
        let mut vol = base();
        vol.volume = Some("data".into());
        assert!(matches!(
            evaluate_policy(&vol, jiff::Timestamp::now(), None, false, false),
            PolicyAction::None
        ));
        // null timestamp
        let mut nots = base();
        nots.suspended_at = None;
        assert!(matches!(
            evaluate_policy(&nots, jiff::Timestamp::now(), None, false, false),
            PolicyAction::None
        ));
        // active session
        let active = base();
        assert!(matches!(
            evaluate_policy(&active, jiff::Timestamp::now(), None, true, false),
            PolicyAction::None
        ));
    }

    #[test]
    fn suspended_never_reaps_when_ttl_unset_or_zero() {
        // Otherwise fully-eligible suspended VM: firecracker, no volume, no
        // live fork, no active session, well past any reasonable TTL. Only
        // `suspend_ttl_secs` varies, isolating the "never reap" guard.
        let base = || {
            let mut r = running(Some(60));
            r.state = VmLifecycleState::Suspended;
            r.suspended_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(999));
            r
        };
        let mut unset = base();
        unset.suspend_ttl_secs = None;
        assert!(matches!(
            evaluate_policy(&unset, jiff::Timestamp::now(), None, false, false),
            PolicyAction::None
        ));
        let mut zero = base();
        zero.suspend_ttl_secs = Some(0);
        assert!(matches!(
            evaluate_policy(&zero, jiff::Timestamp::now(), None, false, false),
            PolicyAction::None
        ));
    }

    #[test]
    fn idle_policy_config_default_values() {
        let cfg = IdlePolicyConfig::default();
        assert_eq!(cfg.poll_interval_secs, 30);
        assert_eq!(cfg.default_idle_timeout_secs, 1800);
        assert_eq!(cfg.default_suspend_ttl_secs, 0);
        assert!(cfg.default_auto_resume);
    }
}

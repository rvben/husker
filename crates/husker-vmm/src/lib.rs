//! VMM abstraction and backend-neutral types for Firecracker, Apple VZ, and QEMU/KVM.

mod creation;
pub mod firecracker;
pub(crate) mod guest_stop;
#[cfg(target_os = "linux")]
mod recovery;
#[cfg(unix)]
mod serial_capture;
#[cfg(unix)]
pub mod serial_log;
mod termination;
pub mod vsock;

#[cfg(unix)]
pub mod fd_stream;

#[cfg(unix)]
pub mod qmp;

#[cfg(unix)]
pub mod qemu;

pub mod cgroup;

#[cfg(target_os = "linux")]
pub mod dispatch;
#[cfg(target_os = "linux")]
pub use dispatch::{LinuxDispatchBackend, LinuxVsockStream};

#[cfg(target_os = "macos")]
pub mod apple_vz;
#[cfg(target_os = "macos")]
pub mod apple_vz_macos;
#[cfg(target_os = "macos")]
mod apple_vz_suspend;
#[cfg(target_os = "macos")]
pub mod apple_vz_worker;

pub mod macos_bundle;
#[cfg(target_os = "macos")]
pub mod vz_worker;
#[cfg(target_os = "macos")]
pub mod vz_worker_owner;
#[cfg(target_os = "macos")]
mod vz_worker_signing;

#[cfg(all(test, target_os = "macos"))]
#[path = "../build_source.rs"]
mod build_source;

use std::path::PathBuf;

use husker_agent_proto::GuestPowerAction;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

pub use husker_types::{BackendKind, BootKind, InvalidBackendKind, InvalidBootKind};

pub use guest_stop::GUEST_SHUTDOWN_GRACE;

/// Whether `path` is a file this process may run. Running a bare name skips
/// PATH entries it has no execute permission for, so a lookup must too. The
/// system decides, so a file on a `noexec` filesystem does not count.
#[cfg(unix)]
pub fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let allowed = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        )
    } == 0;
    allowed && path.is_file()
}

/// Kernel parameters that suppress probes for legacy hardware no direct-kernel
/// guest can have.
///
/// The i8042 PS/2 controller probe sits on a timeout waiting for a keyboard that
/// a microVM never exposes. Measured on an Intel N100 (husker01, 2026-07-20):
/// time to `Run /bin/sh as init process` drops from a median 1.019s to 0.525s
/// with these four parameters, i.e. ~0.49s and 46% of guest kernel boot, with no
/// other change. The guest kernel still compiles the driver in, so this is the
/// cmdline half of the fix; removing `CONFIG_SERIO_I8042` would make it moot.
///
/// Applies to direct-kernel boots only. Cloud images boot their own bootloader
/// and do not take a husker-built cmdline.
pub const LEGACY_PROBE_SUPPRESSION: &str = "i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd";

/// Kernel command line of an Apple VZ direct-kernel boot, before host-share
/// arguments are appended.
///
/// `init_on_free=1` makes the guest zero every page it frees. A VZ save file
/// holds only non-zero pages, so freed memory (deleted tmpfs files, dropped
/// page cache) leaves the file instead of being saved with its old contents:
/// a 1 GiB guest that wrote and deleted 300 MiB saves 22 MiB instead of
/// 328 MiB. The kernel documents a runtime cost of 3-5% for most workloads,
/// and it clears all guest RAM once at boot. Firecracker boots leave it out:
/// that boot-time clearing makes every guest fully resident on the host.
pub const VZ_DIRECT_KERNEL_ARGS: &str =
    "console=hvc0 root=/dev/vda rw init=/sbin/init init_on_free=1";

/// Error text for backends that cannot run a macOS guest.
pub const MACOS_GUEST_UNSUPPORTED: &str =
    "macOS guests require the Apple Virtualization.framework backend on an Apple Silicon Mac";
/// `abort_create` for a backend that publishes a creation's owner in its
/// registry before acquiring any process or device for it, and keeps it until
/// `destroy_vm` confirms termination. Within that registry's lifetime an
/// unknown UUID therefore never acquired anything, or has already been
/// destroyed.
pub(crate) fn abort_registered_create(destroyed: Result<(), VmmError>) -> Result<(), VmmError> {
    match destroyed {
        Ok(()) | Err(VmmError::VmNotFound(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn creation_id(config: &VmConfig) -> Result<Uuid, VmmError> {
    match config.requested_id {
        Some(id) if id.is_nil() => Err(VmmError::InvalidConfig(
            "requested VM UUID must be nonnil".into(),
        )),
        Some(id) => Ok(id),
        None => Ok(Uuid::new_v4()),
    }
}

/// A host directory shared into the guest over virtiofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostShare {
    pub host: PathBuf,
    pub guest: String,
    pub read_only: bool,
    /// Stable virtiofs device tag (e.g. "fs0"); the guest mounts by tag.
    pub tag: String,
}

/// Configuration for creating a new VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfig {
    /// An orchestrator may persist this generation before allocating the VMM.
    /// Omitted for ordinary creates, which generate a fresh UUID internally.
    #[serde(default)]
    pub requested_id: Option<Uuid>,
    pub name: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub kernel_args: Option<String>,
    pub initrd_path: Option<PathBuf>,
    pub vsock_cid: u32,
    pub tap_device: Option<String>,
    pub guest_mac: Option<String>,
    /// Which backend should run this VM. `None` lets the dispatcher use its
    /// default; single-backend backends ignore it.
    #[serde(default)]
    pub vmm: Option<VmmKind>,
    /// How this VM boots. Defaults to direct-kernel for back-compat.
    #[serde(default)]
    pub boot: BootMode,
    /// NoCloud cloud-init seed image (raw vfat). Attached as a virtio disk for
    /// UEFI cloud-image boot; `None` for direct-kernel VMs.
    #[serde(default)]
    pub seed_path: Option<PathBuf>,
    /// Attach a virtio memory balloon device at boot. When `true` the backend
    /// installs the device so the balloon size can be changed at runtime via
    /// `set_balloon`. Defaults to `false` for back-compat.
    #[serde(default)]
    pub balloon: bool,
    /// Optional second virtio disk (the persistent volume). The guest sees it
    /// as `/dev/vdb` in both direct-kernel and UEFI/cloud-image boot modes.
    /// `None` omits the drive; core sets this when a volume is attached.
    #[serde(default)]
    pub volume_path: Option<PathBuf>,
    /// Omit every virtual network device. Defaults to false for old configs;
    /// core must set this explicitly for network:none on Apple VZ.
    #[serde(default)]
    pub network_disabled: bool,
    /// Core-owned factory allocation, eligible for durable crash recovery.
    #[serde(default)]
    pub factory_recovery: bool,
    /// A server-authorized allocation against a reserved guest slot.
    #[serde(skip)]
    pub reserved_slot: bool,
    /// Host directories to share into the guest over virtiofs. Empty by default;
    /// each entry becomes a virtiofs device with the entry's `tag`.
    #[serde(default)]
    pub host_shares: Vec<HostShare>,
}

/// Runtime information about a VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmInfo {
    pub id: Uuid,
    pub name: String,
    pub state: VmState,
    pub pid: Option<u32>,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub vsock_cid: u32,
}

impl From<VmmKind> for BackendKind {
    fn from(value: VmmKind) -> Self {
        match value {
            VmmKind::Firecracker => BackendKind::Firecracker,
            VmmKind::Qemu => BackendKind::Qemu,
        }
    }
}

/// The guest power action that makes `backend`'s VM process exit. Firecracker
/// exits when the guest reboots and merely halts it on power-off; QEMU and
/// Apple VZ exit on power-off and reboot in place. A host asking the guest
/// agent to end the VM must ask for this one, or the guest ends up halted with
/// its process still running.
pub fn guest_power_action(backend: BackendKind) -> GuestPowerAction {
    match backend {
        BackendKind::Firecracker => GuestPowerAction::Reboot,
        BackendKind::Qemu | BackendKind::AppleVz => GuestPowerAction::PowerOff,
    }
}

/// Result of creating a VM, including the authoritative backend identity.
#[derive(Debug, Clone)]
pub struct CreatedVm {
    pub info: VmInfo,
    backend: BackendKind,
}

impl CreatedVm {
    pub fn new(info: VmInfo, selection: BackendSelection) -> Self {
        Self {
            info,
            backend: selection.backend(),
        }
    }

    pub fn backend(&self) -> BackendKind {
        self.backend
    }
}

/// Which VMM backend runs a VM. The canonical backend identity used by the
/// per-VM dispatcher; the wire/persistence layer carries its lowercase string form.
///
/// This enum is the single table of selectable backends: the CLI's `--vmm`
/// values, the `vmm` config key, `HUSKER_VMM`, profile validation and the
/// API all derive their accepted names and their error text from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmmKind {
    #[default]
    Firecracker,
    Qemu,
}

impl VmmKind {
    /// Every selectable backend, in the order user-facing lists show them.
    pub const ALL: [Self; 2] = [Self::Firecracker, Self::Qemu];

    /// The canonical lowercase name: what the CLI offers, the config file
    /// takes and the persistence layer stores.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::Qemu => "qemu",
        }
    }

    /// Alternative spellings accepted wherever a backend is parsed from
    /// free text (the API, `HUSKER_VMM`, a profile) and by the CLI's
    /// `--vmm`, which must not refuse a spelling the daemon takes.
    pub const fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Firecracker => &["fc"],
            Self::Qemu => &["kvm"],
        }
    }

    /// The canonical names joined for an error message or a hint.
    pub fn names() -> String {
        Self::ALL.map(Self::as_str).join(", ")
    }
}

/// Inputs that affect backend routing before host resources are allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendRequirements {
    pub requested: Option<VmmKind>,
    pub boot: BootKind,
    pub has_host_shares: bool,
}

impl BackendRequirements {
    /// Derive the routing inputs carried by a complete VM configuration.
    pub fn from_config(config: &VmConfig) -> Self {
        Self {
            requested: config.vmm,
            boot: config.boot.kind(),
            has_host_shares: !config.host_shares.is_empty(),
        }
    }
}

/// A backend decision made before host resources are allocated.
///
/// The token retains the inputs used to make the decision. Creation validates
/// those inputs against the completed [`VmConfig`] before routing, preventing
/// capability checks and execution from silently selecting different backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendSelection {
    requirements: BackendRequirements,
    backend: BackendKind,
}

impl BackendSelection {
    /// Construct a selection in a backend implementation.
    pub fn new(requirements: BackendRequirements, backend: BackendKind) -> Self {
        Self {
            requirements,
            backend,
        }
    }

    pub fn backend(self) -> BackendKind {
        self.backend
    }

    pub fn requirements(self) -> BackendRequirements {
        self.requirements
    }

    pub fn validate_config(self, config: &VmConfig) -> Result<(), VmmError> {
        if config.network_disabled && config.tap_device.is_some() {
            return Err(VmmError::InvalidConfig(
                "offline VM cannot attach a host TAP".into(),
            ));
        }
        let actual = BackendRequirements::from_config(config);
        if actual == self.requirements {
            Ok(())
        } else {
            Err(VmmError::InvalidConfig(format!(
                "VM configuration changed after backend selection: selected for {:?}, got {:?}",
                self.requirements, actual
            )))
        }
    }

    pub(crate) fn validate_for_backend(
        self,
        config: &VmConfig,
        expected: BackendKind,
    ) -> Result<(), VmmError> {
        self.validate_config(config)?;
        if self.backend == expected {
            Ok(())
        } else {
            Err(VmmError::InvalidConfig(format!(
                "backend selection chose '{}', but creation was sent to '{}'",
                self.backend, expected
            )))
        }
    }
}

impl std::fmt::Display for VmmKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for VmmKind {
    type Err = VmmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let wanted = s.to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == wanted || kind.aliases().contains(&wanted.as_str()))
            .ok_or_else(|| {
                VmmError::InvalidConfig(format!("unknown vmm '{s}' (valid: {})", Self::names()))
            })
    }
}

/// Optional features a VMM backend may support.
///
/// husker's Linux backend multiplexes Firecracker and QEMU per VM, so support
/// for a feature is a property of the VM's backend *kind*, not of the single
/// active [`VmmBackend`] object. Callers therefore resolve capabilities from the
/// persisted [`BackendKind`] via [`Capabilities::for_backend_kind`] and check them
/// before starting an operation that a backend cannot finish (e.g. pausing a VM
/// for suspend), failing fast instead of hitting [`VmmError::Unsupported`]
/// mid-flight.
///
/// The default is conservative: an unknown backend advertises nothing optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
    /// `snapshot_vm` / `restore_vm` are implemented (full-state suspend/resume
    /// to disk). Firecracker and Apple VZ; QEMU returns `Unsupported`. For Apple
    /// VZ this means the backend can suspend VMs that pass the per-VM check
    /// [`VmmBackend::suspend_support`]; the framework refuses some shapes.
    pub snapshot: bool,
    /// Forking a suspended VM from its snapshot (`RestoreTarget::Fork`) is
    /// supported. Firecracker only; requires `snapshot`.
    pub fork: bool,
}

/// What a create request says about the machine that decides whether its
/// backend can ever suspend it. It needs no host resources, so a refusal is
/// known before any is allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspendShape {
    pub boot: BootKind,
    pub has_host_shares: bool,
    pub has_volume: bool,
}

impl SuspendShape {
    /// Why a machine of this shape can never be suspended by `backend`, if so.
    /// Shapes the Apple VZ end-to-end tests have not proven stay refused rather
    /// than risk a state file that restores into a different machine. Backends
    /// without a shape restriction return `None`; the runtime check
    /// ([`VmmBackend::suspend_support`]) still applies.
    pub fn blocker(&self, backend: BackendKind) -> Option<String> {
        if backend != BackendKind::AppleVz {
            return None;
        }
        match self.boot {
            BootKind::DirectKernel => {}
            BootKind::Efi => {
                return Some("EFI cloud-image guests are not supported for suspend yet".into());
            }
            BootKind::MacOs => {
                return Some("macOS guests are not supported for suspend yet".into());
            }
            BootKind::Uefi => return Some("OVMF boot is not an Apple VZ mode".into()),
        }
        if self.has_host_shares {
            return Some(
                "VMs with host mounts (--mount) cannot be suspended: virtiofs shares are not restorable"
                    .into(),
            );
        }
        if self.has_volume {
            return Some(
                "VMs with a persistent volume cannot be suspended yet: the volume disk is not covered by the restore check"
                    .into(),
            );
        }
        None
    }
}

impl Capabilities {
    /// Static capabilities for a persisted backend identity.
    pub const fn for_backend_kind(kind: BackendKind) -> Capabilities {
        match kind {
            BackendKind::Firecracker => Capabilities {
                snapshot: true,
                fork: true,
            },
            BackendKind::AppleVz => Capabilities {
                snapshot: true,
                fork: false,
            },
            BackendKind::Qemu => Capabilities {
                snapshot: false,
                fork: false,
            },
        }
    }

    /// Static capabilities for a backend-reported kind string. Unrecognised
    /// kinds get the conservative default so callers fail closed.
    pub fn for_backend(kind: &str) -> Capabilities {
        kind.parse().map(Self::for_backend_kind).unwrap_or_default()
    }
}

/// How the guest boots. `DirectKernel` is husker's microVM default (host-supplied
/// kernel + initrd + appended cmdline). `Uefi` boots the disk's own bootloader via
/// OVMF firmware and carries the firmware paths it needs. `Efi` is for Apple VZ
/// where the Virtualization framework supplies the firmware and only a per-VM NVRAM
/// file is needed. `MacOs` boots an installed macOS guest on Apple VZ's Mac
/// platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BootMode {
    #[default]
    #[serde(rename = "direct")]
    DirectKernel,
    Uefi {
        /// Read-only OVMF code image (e.g. `/usr/share/OVMF/OVMF_CODE_4M.fd`).
        ovmf_code: PathBuf,
        /// OVMF variable-store template; the backend copies it per VM (writable).
        ovmf_vars_template: PathBuf,
    },
    /// EFI boot with a per-VM variable store (Apple VZ; firmware comes from
    /// the Virtualization framework, only the NVRAM file is ours).
    Efi { variable_store: PathBuf },
    /// macOS guest on Apple VZ's Mac platform (Apple Silicon hosts only).
    /// `rootfs_path` is the installed APFS boot disk.
    #[serde(rename = "macos")]
    MacOs {
        /// Per-VM VZMacAuxiliaryStorage cloned from the bundle (writable).
        auxiliary_storage: PathBuf,
        /// VZMacHardwareModel data the guest was installed for.
        hardware_model: PathBuf,
        /// Per-VM VZMacMachineIdentifier data; distinct for every VM.
        machine_identifier: PathBuf,
    },
}

impl BootMode {
    /// Stable lowercase tag for persistence and display; the vocabulary is
    /// [`BootKind::as_str`].
    pub fn as_str(&self) -> &'static str {
        self.kind().as_str()
    }

    pub fn kind(&self) -> BootKind {
        match self {
            BootMode::DirectKernel => BootKind::DirectKernel,
            BootMode::Uefi { .. } => BootKind::Uefi,
            BootMode::Efi { .. } => BootKind::Efi,
            BootMode::MacOs { .. } => BootKind::MacOs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmState {
    Creating,
    Running,
    Paused,
    /// The guest has ended.
    Stopped,
    /// The backend cannot vouch for the VM, whose process may still exist.
    Failed,
}

impl std::fmt::Display for VmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VmState::Creating => write!(f, "creating"),
            VmState::Running => write!(f, "running"),
            VmState::Paused => write!(f, "paused"),
            VmState::Stopped => write!(f, "stopped"),
            VmState::Failed => write!(f, "failed"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VmmError {
    #[error("VM not found: {0}")]
    VmNotFound(Uuid),
    #[error("VM already exists: {0}")]
    VmAlreadyExists(String),
    #[error(transparent)]
    HostMemory(cgroup::HostMemoryBudget),
    #[error("VMM process error: {0}")]
    ProcessError(String),
    #[error("API error: {0}")]
    ApiError(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    /// The backend confirmed that it cannot load the saved state (corrupt,
    /// incompatible with this host or configuration). Timeouts, a busy
    /// registry and cleanup failures are other variants: they say nothing
    /// about the state and a retry may succeed.
    #[error("saved state cannot be loaded: {0}")]
    SavedStateUnusable(String),
    /// The backend cannot tear the VM down because the hypervisor framework
    /// is still inside an operation it has not answered, and keeps the
    /// machine registered. Retrying succeeds once the operation answers;
    /// otherwise only restarting the daemon ends it.
    #[error("VM is held by an unfinished hypervisor operation: {0}")]
    Wedged(String),
}

impl From<cgroup::CgroupError> for VmmError {
    fn from(error: cgroup::CgroupError) -> Self {
        match error {
            cgroup::CgroupError::AlreadyExists(id) => Self::VmAlreadyExists(id.to_string()),
            cgroup::CgroupError::MemoryBudget(budget) => Self::HostMemory(budget),
            other => Self::ProcessError(format!("create cgroup: {other}")),
        }
    }
}

/// Return the last `max_lines` lines of a file (trailing whitespace trimmed),
/// or `None` if the file is missing, unreadable, or empty. Used to fold boot
/// diagnostics into create-failure error messages.
pub(crate) fn tail_lines(path: &std::path::Path, max_lines: usize) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let trimmed = content.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let lines: Vec<&str> = trimmed.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join("\n"))
}

/// Append guest-serial and backend boot-log tails (if present) to an error message.
pub(crate) fn append_log_tails(
    msg: &mut String,
    serial_tail: Option<String>,
    boot_tail: Option<String>,
    boot_label: &str,
) {
    if let Some(s) = serial_tail {
        msg.push_str(&format!("\n--- guest serial (tail) ---\n{s}"));
    }
    if let Some(b) = boot_tail {
        msg.push_str(&format!("\n--- {boot_label} (tail) ---\n{b}"));
    }
}

/// Runtime-only filesystem layout of a full-state snapshot's artifacts.
///
/// Derived on demand from a directory; not serialized (the manifest is written
/// separately as JSON by the core orchestration layer).
#[derive(Debug, Clone)]
pub struct SnapshotPaths {
    /// Directory holding the artifacts.
    pub dir: PathBuf,
    /// Guest RAM image.
    pub memory: PathBuf,
    /// vCPU + device state.
    pub vmstate: PathBuf,
    /// Backend/version metadata for restore compatibility checks.
    pub manifest: PathBuf,
    /// Backend-private description of the suspended VM (Apple VZ: configuration,
    /// hardware identity and disk fingerprints needed to rebuild the identical
    /// machine). Unused by Firecracker.
    pub config: PathBuf,
}

impl SnapshotPaths {
    /// Derive the standard artifact paths inside `dir`.
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            memory: dir.join("memory"),
            vmstate: dir.join("vmstate"),
            manifest: dir.join("manifest.json"),
            config: dir.join("config.json"),
            dir,
        }
    }
}

/// Backend-specific metadata captured at snapshot time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    /// Backend that produced the snapshot, e.g. `"firecracker"`.
    pub backend: String,
    /// VMM version string, for restore compatibility checks.
    pub vmm_version: String,
}

/// Identity under which `restore_vm` brings a VM back up.
///
/// `Resume` restores the original VM in place (same id/name/CID). `Fork` brings
/// up a *new* VM from a source's snapshot, giving it a fresh host identity.
#[derive(Debug, Clone)]
pub enum RestoreTarget {
    /// Restore the original VM under its existing identity.
    Resume {
        id: Uuid,
        name: String,
        vcpu_count: u32,
        mem_size_mib: u32,
        vsock_cid: u32,
        /// Expected private disk for a checkpoint of a fork. Verify before running vCPUs.
        private_rootfs: Option<PathBuf>,
    },
    /// Bring up a fork: a new VM restored from a source's snapshot.
    ///
    /// A Firecracker snapshot embeds the source's absolute disk path, and
    /// `/snapshot/load` only overrides the network. So the fork is bound to its
    /// own host TAP via a network override, while the embedded source rootfs path
    /// is temporarily aliased to the fork's reflink clone for the duration of the
    /// paused load. The drive is rebound to the private path before the alias is
    /// removed and vCPUs resume. The source's
    /// memory file is mapped copy-on-write, so restoring from it does not disturb
    /// the (still-suspended) source.
    Fork {
        /// True while creating a new generation; an in-place legacy resume already
        /// has a durable VM record and keeps its original allocation receipt.
        new_allocation: bool,
        /// VM id for the fork.
        id: Uuid,
        /// New VM name.
        name: String,
        vcpu_count: u32,
        mem_size_mib: u32,
        /// Guest CID, inherited from the snapshot (kept stable for FC restore).
        vsock_cid: u32,
        /// Fresh host TAP the fork's NIC is rebound to (snapshot network override).
        tap_device: String,
        /// The source rootfs path embedded in the snapshot (aliased during load).
        source_rootfs: PathBuf,
        /// The fork's reflink clone that the alias points at.
        fork_rootfs: PathBuf,
        /// Owned caller lock serializing source resume, destruction and other forks.
        /// Backend must retain it through ambiguous loads until source restoration
        /// succeeds after load acknowledgment or confirmed child termination.
        source_lock: std::sync::Arc<tokio::sync::OwnedMutexGuard<()>>,
    },
}

/// Trait abstracting over different VMM implementations.
///
/// Each backend (Firecracker, Apple VZ) implements this trait.
/// Uses desugared async methods with `Send` bounds for compatibility with
/// multi-threaded runtimes. Implementations can use `async fn` syntax.
pub trait VmmBackend: Send + Sync {
    /// The stream type returned by vsock connections.
    type VsockStream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Create and boot a VM using a prior backend selection.
    ///
    /// Implementations must validate that `selection` still matches `config`
    /// before performing side effects.
    fn create_vm(
        &self,
        selection: BackendSelection,
        config: VmConfig,
    ) -> impl std::future::Future<Output = Result<CreatedVm, VmmError>> + Send;

    /// Resolve the backend that will handle a create request.
    ///
    /// The returned token is passed unchanged to [`Self::create_vm`], binding
    /// pre-allocation capability checks, execution routing, and persisted
    /// backend identity to one decision. Single-backend implementations derive
    /// their answer from [`Self::backend_kind`] and refuse a request for any
    /// other backend, so a `--vmm` choice is never silently replaced.
    fn select_backend(
        &self,
        requirements: BackendRequirements,
    ) -> Result<BackendSelection, VmmError> {
        let backend: BackendKind = self
            .backend_kind()
            .parse()
            .map_err(|error: InvalidBackendKind| VmmError::InvalidConfig(error.to_string()))?;
        if let Some(requested) = requirements.requested
            && BackendKind::from(requested) != backend
        {
            return Err(VmmError::InvalidConfig(format!(
                "vmm \"{requested}\" was requested, but this daemon runs {backend} only"
            )));
        }
        Ok(BackendSelection::new(requirements, backend))
    }

    /// Select a backend from an already-complete configuration.
    ///
    /// Most orchestration callers should select earlier, before allocation;
    /// this convenience is for direct backend users and focused backend tests.
    fn select_backend_for_config(&self, config: &VmConfig) -> Result<BackendSelection, VmmError> {
        self.select_backend(BackendRequirements::from_config(config))
    }

    /// Stop a VM: ask the guest to shut down, wait up to the shared grace
    /// period for it to end, and force it off otherwise. On return the guest no
    /// longer runs and holds none of its host resources (rootfs, TAP device,
    /// vsock), so the caller may release them at once. A guest that already
    /// ended itself is recorded as stopped without a request.
    fn stop_vm(&self, id: Uuid) -> impl std::future::Future<Output = Result<(), VmmError>> + Send;

    /// Force-kill the owned VM/allocation and confirm termination of every
    /// backend-owned process/device before returning success. Unknown UUIDs
    /// return `VmNotFound`; absence alone must never produce `Ok(())`.
    fn destroy_vm(
        &self,
        id: Uuid,
    ) -> impl std::future::Future<Output = Result<(), VmmError>> + Send;

    /// Confirm cleanup of a fully loaded fork after the daemon lost its in-memory owner.
    /// False means there is no durable proof for this allocation.
    fn recover_restored_fork(
        &self,
        _id: Uuid,
        _name: &str,
        _cid: u32,
        _vm_dir: &std::path::Path,
    ) -> impl std::future::Future<Output = Result<bool, VmmError>> + Send {
        async { Ok(false) }
    }

    /// Recover an offline factory allocation using a durable backend receipt.
    /// Called only after ordinary destruction reports an unknown generation.
    /// Missing registries, PIDs or receipts alone are never success.
    fn recover_factory_allocation(
        &self,
        _id: Uuid,
        _name: &str,
        _vsock_cid: u32,
    ) -> impl std::future::Future<Output = Result<(), VmmError>> + Send {
        async {
            Err(VmmError::Unsupported(
                "durable factory recovery unavailable".into(),
            ))
        }
    }

    /// Undo a creation attempt that this backend instance ran for `id`,
    /// whether `create_vm` failed, was cancelled, or succeeded before a later
    /// step failed. `Ok(())` proves the attempt holds no host process or
    /// device and can no longer acquire one: either it never published an
    /// owner, or the owner it retained was destroyed.
    ///
    /// The proof rests on the backend publishing its owner before acquiring
    /// anything, so it holds only within the lifetime of the instance that ran
    /// the attempt. After a restart an empty registry proves nothing; recovery
    /// must not call this. The default proves nothing.
    fn abort_create(
        &self,
        _id: Uuid,
    ) -> impl std::future::Future<Output = Result<(), VmmError>> + Send {
        async {
            Err(VmmError::Unsupported(
                "this backend cannot prove a failed creation left nothing behind".into(),
            ))
        }
    }

    /// Where this backend writes the guest serial console log of `id`,
    /// relative to the runtime directory it was constructed with.
    fn serial_log_file(&self, id: Uuid) -> PathBuf {
        PathBuf::from(format!("{id}.serial.log"))
    }

    /// Get information about a VM.
    fn vm_info(
        &self,
        id: Uuid,
    ) -> impl std::future::Future<Output = Result<VmInfo, VmmError>> + Send;

    /// Pause a running VM (if supported).
    fn pause_vm(&self, id: Uuid) -> impl std::future::Future<Output = Result<(), VmmError>> + Send;

    /// Resume a paused VM (if supported).
    fn resume_vm(&self, id: Uuid)
    -> impl std::future::Future<Output = Result<(), VmmError>> + Send;

    /// Capture full guest state (RAM + vCPU + devices) to `dst`.
    ///
    /// The caller MUST pause the VM first (`pause_vm`); backends do not pause
    /// implicitly. Returns backend metadata for the manifest.
    ///
    /// Defaults to `Unsupported`; Firecracker and Apple VZ implement snapshotting.
    fn snapshot_vm(
        &self,
        _id: Uuid,
        _dst: &SnapshotPaths,
    ) -> impl std::future::Future<Output = Result<SnapshotMeta, VmmError>> + Send {
        async {
            Err(VmmError::Unsupported(
                "snapshot_vm not supported by this backend".into(),
            ))
        }
    }

    /// Verify the paused fork still holds its private disk and persist that disk's
    /// permanent path in the device before taking a full-state checkpoint.
    fn bind_fork_rootfs(
        &self,
        _id: Uuid,
        _rootfs: &std::path::Path,
    ) -> impl std::future::Future<Output = Result<(), VmmError>> + Send {
        async {
            Err(VmmError::Unsupported(
                "fork disk binding is unavailable".into(),
            ))
        }
    }

    /// Whether this specific VM can be suspended, with the reason when it cannot.
    ///
    /// [`Capabilities`] only says what a backend kind can do in general; some
    /// backends (Apple VZ) accept or refuse a suspend depending on how the VM
    /// was configured. Called before pausing, so a refusal leaves the VM
    /// untouched. Defaults to `Ok`: the static capability already gated it.
    fn suspend_support(
        &self,
        _id: Uuid,
    ) -> impl std::future::Future<Output = Result<(), VmmError>> + Send {
        async { Ok(()) }
    }

    /// Restore a VM from a full-state snapshot.
    ///
    /// Defaults to `Unsupported`; Firecracker and Apple VZ implement restore.
    fn restore_vm(
        &self,
        _src: &SnapshotPaths,
        _target: RestoreTarget,
    ) -> impl std::future::Future<Output = Result<VmInfo, VmmError>> + Send {
        async {
            Err(VmmError::Unsupported(
                "restore_vm not supported by this backend".into(),
            ))
        }
    }

    /// Boot the VM afresh from the configuration stored in a suspend slot,
    /// discarding its saved memory. Core calls this after `restore_vm` failed
    /// (and the failed attempt was aborted) so the VM comes back with its disk
    /// and identity instead of staying suspended forever. Defaults to
    /// `Unsupported`.
    fn cold_boot_from_snapshot(
        &self,
        _src: &SnapshotPaths,
        _target: RestoreTarget,
    ) -> impl std::future::Future<Output = Result<VmInfo, VmmError>> + Send {
        async {
            Err(VmmError::Unsupported(
                "cold boot from a suspend slot is not supported by this backend".into(),
            ))
        }
    }

    /// Connect to a VM's vsock at the given port.
    ///
    /// Returns an async stream that can be used for bidirectional communication
    /// with the guest. The connection method is backend-specific:
    /// - Firecracker: UDS proxy with CONNECT handshake
    /// - Apple VZ: VZVirtioSocketDevice connectToPort
    fn vsock_connect(
        &self,
        id: Uuid,
        port: u32,
    ) -> impl std::future::Future<Output = Result<Self::VsockStream, VmmError>> + Send;

    /// Resize the VM's memory balloon to `amount_mib` (the balloon target:
    /// memory reclaimed from the guest). Errors if the VM was created
    /// without `balloon` or the backend does not support ballooning.
    fn set_balloon(
        &self,
        id: Uuid,
        amount_mib: u32,
    ) -> impl std::future::Future<Output = Result<(), VmmError>> + Send;

    /// The capability-defining backend kind for this daemon: `"firecracker"`,
    /// `"qemu"`, or `"apple_vz"`. Used to resolve [`Capabilities::for_backend`]
    /// when advertising what the running daemon can do. The Linux dispatch
    /// backend always has Firecracker available and reports `"firecracker"`.
    ///
    /// Defaults to `"unknown"` (conservative: advertises no optional
    /// capabilities) for backends that do not declare a kind.
    fn backend_kind(&self) -> &'static str {
        "unknown"
    }

    /// What this daemon's backend can do, as advertised on `/v1/health`.
    /// Defaults to the capabilities of its [`Self::backend_kind`]; a backend
    /// that wraps another kind with fewer abilities (the supervised Apple VZ
    /// worker cannot suspend) overrides it.
    fn capabilities(&self) -> Capabilities {
        Capabilities::for_backend(self.backend_kind())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BackendKind, BackendRequirements, BackendSelection, BootKind, BootMode, Capabilities,
        HostShare, VmConfig, VmmKind, creation_id, tail_lines,
    };
    use std::io::Write;

    #[test]
    fn suspend_shape_blocks_only_unsupported_apple_vz_shapes() {
        use super::SuspendShape;
        let plain = SuspendShape {
            boot: BootKind::DirectKernel,
            has_host_shares: false,
            has_volume: false,
        };
        assert_eq!(plain.blocker(BackendKind::AppleVz), None);
        for (shape, needle) in [
            (
                SuspendShape {
                    boot: BootKind::Efi,
                    ..plain
                },
                "EFI",
            ),
            (
                SuspendShape {
                    boot: BootKind::MacOs,
                    ..plain
                },
                "macOS",
            ),
            (
                SuspendShape {
                    has_host_shares: true,
                    ..plain
                },
                "--mount",
            ),
            (
                SuspendShape {
                    has_volume: true,
                    ..plain
                },
                "volume",
            ),
        ] {
            let reason = shape.blocker(BackendKind::AppleVz).expect("refused on VZ");
            assert!(reason.contains(needle), "{reason}");
            assert_eq!(shape.blocker(BackendKind::Firecracker), None);
        }
    }

    fn direct_config() -> VmConfig {
        VmConfig {
            requested_id: None,
            name: "selection-test".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: "/kernel".into(),
            rootfs_path: "/rootfs".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 3,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        }
    }

    #[test]
    fn offline_config_rejects_host_tap_before_backend_allocation() {
        let mut config = direct_config();
        config.network_disabled = true;
        let selection = BackendSelection::new(
            BackendRequirements::from_config(&config),
            BackendKind::AppleVz,
        );
        assert!(selection.validate_config(&config).is_ok());
        config.tap_device = Some("forbidden".into());
        assert!(selection.validate_config(&config).is_err());
    }

    #[test]
    fn backend_selection_is_bound_to_the_completed_configuration() {
        let config = direct_config();
        let requirements = BackendRequirements::from_config(&config);
        let selection = BackendSelection::new(requirements, BackendKind::Firecracker);

        selection.validate_config(&config).unwrap();
        selection
            .validate_for_backend(&config, BackendKind::Firecracker)
            .unwrap();
        assert!(
            selection
                .validate_for_backend(&config, BackendKind::Qemu)
                .is_err()
        );
        assert_eq!(selection.backend(), BackendKind::Firecracker);
        assert_eq!(selection.requirements(), requirements);
    }

    #[test]
    fn backend_selection_rejects_every_routing_input_drift() {
        let config = direct_config();
        let selection = BackendSelection::new(
            BackendRequirements::from_config(&config),
            BackendKind::Firecracker,
        );

        let mut changed_request = config.clone();
        changed_request.vmm = Some(VmmKind::Qemu);
        assert!(selection.validate_config(&changed_request).is_err());

        let mut changed_boot = config.clone();
        changed_boot.boot = BootMode::Uefi {
            ovmf_code: "/code".into(),
            ovmf_vars_template: "/vars".into(),
        };
        assert!(selection.validate_config(&changed_boot).is_err());

        let mut changed_shares = config;
        changed_shares.host_shares.push(HostShare {
            host: "/host".into(),
            guest: "/guest".into(),
            read_only: true,
            tag: "fs0".into(),
        });
        assert!(selection.validate_config(&changed_shares).is_err());

        assert_eq!(
            selection.requirements(),
            BackendRequirements {
                requested: None,
                boot: BootKind::DirectKernel,
                has_host_shares: false,
            }
        );
    }

    #[test]
    fn capabilities_for_backend_maps_each_kind() {
        // Firecracker implements snapshot/restore and fork; Apple VZ implements
        // snapshot/restore only (per-VM support is checked at suspend time).
        let fc = Capabilities::for_backend_kind(BackendKind::Firecracker);
        assert!(fc.snapshot);
        assert!(fc.fork);
        // QEMU returns Unsupported from snapshot_vm/restore_vm.
        assert!(!Capabilities::for_backend_kind(BackendKind::Qemu).snapshot);
        assert!(!Capabilities::for_backend_kind(BackendKind::Qemu).fork);
        assert!(Capabilities::for_backend_kind(BackendKind::AppleVz).snapshot);
        assert!(!Capabilities::for_backend_kind(BackendKind::AppleVz).fork);
    }

    #[test]
    fn backend_kind_has_stable_persistence_names() {
        for (kind, name) in [
            (BackendKind::Firecracker, "firecracker"),
            (BackendKind::Qemu, "qemu"),
            (BackendKind::AppleVz, "apple_vz"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(name.parse::<BackendKind>().unwrap(), kind);
        }
    }

    #[test]
    fn capabilities_for_unknown_backend_is_conservative() {
        // An unrecognised kind advertises nothing optional, so callers fail
        // closed rather than attempting an operation the backend can't finish.
        assert_eq!(Capabilities::for_backend("xen"), Capabilities::default());
        assert!(!Capabilities::default().snapshot);
    }

    #[test]
    fn every_vmm_kind_round_trips_through_its_canonical_name_and_its_aliases() {
        for kind in VmmKind::ALL {
            assert_eq!(kind.to_string(), kind.as_str());
            assert_eq!(kind.as_str().parse::<VmmKind>().unwrap(), kind);
            assert_eq!(
                kind.as_str()
                    .to_ascii_uppercase()
                    .parse::<VmmKind>()
                    .unwrap(),
                kind,
                "parsing is case-insensitive"
            );
            for alias in kind.aliases() {
                assert_eq!(alias.parse::<VmmKind>().unwrap(), kind, "alias {alias}");
            }
        }
        assert_eq!("fc".parse::<VmmKind>().unwrap(), VmmKind::Firecracker);
        assert_eq!("kvm".parse::<VmmKind>().unwrap(), VmmKind::Qemu);
        assert_eq!(VmmKind::default(), VmmKind::Firecracker);
    }

    #[test]
    fn vmm_kind_names_and_the_parse_error_list_every_backend_once() {
        let names = VmmKind::names();
        for kind in VmmKind::ALL {
            assert_eq!(names.matches(kind.as_str()).count(), 1, "{names}");
        }
        let error = "xen".parse::<VmmKind>().unwrap_err().to_string();
        assert!(error.contains("'xen'"), "{error}");
        assert!(error.contains(&names), "{error}");
    }

    #[test]
    fn tail_lines_missing_file_is_none() {
        assert!(tail_lines(std::path::Path::new("/no/such/file"), 10).is_none());
    }

    #[test]
    fn tail_lines_empty_file_is_none() {
        let f = tempfile::NamedTempFile::new().unwrap();
        assert!(tail_lines(f.path(), 10).is_none());
    }

    #[test]
    fn tail_lines_returns_last_n() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        write!(f, "a\nb\nc\nd\ne").unwrap(); // no trailing newline
        assert_eq!(tail_lines(f.path(), 2).unwrap(), "d\ne");
    }

    #[test]
    fn tail_lines_fewer_than_n_returns_all() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "only line").unwrap();
        assert_eq!(tail_lines(f.path(), 20).unwrap(), "only line");
    }

    #[test]
    fn boot_mode_default_is_direct_kernel() {
        use super::BootMode;
        assert_eq!(BootMode::default(), BootMode::DirectKernel);
        assert_eq!(BootMode::DirectKernel.as_str(), "direct");
        let uefi = BootMode::Uefi {
            ovmf_code: "/usr/share/OVMF/OVMF_CODE_4M.fd".into(),
            ovmf_vars_template: "/usr/share/OVMF/OVMF_VARS_4M.fd".into(),
        };
        assert_eq!(uefi.as_str(), "uefi");
    }

    #[test]
    fn vm_config_boot_defaults_when_absent_in_json() {
        use super::{BootMode, VmConfig};
        // A JSON document without `boot` deserializes to DirectKernel (back-compat).
        let json = r#"{
            "name": "v", "vcpu_count": 1, "mem_size_mib": 128,
            "kernel_path": "/k", "rootfs_path": "/r",
            "kernel_args": null, "initrd_path": null,
            "vsock_cid": 3, "tap_device": null, "guest_mac": null
        }"#;
        let cfg: VmConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.boot, BootMode::DirectKernel);
        assert!(!cfg.balloon, "balloon defaults to false");
        assert!(
            !cfg.network_disabled,
            "older configs preserve their network behavior"
        );
        assert!(cfg.volume_path.is_none(), "volume_path defaults to None");
    }

    #[test]
    fn boot_mode_serde_tag_matches_as_str() {
        use super::BootMode;
        let direct = serde_json::to_value(BootMode::DirectKernel).unwrap();
        assert_eq!(direct["mode"], "direct");
        let uefi = serde_json::to_value(BootMode::Uefi {
            ovmf_code: "/c".into(),
            ovmf_vars_template: "/v".into(),
        })
        .unwrap();
        assert_eq!(uefi["mode"], "uefi");
    }

    #[test]
    fn boot_mode_efi_serde_round_trip() {
        use super::BootMode;
        let mode = BootMode::Efi {
            variable_store: std::path::PathBuf::from("/tmp/nvram.bin"),
        };
        let json = serde_json::to_string(&mode).unwrap();
        assert!(json.contains("\"efi\""), "tagged as efi: {json}");
        let back: BootMode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, mode);
    }

    #[test]
    fn boot_mode_macos_serde_round_trip_uses_the_macos_tag() {
        use super::BootMode;
        let mode = BootMode::MacOs {
            auxiliary_storage: "/vm/aux.img".into(),
            hardware_model: "/vm/hardware-model.bin".into(),
            machine_identifier: "/vm/machine-identifier.bin".into(),
        };
        let json = serde_json::to_value(&mode).unwrap();
        assert_eq!(json["mode"], "macos");
        assert_eq!(mode.as_str(), "macos");
        let back: BootMode = serde_json::from_value(json).unwrap();
        assert_eq!(back, mode);
    }

    #[test]
    fn boot_mode_efi_as_str_is_efi() {
        use super::BootMode;
        let efi = BootMode::Efi {
            variable_store: "/tmp/nvram.bin".into(),
        };
        assert_eq!(efi.as_str(), "efi");
    }

    #[test]
    fn vmconfig_default_has_no_host_shares() {
        use super::{BootMode, VmConfig};
        let c = VmConfig {
            requested_id: None,
            name: "test".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: "/k".into(),
            rootfs_path: "/r".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 3,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        };
        assert!(c.host_shares.is_empty());
    }

    #[test]
    fn host_share_holds_tag_and_ro() {
        use super::HostShare;
        let s = HostShare {
            host: "/srv/work".into(),
            guest: "/work".into(),
            read_only: true,
            tag: "fs0".into(),
        };
        assert_eq!(s.tag, "fs0");
        assert!(s.read_only);
    }

    #[test]
    fn snapshot_paths_derives_standard_names() {
        use super::SnapshotPaths;
        let p = SnapshotPaths::in_dir("/data/suspend/abc");
        assert_eq!(p.dir, std::path::PathBuf::from("/data/suspend/abc"));
        assert_eq!(
            p.memory,
            std::path::PathBuf::from("/data/suspend/abc/memory")
        );
        assert_eq!(
            p.vmstate,
            std::path::PathBuf::from("/data/suspend/abc/vmstate")
        );
        assert_eq!(
            p.manifest,
            std::path::PathBuf::from("/data/suspend/abc/manifest.json")
        );
        assert_eq!(
            p.config,
            std::path::PathBuf::from("/data/suspend/abc/config.json")
        );
    }

    /// Pins the per-backend exit semantics verified on real hosts: Firecracker
    /// exits on a guest reboot, QEMU and Apple VZ on a guest power-off.
    #[test]
    fn guest_power_action_is_the_one_each_backend_exits_on() {
        use super::{BackendKind, GuestPowerAction, guest_power_action};
        assert_eq!(
            guest_power_action(BackendKind::Firecracker),
            GuestPowerAction::Reboot
        );
        assert_eq!(
            guest_power_action(BackendKind::Qemu),
            GuestPowerAction::PowerOff
        );
        assert_eq!(
            guest_power_action(BackendKind::AppleVz),
            GuestPowerAction::PowerOff
        );
    }

    #[test]
    fn requested_generation_is_preserved_and_legacy_creates_remain_fresh() {
        let mut config = direct_config();
        assert!(config.requested_id.is_none());
        let first = creation_id(&config).unwrap();
        assert!(!first.is_nil());
        assert_ne!(creation_id(&config).unwrap(), first);
        config.requested_id = Some(first);
        assert_eq!(creation_id(&config).unwrap(), first);
        config.requested_id = Some(uuid::Uuid::nil());
        assert!(creation_id(&config).is_err());
    }
}

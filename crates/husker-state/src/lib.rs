//! SQLite-backed persistent state store for VM records, CID allocation, port
//! forwards, host groups, and services.

mod boot_epoch;
mod connection;
mod durable;
pub mod jobs;

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tracing::debug;
use uuid::Uuid;

pub use husker_types::{BackendKind, BootKind, ImageKind, NetworkMode, UserdataStatus};

/// A connection checked out of the pool. Derefs to `rusqlite::Connection`, so
/// every call site that used the old `MutexGuard<Connection>` is unchanged.
type PooledConn = r2d2::PooledConnection<connection::StateManager>;

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("VM limit reached ({used}/{limit})")]
    VmLimitReached { used: i64, limit: usize },
    #[error("VM not found: {0}")]
    VmNotFound(Uuid),
    #[error("VM not found by name: {0}")]
    VmNotFoundByName(String),
    #[error("VM already exists: {0}")]
    VmAlreadyExists(String),
    #[error("host group not found: {0}")]
    HostGroupNotFound(Uuid),
    #[error("host group not found by name: {0}")]
    HostGroupNotFoundByName(String),
    #[error("host group already exists: {0}")]
    HostGroupAlreadyExists(String),
    #[error("service not found: {0}")]
    ServiceNotFound(Uuid),
    #[error("service not found by name: {0}")]
    ServiceNotFoundByName(String),
    #[error("service already exists: {0}")]
    ServiceAlreadyExists(String),
    #[error("pool not found by name: {0}")]
    PoolNotFoundByName(String),
    #[error("pool not found: {0}")]
    PoolNotFound(Uuid),
    #[error("pool already exists: {0}")]
    PoolAlreadyExists(String),
    #[error("pool '{pool}' template VM is unavailable or not suspended: {template}")]
    PoolTemplateUnavailable { pool: String, template: Uuid },
    #[error("template VM {template} is owned by pool '{pool}'")]
    PoolTemplateOwned { template: Uuid, pool: String },
    #[error("pool {pool} does not own template VM {template}")]
    PoolTemplateMismatch { pool: Uuid, template: Uuid },
    #[error("snapshot not found: {0}")]
    SnapshotNotFound(Uuid),
    #[error("snapshot not found by name: {0}")]
    SnapshotNotFoundByName(String),
    #[error("snapshot already exists: {0}")]
    SnapshotAlreadyExists(String),
    #[error("image not found: {0}")]
    ImageNotFound(Uuid),
    #[error("image not found by name: {0}")]
    ImageNotFoundByName(String),
    #[error("image already exists: {0}")]
    ImageAlreadyExists(String),
    #[error("secret not found: {0}")]
    SecretNotFound(Uuid),
    #[error("secret not found by name: {0}")]
    SecretNotFoundByName(String),
    #[error("secret already exists: {0}")]
    SecretAlreadyExists(String),
    #[error("volume not found: {0}")]
    VolumeNotFound(Uuid),
    #[error("volume not found by name: {0}")]
    VolumeNotFoundByName(String),
    #[error("volume already exists: {0}")]
    VolumeAlreadyExists(String),
    #[error("volume '{volume}' is attached to VM '{vm}'")]
    VolumeAttached { volume: String, vm: String },
    #[error("port already forwarded: {0}")]
    PortAlreadyForwarded(u16),
    #[error("host resources of an interrupted creation of VM '{0}' are still held")]
    HostResourcesLeased(String),
    #[error("host-resource lease not found: {0}")]
    HostResourceLeaseNotFound(Uuid),
    #[error("VM record does not match host-resource lease: {0}")]
    HostResourceLeaseMismatch(Uuid),
    #[error("VM expiration does not match VM record: {0}")]
    VmExpirationMismatch(Uuid),
    #[error("connection pool: {0}")]
    Pool(#[from] r2d2::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt data in column {column}: {message}")]
    CorruptData {
        column: &'static str,
        message: String,
    },
    #[error(
        "database schema version {found} is newer than this husker supports ({supported}); \
         upgrade husker, or restore the database backup taken before the newer version ran"
    )]
    SchemaNewerThanBinary { found: u32, supported: u32 },
}

/// The durable lifecycle states a VM record may occupy.
///
/// This is deliberately distinct from `husker_vmm::VmState`: VMM state
/// describes a live backend process, while this type also carries durable
/// orchestration states such as `creating`, `suspending`, and `suspended`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmLifecycleState {
    Creating,
    Running,
    Paused,
    Stopped,
    Failed,
    Suspending,
    Suspended,
}

impl VmLifecycleState {
    pub const ALL: [Self; 7] = [
        Self::Creating,
        Self::Running,
        Self::Paused,
        Self::Stopped,
        Self::Failed,
        Self::Suspending,
        Self::Suspended,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::Suspending => "suspending",
            Self::Suspended => "suspended",
        }
    }

    pub const fn is_live(self) -> bool {
        matches!(self, Self::Running | Self::Paused)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

impl std::fmt::Display for VmLifecycleState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Render lifecycle states as the quoted list of an SQL `IN (...)` clause, so
/// runtime queries spell state names through the enum rather than by hand.
fn sql_state_list(states: impl IntoIterator<Item = VmLifecycleState>) -> String {
    states
        .into_iter()
        .map(|state| format!("'{state}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown VM lifecycle state '{0}'")]
pub struct InvalidVmLifecycleState(String);

impl std::str::FromStr for VmLifecycleState {
    type Err = InvalidVmLifecycleState;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "creating" => Ok(Self::Creating),
            "running" => Ok(Self::Running),
            "paused" => Ok(Self::Paused),
            "stopped" => Ok(Self::Stopped),
            "failed" => Ok(Self::Failed),
            "suspending" => Ok(Self::Suspending),
            "suspended" => Ok(Self::Suspended),
            other => Err(InvalidVmLifecycleState(other.to_string())),
        }
    }
}

impl PartialEq<str> for VmLifecycleState {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for VmLifecycleState {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl rusqlite::types::ToSql for VmLifecycleState {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(self.as_str().into())
    }
}

impl rusqlite::types::FromSql for VmLifecycleState {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let text = value.as_str()?;
        text.parse().map_err(|error: InvalidVmLifecycleState| {
            rusqlite::types::FromSqlError::Other(Box::new(error))
        })
    }
}

/// Persistent VM record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmRecord {
    pub id: Uuid,
    pub name: String,
    pub state: VmLifecycleState,
    pub pid: Option<u32>,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub vsock_cid: u32,
    pub tap_device: Option<String>,
    pub host_ip: Option<String>,
    pub guest_ip: Option<String>,
    pub kernel_path: String,
    pub rootfs_path: String,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
    pub userdata: Option<String>,
    pub userdata_status: Option<UserdataStatus>,
    /// JSON-serialized environment variables for userdata script.
    pub userdata_env: Option<String>,
    /// UUID of the owning service, or None for a standalone VM.
    pub service_id: Option<Uuid>,
    /// Stable instance ordinal within the owning service (0..desired-1).
    pub service_ordinal: Option<u32>,
    /// VMM backend that owns this VM.
    pub vmm: BackendKind,
    /// Guest boot mechanism, independent of backend-specific firmware paths.
    pub boot_mode: BootKind,
    /// Whether a virtio memory balloon device was installed at boot.
    pub balloon: bool,
    /// Name of the persistent volume attached to this VM, or None.
    pub volume: Option<String>,
    /// Host networking topology assigned to this VM.
    pub network: NetworkMode,
    /// JSON-serialized concrete outbound rules enforced by the host. `None`
    /// means no per-VM policy was requested.
    pub egress_policy: Option<String>,
    /// Last control-plane interaction, debounced observability mirror of the
    /// in-memory activity signal used by the idle policy.
    pub last_activity_at: jiff::Timestamp,
    /// When the VM entered `suspended` (drives the reap timer). None = never
    /// suspended or suspended without stamping; treated as not-reapable.
    pub suspended_at: Option<jiff::Timestamp>,
    /// Idle policy: seconds of idle before suspend. None = policy disabled.
    pub idle_timeout_secs: Option<u64>,
    /// Idle policy: seconds suspended before reap. None/0 = never reap.
    pub suspend_ttl_secs: Option<u64>,
    /// Idle policy: whether the VM auto-resumes on activity/connect (default true).
    pub auto_resume: bool,
    /// Source VM this VM was forked from, or None. Fences reap of fork sources.
    pub forked_from: Option<Uuid>,
}

/// Durable hard-lifetime policy for an ephemeral VM.
///
/// Unlike the idle policy, expiration is independent of guest activity and VM
/// state. It is intended for externally orchestrated one-shot workloads where
/// the caller may disappear before it can issue the matching destroy request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExpirationRecord {
    pub vm_id: Uuid,
    pub owner: Option<String>,
    pub expires_at: jiff::Timestamp,
}

/// Persistent port forward record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortForwardRecord {
    pub id: i64,
    pub vm_id: Uuid,
    pub host_port: u16,
    pub guest_port: u16,
    pub protocol: String,
    /// Host bind address for the userspace proxy (macOS). `None` means the
    /// platform default (127.0.0.1 on macOS; all-interfaces on Linux nftables).
    pub bind_addr: Option<String>,
    pub created_at: jiff::Timestamp,
}

/// Fleet size as counted in the store, without loading any record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmCounts {
    /// Every VM record, whatever its state.
    pub total: u64,
    /// Records in the `running` state.
    pub running: u64,
}

/// The live generation and its configured memory, without guest data.
#[derive(Debug)]
pub struct LiveVmMemory {
    pub id: Uuid,
    pub pid: Option<u32>,
    pub mem_size_mib: u32,
}

/// Aggregated VM state and per-service instance counts computed in SQL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmFleetStats {
    pub total: u64,
    pub running: u64,
    pub stopped: u64,
    pub failed: u64,
    pub suspended: u64,
    pub service_total: HashMap<Uuid, u64>,
    pub service_running: HashMap<Uuid, u64>,
}

/// Durable ownership of host resources allocated before a VM record can
/// take ownership. A lease survives daemon restart until creation commits or
/// cleanup releases it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResourceLease {
    pub id: Uuid,
    pub vm_name: String,
    pub vsock_cid: u32,
    pub tap_device: Option<String>,
    pub guest_ip: Option<String>,
    pub created_at: jiff::Timestamp,
    pub vm_id: Option<Uuid>,
    pub backend_entered: bool,
    pub vm_destroyed: bool,
    pub allocation_aborted: bool,
}

/// Persistent host group record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostGroupRecord {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

/// Persistent service record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub id: Uuid,
    pub name: String,
    pub host_group_id: Option<Uuid>,
    pub desired_instances: u32,
    pub image: Option<String>,
    /// Concrete kernel path, resolved at create time (empty until set).
    pub kernel_path: String,
    /// Concrete rootfs path; authoritative boot source (empty until set).
    pub rootfs_path: String,
    pub initrd_path: Option<String>,
    pub vcpu_count: Option<u32>,
    pub mem_size_mib: Option<u32>,
    pub userdata: Option<String>,
    /// JSON-encoded Vec<(String,String)>.
    pub userdata_env: Option<String>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
    /// Cloud image name for UEFI-booted services (mutually exclusive with
    /// rootfs+kernel direct-boot). None for direct-kernel services.
    pub cloud_image: Option<String>,
    /// Disk size in bytes for cloud-image services. None uses the image default.
    pub disk_size: Option<u64>,
    /// Whether replacement instances for this service include a virtio balloon.
    pub balloon: bool,
    /// Name of the persistent volume attached to instances of this service, or None.
    pub volume: Option<String>,
}

/// Side-effect-free guest command that exits successfully when a workload is ready.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PoolReadiness {
    pub argv: Vec<String>,
    pub timeout_secs: u32,
}

impl PoolReadiness {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.argv.first().is_none_or(|s| s.trim().is_empty())
            || self.argv.iter().any(|s| s.contains('\0'))
            || self.argv.len() > 128
            || self.argv.iter().map(String::len).sum::<usize>() > 8192
        {
            return Err("readiness requires a guest command (up to 128 arguments and 8192 bytes)");
        }
        if !(1..=300).contains(&self.timeout_secs) {
            return Err("readiness timeout must be between 1 and 300 seconds");
        }
        Ok(())
    }
}

/// Persistent hot-pool record. A pool is a pre-warmed, suspended template VM
/// that `run`/`job` fork fresh, isolated VMs from in sub-second instead of cold
/// booting. Direct-kernel / Firecracker only (fork is Firecracker-only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolRecord {
    pub id: Uuid,
    pub name: String,
    /// The suspended template VM that members are forked from.
    pub template_vm_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<PoolReadiness>,
    /// Concrete rootfs path the template booted from (the base image).
    pub rootfs_path: String,
    /// Concrete kernel path the template booted from.
    pub kernel_path: String,
    pub initrd_path: Option<String>,
    pub vcpu_count: Option<u32>,
    pub mem_size_mib: Option<u32>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

/// Persistent snapshot record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub id: Uuid,
    pub name: String,
    pub source_vm_name: String,
    pub file_path: String,
    pub created_at: jiff::Timestamp,
}

/// Persistent image catalog record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageRecord {
    pub id: Uuid,
    pub name: String,
    pub source_path: String,
    pub file_path: String,
    pub format: String,
    /// Artifact shape and corresponding guest boot path.
    pub kind: ImageKind,
    /// Kernel `init=` to boot this image with. Set by `import-oci` to the guest
    /// agent (agent-supervisor mode); `None` uses the default boot path.
    pub boot_init: Option<String>,
    /// SHA-256 of the complete catalog artifact bytes. Legacy records created
    /// before content digests were tracked may leave this unset.
    pub content_digest: Option<String>,
    /// Catalog image from which a committed VM was cloned. Imported base
    /// images and legacy records leave this unset.
    pub parent_image: Option<String>,
    pub size_bytes: u64,
    pub created_at: jiff::Timestamp,
}

/// Persistent secret record (ciphertext only; plaintext never stored).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRecord {
    pub id: Uuid,
    pub name: String,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

/// Persistent volume catalog record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeRecord {
    pub id: Uuid,
    pub name: String,
    pub file_path: String,
    pub size_bytes: u64,
    pub created_at: jiff::Timestamp,
}

/// SQLite-backed state store. Thread-safe via an internal connection pool: a
/// file-backed store uses several connections so concurrent requests are not
/// serialized through one lock (WAL gives concurrent readers + a single writer),
/// while an in-memory store uses a single connection so its ephemeral database
/// persists across checkouts.
pub struct StateStore {
    vm_limit: Option<usize>,
    pool: r2d2::Pool<connection::StateManager>,
}

/// Apply an idempotent `ALTER TABLE ... ADD COLUMN` migration.
///
/// SQLite reports "duplicate column name" when the column already exists (the
/// common case on an up-to-date database); that is the expected idempotent
/// no-op and is ignored. Any other error (I/O, read-only filesystem,
/// corruption) is propagated so a genuine migration failure surfaces at startup
/// instead of resurfacing later as a cryptic "no such column" on the first query.
fn add_column(conn: &Connection, sql: &str) -> rusqlite::Result<()> {
    match conn.execute(sql, []) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(_, Some(msg)))
            if msg.contains("duplicate column name") =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Baseline schema version established by the idempotent `CREATE TABLE` /
/// `ADD COLUMN` block in [`StateStore::migrate`]. Every database - fresh, or one
/// created before versioning existed (`user_version` 0) - reaches this version.
///
/// From here on, every schema change is a numbered entry in [`MIGRATIONS`] and
/// is recorded in `PRAGMA user_version`, so the version fully describes the
/// schema. Do NOT extend the idempotent baseline block for new schema - add a
/// migration instead. (The block stays only to bootstrap any database to the
/// baseline, including ones that predate this system.)
const BASELINE_SCHEMA_VERSION: u32 = 1;

/// Ordered, one-shot migrations applied after the baseline, each bringing the
/// database TO its version number. Unlike the idempotent baseline these may be
/// non-additive (column rename/drop, type change, data backfill) and each runs
/// exactly once, in its own transaction, when `user_version` is below its
/// number. Append-only: never edit, reorder, or renumber a migration that has
/// shipped; keep the numbers strictly ascending and greater than the baseline.
const MIGRATIONS: &[(u32, &str)] = &[
    (
        2,
        "CREATE TABLE host_resource_leases (
            id TEXT PRIMARY KEY,
            vm_name TEXT NOT NULL UNIQUE,
            vsock_cid INTEGER NOT NULL UNIQUE,
            tap_device TEXT,
            guest_ip TEXT,
            created_at TEXT NOT NULL
        );",
    ),
    (
        3,
        "UPDATE vms
             SET volume = NULL
             WHERE volume IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM volumes WHERE name = vms.volume);

         UPDATE vms
             SET volume = NULL
             WHERE volume IS NOT NULL
               AND EXISTS (
                   SELECT 1 FROM vms AS keeper
                   WHERE keeper.volume = vms.volume
                     AND (keeper.created_at < vms.created_at
                          OR (keeper.created_at = vms.created_at AND keeper.id < vms.id))
               );

         CREATE UNIQUE INDEX idx_vms_volume
             ON vms(volume) WHERE volume IS NOT NULL;

         CREATE TRIGGER vms_volume_must_exist_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.volume IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM volumes WHERE name = NEW.volume)
         BEGIN
             SELECT RAISE(ABORT, 'attached volume does not exist');
         END;

         CREATE TRIGGER vms_volume_must_exist_on_update
         BEFORE UPDATE OF volume ON vms
         WHEN NEW.volume IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM volumes WHERE name = NEW.volume)
         BEGIN
             SELECT RAISE(ABORT, 'attached volume does not exist');
         END;

         CREATE TRIGGER attached_volume_cannot_be_deleted
         BEFORE DELETE ON volumes
         WHEN EXISTS (SELECT 1 FROM vms WHERE volume = OLD.name)
         BEGIN
             SELECT RAISE(ABORT, 'volume is attached');
         END;",
    ),
    (
        4,
        "DELETE FROM pools
             WHERE NOT EXISTS (
                 SELECT 1 FROM vms
                 WHERE vms.id = pools.template_vm_id
                   AND vms.state = 'suspended'
             );

         DELETE FROM pools
             WHERE EXISTS (
                 SELECT 1 FROM pools AS keeper
                 WHERE keeper.template_vm_id = pools.template_vm_id
                   AND (keeper.created_at < pools.created_at
                        OR (keeper.created_at = pools.created_at AND keeper.id < pools.id))
             );

         CREATE UNIQUE INDEX idx_pools_template_vm_id ON pools(template_vm_id);

         CREATE TRIGGER pool_template_must_be_suspended_on_insert
         BEFORE INSERT ON pools
         WHEN NOT EXISTS (
             SELECT 1 FROM vms
             WHERE vms.id = NEW.template_vm_id AND vms.state = 'suspended'
         )
         BEGIN
             SELECT RAISE(ABORT, 'pool template is unavailable or not suspended');
         END;

         CREATE TRIGGER pool_template_must_be_suspended_on_update
         BEFORE UPDATE OF template_vm_id ON pools
         WHEN NOT EXISTS (
             SELECT 1 FROM vms
             WHERE vms.id = NEW.template_vm_id AND vms.state = 'suspended'
         )
         BEGIN
             SELECT RAISE(ABORT, 'pool template is unavailable or not suspended');
         END;

         CREATE TRIGGER pool_template_state_is_immutable
         BEFORE UPDATE OF state ON vms
         WHEN NEW.state <> 'suspended'
              AND EXISTS (SELECT 1 FROM pools WHERE template_vm_id = OLD.id)
         BEGIN
             SELECT RAISE(ABORT, 'pool template state is immutable');
         END;

         CREATE TRIGGER pool_template_cannot_be_deleted
         BEFORE DELETE ON vms
         WHEN EXISTS (SELECT 1 FROM pools WHERE template_vm_id = OLD.id)
         BEGIN
             SELECT RAISE(ABORT, 'pool template cannot be deleted');
         END;",
    ),
    (
        5,
        "CREATE TRIGGER vm_state_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.state NOT IN (
             'creating', 'running', 'paused', 'stopped', 'failed',
             'suspending', 'suspended'
         )
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM lifecycle state');
         END;

         CREATE TRIGGER vm_state_must_be_known_on_update
         BEFORE UPDATE OF state ON vms
         WHEN NEW.state NOT IN (
             'creating', 'running', 'paused', 'stopped', 'failed',
             'suspending', 'suspended'
         )
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM lifecycle state');
         END;",
    ),
    (
        6,
        "CREATE TRIGGER vm_backend_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.vmm NOT IN ('firecracker', 'qemu', 'apple_vz')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM backend kind');
         END;

         CREATE TRIGGER vm_backend_must_be_known_on_update
         BEFORE UPDATE OF vmm ON vms
         WHEN NEW.vmm NOT IN ('firecracker', 'qemu', 'apple_vz')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM backend kind');
         END;",
    ),
    (
        7,
        "CREATE TRIGGER vm_network_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.network NOT IN ('nat', 'bridged', 'none')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM network mode');
         END;

         CREATE TRIGGER vm_network_must_be_known_on_update
         BEFORE UPDATE OF network ON vms
         WHEN NEW.network NOT IN ('nat', 'bridged', 'none')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM network mode');
         END;",
    ),
    (
        8,
        "CREATE TRIGGER vm_boot_kind_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.boot_mode NOT IN ('direct', 'uefi', 'efi')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM boot kind');
         END;

         CREATE TRIGGER vm_boot_kind_must_be_known_on_update
         BEFORE UPDATE OF boot_mode ON vms
         WHEN NEW.boot_mode NOT IN ('direct', 'uefi', 'efi')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM boot kind');
         END;",
    ),
    (
        9,
        "CREATE TRIGGER image_kind_must_be_known_on_insert
         BEFORE INSERT ON images
         WHEN NEW.kind NOT IN ('rootfs', 'cloud-image')
         BEGIN
             SELECT RAISE(ABORT, 'unknown image kind');
         END;

         CREATE TRIGGER image_kind_must_be_known_on_update
         BEFORE UPDATE OF kind ON images
         WHEN NEW.kind NOT IN ('rootfs', 'cloud-image')
         BEGIN
             SELECT RAISE(ABORT, 'unknown image kind');
         END;",
    ),
    (
        10,
        "CREATE TRIGGER vm_userdata_status_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.userdata_status IS NOT NULL
              AND NEW.userdata_status NOT IN ('pending', 'running', 'completed', 'failed')
         BEGIN
             SELECT RAISE(ABORT, 'unknown userdata status');
         END;

         CREATE TRIGGER vm_userdata_status_must_be_known_on_update
         BEFORE UPDATE OF userdata_status ON vms
         WHEN NEW.userdata_status IS NOT NULL
              AND NEW.userdata_status NOT IN ('pending', 'running', 'completed', 'failed')
         BEGIN
             SELECT RAISE(ABORT, 'unknown userdata status');
         END;",
    ),
    (
        11,
        "CREATE TRIGGER vm_userdata_status_transition_must_be_valid
         BEFORE UPDATE OF userdata_status ON vms
         WHEN NEW.userdata_status IS NOT OLD.userdata_status
              AND (NEW.userdata_status IS NULL
                   OR NEW.userdata_status IN ('pending', 'running', 'completed', 'failed'))
              AND (OLD.userdata_status IS NULL
                   OR OLD.userdata_status IN ('pending', 'running', 'completed', 'failed'))
              AND NOT (
                  (OLD.userdata_status = 'pending' AND NEW.userdata_status = 'running')
                  OR (OLD.userdata_status = 'running'
                      AND NEW.userdata_status IN ('pending', 'completed', 'failed'))
              )
         BEGIN
             SELECT RAISE(ABORT, 'invalid userdata status transition');
         END;",
    ),
    (
        12,
        "DROP TRIGGER vm_userdata_status_must_be_known_on_insert;
         DROP TRIGGER vm_userdata_status_must_be_known_on_update;
         DROP TRIGGER vm_userdata_status_transition_must_be_valid;

         CREATE TRIGGER vm_userdata_status_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.userdata_status IS NOT NULL
              AND NEW.userdata_status NOT IN
                  ('pending', 'running', 'completed', 'failed', 'interrupted')
         BEGIN
             SELECT RAISE(ABORT, 'unknown userdata status');
         END;

         CREATE TRIGGER vm_userdata_status_must_be_known_on_update
         BEFORE UPDATE OF userdata_status ON vms
         WHEN NEW.userdata_status IS NOT NULL
              AND NEW.userdata_status NOT IN
                  ('pending', 'running', 'completed', 'failed', 'interrupted')
         BEGIN
             SELECT RAISE(ABORT, 'unknown userdata status');
         END;

         CREATE TRIGGER vm_userdata_status_transition_must_be_valid
         BEFORE UPDATE OF userdata_status ON vms
         WHEN NEW.userdata_status IS NOT OLD.userdata_status
              AND (NEW.userdata_status IS NULL
                   OR NEW.userdata_status IN
                       ('pending', 'running', 'completed', 'failed', 'interrupted'))
              AND (OLD.userdata_status IS NULL
                   OR OLD.userdata_status IN
                       ('pending', 'running', 'completed', 'failed', 'interrupted'))
              AND NOT (
                  (OLD.userdata_status = 'pending'
                   AND NEW.userdata_status IN ('running', 'interrupted'))
                  OR (OLD.userdata_status = 'running'
                      AND NEW.userdata_status IN
                          ('pending', 'completed', 'failed', 'interrupted'))
              )
         BEGIN
             SELECT RAISE(ABORT, 'invalid userdata status transition');
         END;",
    ),
    (
        13,
        "CREATE TABLE vm_expirations (
            vm_id TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE,
            owner TEXT,
            expires_at INTEGER NOT NULL
        );

        CREATE INDEX idx_vm_expirations_expires_at
            ON vm_expirations(expires_at);",
    ),
    (14, "ALTER TABLE vms ADD COLUMN egress_policy TEXT;"),
    (
        15,
        "DROP TRIGGER vm_boot_kind_must_be_known_on_insert;
         DROP TRIGGER vm_boot_kind_must_be_known_on_update;

         CREATE TRIGGER vm_boot_kind_must_be_known_on_insert
         BEFORE INSERT ON vms
         WHEN NEW.boot_mode NOT IN ('direct', 'uefi', 'efi', 'macos')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM boot kind');
         END;

         CREATE TRIGGER vm_boot_kind_must_be_known_on_update
         BEFORE UPDATE OF boot_mode ON vms
         WHEN NEW.boot_mode NOT IN ('direct', 'uefi', 'efi', 'macos')
         BEGIN
             SELECT RAISE(ABORT, 'unknown VM boot kind');
         END;",
    ),
    (16, jobs::SCHEMA),
    (17, jobs::ARTIFACT_SCHEMA),
    (18, jobs::OWNERSHIP_SCHEMA),
    (19, jobs::DESTRUCTION_SCHEMA),
    (20, jobs::ALLOCATION_ABORT_SCHEMA),
    (21, "ALTER TABLE host_resource_leases ADD COLUMN vm_id TEXT;
          ALTER TABLE host_resource_leases ADD COLUMN backend_entered INTEGER NOT NULL DEFAULT 1 CHECK(backend_entered IN (0,1));
          ALTER TABLE host_resource_leases ADD COLUMN vm_destroyed INTEGER NOT NULL DEFAULT 0 CHECK(vm_destroyed IN (0,1));
          CREATE TRIGGER creation_lease_identity_is_immutable
          BEFORE UPDATE OF vm_id,backend_entered,vm_destroyed,vm_name,vsock_cid,tap_device,guest_ip ON host_resource_leases
          WHEN (OLD.backend_entered=1 AND (NEW.vm_id IS NOT OLD.vm_id OR NEW.backend_entered<>1
            OR NEW.vm_name IS NOT OLD.vm_name OR NEW.vsock_cid IS NOT OLD.vsock_cid
            OR NEW.tap_device IS NOT OLD.tap_device OR NEW.guest_ip IS NOT OLD.guest_ip))
            OR (OLD.vm_destroyed=1 AND NEW.vm_destroyed<>1)
            OR (NEW.vm_destroyed=1 AND (NEW.backend_entered<>1 OR NEW.vm_id IS NULL))
          BEGIN SELECT RAISE(ABORT, 'invalid creation lease identity transition'); END;
          CREATE TRIGGER creation_lease_release_requires_proof
          BEFORE DELETE ON host_resource_leases
          WHEN OLD.backend_entered=1 AND OLD.vm_destroyed=0
            AND NOT EXISTS(SELECT 1 FROM vms WHERE id=OLD.vm_id AND name=OLD.vm_name AND vsock_cid=OLD.vsock_cid)
          BEGIN SELECT RAISE(ABORT, 'creation lease destruction is unconfirmed'); END;"),
    (22, "ALTER TABLE host_resource_leases ADD COLUMN allocation_aborted INTEGER NOT NULL DEFAULT 0 CHECK(allocation_aborted IN (0,1));
          CREATE TRIGGER creation_lease_planned_identity_is_immutable
          BEFORE UPDATE OF vm_id,backend_entered,allocation_aborted,vm_name,vsock_cid,tap_device,guest_ip ON host_resource_leases
          WHEN (OLD.vm_id IS NOT NULL AND NEW.vm_id IS NOT OLD.vm_id)
            OR (OLD.allocation_aborted=1 AND (NEW.allocation_aborted<>1 OR NEW.backend_entered<>0
                OR NEW.vm_name IS NOT OLD.vm_name OR NEW.vsock_cid IS NOT OLD.vsock_cid
                OR NEW.tap_device IS NOT OLD.tap_device OR NEW.guest_ip IS NOT OLD.guest_ip))
            OR (NEW.allocation_aborted=1 AND (NEW.backend_entered<>0 OR NEW.vm_id IS NULL))
          BEGIN SELECT RAISE(ABORT, 'invalid planned creation lease transition'); END;"),
    (23, boot_epoch::SCHEMA),
    (24, "ALTER TABLE pools ADD COLUMN readiness TEXT;"),
];

/// The newest schema version this build knows: the last migration's number.
/// A database stamped higher was written by a newer husker.
const SUPPORTED_SCHEMA_VERSION: u32 = MIGRATIONS[MIGRATIONS.len() - 1].0;

/// The schema version recorded in the database (`PRAGMA user_version`).
fn schema_version(conn: &Connection) -> rusqlite::Result<u32> {
    conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
        .map(|version| version as u32)
}

/// Refuse a database whose schema version is above `supported`.
///
/// A newer husker may have added columns, triggers, or tables this build
/// does not know, and both the idempotent baseline block and the numbered
/// migrations would edit such a database blindly. Checked before either runs,
/// so a rolled-back binary leaves the file exactly as the newer one wrote it.
fn refuse_newer_schema(conn: &Connection, supported: u32) -> Result<(), StateError> {
    let found = schema_version(conn)?;
    if found > supported {
        return Err(StateError::SchemaNewerThanBinary { found, supported });
    }
    Ok(())
}

/// The migration that rebuilt the boot-kind triggers to admit `macos`.
const BOOT_KIND_TRIGGER_MIGRATION: u32 = 15;

/// Restamp a database written by a pre-release execution-jobs build.
///
/// Those builds numbered the job migrations 15-21, while the released schema
/// gave 15 to the boot-kind trigger rebuild and moved the job migrations to
/// 16-22. Such a database carries the job tables but still has the boot-kind
/// trigger from migration 13, so its stamp is one lower than the schema it
/// holds and migration 15 was never applied. This applies migration 15 and
/// restamps the database one higher, in one transaction, after which the
/// ordinary migrations continue from the corrected version.
fn renumber_preview_job_schema(conn: &Connection) -> Result<(), StateError> {
    let version = schema_version(conn)?;
    if !(BOOT_KIND_TRIGGER_MIGRATION..SUPPORTED_SCHEMA_VERSION).contains(&version) {
        return Ok(());
    }
    let has_job_tables: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'execution_jobs')",
        [],
        |row| row.get(0),
    )?;
    let boot_trigger_admits_macos: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                       WHERE type = 'trigger'
                         AND name = 'vm_boot_kind_must_be_known_on_insert'
                         AND sql LIKE '%''macos''%')",
        [],
        |row| row.get(0),
    )?;
    if !has_job_tables || boot_trigger_admits_macos {
        return Ok(());
    }
    let (_, boot_kind_sql) = MIGRATIONS
        .iter()
        .find(|(number, _)| *number == BOOT_KIND_TRIGGER_MIGRATION)
        .expect("the boot-kind trigger migration is registered");
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(boot_kind_sql)?;
    tx.execute_batch(&format!("PRAGMA user_version = {};", version + 1))?;
    tx.commit()?;
    Ok(())
}

/// Bring a database's schema version up to date: stamp the baseline onto a
/// database that predates versioning, then apply every migration newer than the
/// recorded `user_version`, in order, each in its own transaction so a
/// mid-migration failure rolls back cleanly. Idempotent - re-running applies
/// nothing already recorded, so an already-applied migration is never re-run
/// (which for an additive one would fail with a duplicate column).
fn apply_migrations(
    conn: &Connection,
    baseline: u32,
    migrations: &[(u32, &str)],
) -> rusqlite::Result<()> {
    debug_assert!(
        migrations.windows(2).all(|w| w[0].0 < w[1].0)
            && migrations.first().is_none_or(|m| m.0 > baseline),
        "migrations must be strictly ascending and greater than the baseline"
    );

    let mut current = schema_version(conn)?;
    // A fresh or pre-versioning database (user_version 0) was just brought to
    // the baseline schema by migrate()'s idempotent block; record that so the
    // baseline is never re-bootstrapped as if it were a migration.
    if current < baseline {
        conn.execute_batch(&format!("PRAGMA user_version = {baseline};"))?;
        current = baseline;
    }
    for &(target, sql) in migrations {
        if target > current {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(sql)?;
            tx.execute_batch(&format!("PRAGMA user_version = {target};"))?;
            tx.commit()?;
            current = target;
        }
    }
    Ok(())
}

fn insert_vm_on(conn: &Connection, record: &VmRecord) -> Result<(), StateError> {
    if let Some(volume) = record.volume.as_deref() {
        let exists = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM volumes WHERE name = ?1)",
            params![volume],
            |row| row.get::<_, bool>(0),
        )?;
        if !exists {
            return Err(StateError::VolumeNotFoundByName(volume.to_string()));
        }
        if let Some(vm) = conn
            .query_row(
                "SELECT name FROM vms WHERE volume = ?1 LIMIT 1",
                params![volume],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Err(StateError::VolumeAttached {
                volume: volume.to_string(),
                vm,
            });
        }
    }

    let insert_result = conn.execute(
        "INSERT INTO vms (id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                          tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                          created_at, updated_at, userdata, userdata_status, userdata_env,
                          service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                          network, last_activity_at, suspended_at, idle_timeout_secs,
                          suspend_ttl_secs, auto_resume, forked_from, egress_policy)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31)",
        params![
            record.id.to_string(),
            record.name,
            record.state,
            record.pid,
            record.vcpu_count,
            record.mem_size_mib,
            record.vsock_cid,
            record.tap_device,
            record.host_ip,
            record.guest_ip,
            record.kernel_path,
            record.rootfs_path,
            format_timestamp(record.created_at),
            format_timestamp(record.updated_at),
            record.userdata,
            record.userdata_status.map(UserdataStatus::as_str),
            record.userdata_env,
            record.service_id.map(|id| id.to_string()),
            record.service_ordinal,
            record.vmm.as_str(),
            record.boot_mode.as_str(),
            record.balloon as i64,
            record.volume,
            record.network.as_str(),
            format_timestamp(record.last_activity_at),
            record.suspended_at.map(format_timestamp),
            record.idle_timeout_secs.map(|v| v as i64),
            record.suspend_ttl_secs.map(|v| v as i64),
            record.auto_resume as i64,
            record.forked_from.map(|u| u.to_string()),
            record.egress_policy,
        ],
    );
    if let Err(error) = insert_result {
        match &error {
            rusqlite::Error::SqliteFailure(err, Some(message))
                if err.code == rusqlite::ErrorCode::ConstraintViolation
                    && message.contains("vms.name") =>
            {
                return Err(StateError::VmAlreadyExists(record.name.clone()));
            }
            rusqlite::Error::SqliteFailure(err, Some(message))
                if err.code == rusqlite::ErrorCode::ConstraintViolation
                    && message.contains("vms.volume") =>
            {
                let volume = record.volume.clone().unwrap_or_default();
                let vm = conn.query_row(
                    "SELECT name FROM vms WHERE volume = ?1 LIMIT 1",
                    params![&volume],
                    |row| row.get::<_, String>(0),
                )?;
                return Err(StateError::VolumeAttached { volume, vm });
            }
            rusqlite::Error::SqliteFailure(err, Some(message))
                if err.code == rusqlite::ErrorCode::ConstraintViolation
                    && message.contains("attached volume does not exist") =>
            {
                return Err(StateError::VolumeNotFoundByName(
                    record.volume.clone().unwrap_or_default(),
                ));
            }
            _ => return Err(StateError::Database(error)),
        }
    }
    Ok(())
}

fn insert_vm_expiration_on(
    conn: &Connection,
    expiration: &VmExpirationRecord,
) -> Result<(), StateError> {
    conn.execute(
        "INSERT INTO vm_expirations (vm_id, owner, expires_at) VALUES (?1, ?2, ?3)",
        params![
            expiration.vm_id.to_string(),
            expiration.owner,
            expiration.expires_at.as_second(),
        ],
    )?;
    Ok(())
}

/// How long a connection waits for a busy database before giving up. Covers
/// both the write lock a statement waits for and the WAL switch at open.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Pause between attempts to switch a busy database to WAL at open.
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// Configures a file-backed connection; every pooled connection runs this.
///
/// WAL enables concurrent readers alongside a single writer, and the busy
/// timeout lets a writer wait for the write lock instead of failing under
/// contention. foreign_keys is enforced per-connection.
///
/// synchronous=NORMAL fsyncs the WAL at checkpoints instead of on every
/// commit. Every state call runs on a tokio worker, so a per-commit fsync
/// stalls the executor for the disk's flush latency. In WAL mode the database
/// stays consistent across any crash under NORMAL; only a power loss or kernel
/// panic can roll back the newest commits, which the daemon tolerates because
/// no VM survives the host and every VM row is reconciled at startup. Ownership
/// and job receipts, whose success a client acts on, borrow a FULL connection
/// with `lock_durable` instead, restoring NORMAL on return.
fn init_connection(conn: &mut Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(LOCK_WAIT)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA foreign_keys=ON;
         PRAGMA cache_size=-16000;
         PRAGMA temp_store=MEMORY;
         PRAGMA mmap_size=67108864;
         PRAGMA journal_size_limit=67108864;",
    )
}

/// Switches the database file to WAL on one connection before the pool opens
/// its own.
///
/// `PRAGMA journal_mode=WAL` is a write on a file that is not yet in WAL mode,
/// and SQLite refuses a read-to-write lock upgrade at once, without consulting
/// the busy handler, while another connection holds the write lock. The pool
/// opens its connections concurrently on worker threads, so on a fresh file
/// they would race each other for that switch and every loser would fail
/// with "database is locked" (logged by r2d2, then retried). Once the file is
/// in WAL mode the pragma is a read, so pooled connections never contend for
/// the write lock, neither with each other nor with a live writer.
///
/// A writer outside this process (a previous daemon still draining) can hold
/// the lock during the switch, so a busy error is retried for up to
/// `LOCK_WAIT` rather than failing the open.
fn prepare_database(path: &Path) -> Result<(), StateError> {
    let mut conn = Connection::open(path)?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match init_connection(&mut conn) {
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::DatabaseBusy && Instant::now() < deadline =>
            {
                std::thread::sleep(LOCK_RETRY_INTERVAL);
            }
            result => return Ok(result?),
        }
    }
}

impl StateStore {
    /// Open or create the state database (file-backed, pooled for concurrency).
    ///
    /// Blocks for up to `LOCK_WAIT` when another process holds the database's
    /// write lock while the file is switched to WAL.
    pub fn open(path: &Path) -> Result<Self, StateError> {
        prepare_database(path)?;
        let manager = SqliteConnectionManager::file(path).with_init(init_connection);
        let pool = r2d2::Pool::builder()
            .max_size(8)
            // SQLite connections are local and don't go stale like a network DB,
            // so skip the per-checkout test query.
            .test_on_check_out(false)
            .build(connection::StateManager(manager))?;
        let store = Self {
            pool,
            vm_limit: None,
        };
        store.migrate()?;
        store.observe_legacy_lease_boots()?;
        Ok(store)
    }

    /// Open an in-memory database (for testing).
    ///
    /// Uses a single-connection pool: an in-memory SQLite database lives only as
    /// long as its connection, so pooling multiple `:memory:` connections would
    /// each be a separate empty database. One connection keeps the store's data
    /// visible across every checkout, matching the previous single-`Connection`
    /// behavior.
    pub fn open_memory() -> Result<Self, StateError> {
        let manager = SqliteConnectionManager::memory()
            .with_init(|c| c.execute_batch("PRAGMA foreign_keys=ON;"));
        let pool = r2d2::Pool::builder()
            .max_size(1)
            .test_on_check_out(false)
            .build(connection::StateManager(manager))?;
        let store = Self {
            pool,
            vm_limit: None,
        };
        store.migrate()?;
        store.observe_legacy_lease_boots()?;
        Ok(store)
    }

    fn lock(&self) -> Result<PooledConn, StateError> {
        Ok(self.pool.get()?)
    }

    fn lock_durable(&self) -> Result<durable::DurableConn, StateError> {
        durable::DurableConn::new(self.lock()?)
    }

    fn migrate(&self) -> Result<(), StateError> {
        let conn = self.lock()?;
        refuse_newer_schema(&conn, SUPPORTED_SCHEMA_VERSION)?;
        renumber_preview_job_schema(&conn)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vms (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL DEFAULT 'creating',
                pid INTEGER,
                vcpu_count INTEGER NOT NULL,
                mem_size_mib INTEGER NOT NULL,
                vsock_cid INTEGER NOT NULL,
                tap_device TEXT,
                host_ip TEXT,
                guest_ip TEXT,
                kernel_path TEXT NOT NULL,
                rootfs_path TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                balloon INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS cid_allocator (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                next_cid INTEGER NOT NULL DEFAULT 3
            );

            INSERT OR IGNORE INTO cid_allocator (id, next_cid) VALUES (1, 3);

            CREATE TABLE IF NOT EXISTS freed_cids (
                cid INTEGER PRIMARY KEY
            );

            CREATE TABLE IF NOT EXISTS port_forwards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vm_id TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
                host_port INTEGER NOT NULL UNIQUE,
                guest_port INTEGER NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'tcp',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS host_groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                description TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS services (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                host_group_id TEXT REFERENCES host_groups(id) ON DELETE SET NULL,
                desired_instances INTEGER NOT NULL DEFAULT 1,
                image TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                cloud_image TEXT,
                disk_size INTEGER,
                balloon INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS pools (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                template_vm_id TEXT NOT NULL,
                rootfs_path TEXT NOT NULL,
                kernel_path TEXT NOT NULL,
                initrd_path TEXT,
                vcpu_count INTEGER,
                mem_size_mib INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                source_vm_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS images (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                source_path TEXT NOT NULL,
                file_path TEXT NOT NULL,
                format TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'rootfs',
                size_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                boot_init TEXT,
                content_digest TEXT,
                parent_image TEXT
            );

            CREATE TABLE IF NOT EXISTS secrets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                ciphertext BLOB NOT NULL,
                nonce BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS volumes (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                file_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );",
        )?;

        // Idempotent `ADD COLUMN` migrations. `add_column` treats the
        // "duplicate column name" error (column already present on an
        // up-to-date database) as a no-op and propagates any other error, so a
        // real failure surfaces here at startup rather than as a cryptic
        // "no such column" on the first query. Columns whose CREATE TABLE above
        // already defines them are re-listed here so older databases that
        // predate the column still get it; the duplicate-name no-op covers the
        // fresh-database case.
        const ADD_COLUMNS: &[&str] = &[
            // userdata execution columns
            "ALTER TABLE vms ADD COLUMN userdata TEXT",
            "ALTER TABLE vms ADD COLUMN userdata_status TEXT",
            "ALTER TABLE vms ADD COLUMN userdata_env TEXT",
            // owning-service tag
            "ALTER TABLE vms ADD COLUMN service_id TEXT",
            "ALTER TABLE vms ADD COLUMN service_ordinal INTEGER",
            // VMM backend that created the VM
            "ALTER TABLE vms ADD COLUMN vmm TEXT NOT NULL DEFAULT 'firecracker'",
            // boot mode; NOT NULL DEFAULT back-fills legacy rows
            "ALTER TABLE vms ADD COLUMN boot_mode TEXT NOT NULL DEFAULT 'direct'",
            // image catalog: kind + agent-supervisor boot init=
            "ALTER TABLE images ADD COLUMN kind TEXT NOT NULL DEFAULT 'rootfs'",
            "ALTER TABLE images ADD COLUMN boot_init TEXT",
            "ALTER TABLE images ADD COLUMN content_digest TEXT",
            "ALTER TABLE images ADD COLUMN parent_image TEXT",
            // service VM template columns; NOT NULL DEFAULT '' for populated tables
            "ALTER TABLE services ADD COLUMN kernel_path TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE services ADD COLUMN rootfs_path TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE services ADD COLUMN initrd_path TEXT",
            "ALTER TABLE services ADD COLUMN vcpu_count INTEGER",
            "ALTER TABLE services ADD COLUMN mem_size_mib INTEGER",
            "ALTER TABLE services ADD COLUMN userdata TEXT",
            "ALTER TABLE services ADD COLUMN userdata_env TEXT",
            // cloud-image service columns
            "ALTER TABLE services ADD COLUMN cloud_image TEXT",
            "ALTER TABLE services ADD COLUMN disk_size INTEGER",
            "ALTER TABLE services ADD COLUMN balloon INTEGER NOT NULL DEFAULT 0",
            // balloon flag for VMs; DEFAULT 0 reads legacy rows as false
            "ALTER TABLE vms ADD COLUMN balloon INTEGER NOT NULL DEFAULT 0",
            // persistent volume attachment (NULL = none)
            "ALTER TABLE vms ADD COLUMN volume TEXT",
            "ALTER TABLE services ADD COLUMN volume TEXT",
            // network mode; NOT NULL DEFAULT back-fills legacy rows
            "ALTER TABLE vms ADD COLUMN network TEXT NOT NULL DEFAULT 'nat'",
            // userspace-proxy bind address for port forwards
            "ALTER TABLE port_forwards ADD COLUMN bind_addr TEXT",
            // idle policy columns (all nullable; auto_resume back-fills to 1 = enabled)
            "ALTER TABLE vms ADD COLUMN last_activity_at TEXT",
            "ALTER TABLE vms ADD COLUMN suspended_at TEXT",
            "ALTER TABLE vms ADD COLUMN idle_timeout_secs INTEGER",
            "ALTER TABLE vms ADD COLUMN suspend_ttl_secs INTEGER",
            "ALTER TABLE vms ADD COLUMN auto_resume INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE vms ADD COLUMN forked_from TEXT",
        ];
        for sql in ADD_COLUMNS {
            add_column(&conn, sql)?;
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vms_forked_from ON vms(forked_from)",
            [],
        )?;
        // Per-VM port-forward lookups/deletes (`list_port_forwards_for_vm`,
        // `DELETE ... WHERE vm_id = ?`) and per-service VM enumeration
        // (`list_vms_for_service`) run in hot loops (destroy, idle-policy tick,
        // reconciler); index their filter columns so they don't full-scan as the
        // fleet grows.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_port_forwards_vm_id ON port_forwards(vm_id)",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vms_service_id ON vms(service_id)",
            [],
        )?;
        conn.execute("CREATE INDEX IF NOT EXISTS idx_vms_state ON vms(state)", [])?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vms_created_at ON vms(created_at)",
            [],
        )?;

        // The idempotent block above has brought the schema to the baseline;
        // stamp the version and apply any newer numbered migrations.
        apply_migrations(&conn, BASELINE_SCHEMA_VERSION, MIGRATIONS)?;

        Ok(())
    }

    /// Insert a new VM record.
    ///
    /// Returns `StateError::VmAlreadyExists` if a VM with the same name exists.
    pub fn insert_vm(&self, record: &VmRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        insert_vm_on(&conn, record)
    }

    /// Atomically insert a VM and its optional hard-lifetime policy.
    pub fn insert_vm_with_expiration(
        &self,
        record: &VmRecord,
        expiration: Option<&VmExpirationRecord>,
    ) -> Result<(), StateError> {
        if expiration.is_some_and(|value| value.vm_id != record.id) {
            return Err(StateError::VmExpirationMismatch(record.id));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        insert_vm_on(&tx, record)?;
        if let Some(expiration) = expiration {
            insert_vm_expiration_on(&tx, expiration)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Return the hard-lifetime policy for a VM, if one was configured.
    pub fn get_vm_expiration(&self, vm_id: Uuid) -> Result<Option<VmExpirationRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT vm_id, owner, expires_at FROM vm_expirations WHERE vm_id = ?1",
        )?;
        stmt.query_row(params![vm_id.to_string()], row_to_vm_expiration_record)
            .optional()
            .map_err(StateError::Database)
    }

    /// Fetch hard-lifetime policies for a specific slice of VM IDs.
    pub fn get_vm_expirations_for_ids(
        &self,
        vm_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, VmExpirationRecord>, StateError> {
        if vm_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let conn = self.lock()?;
        // Fast O(1) B-tree peek: fleets without expirations skip per-ID lookups entirely.
        let has_any: bool = {
            let mut exists_stmt =
                conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM vm_expirations)")?;
            exists_stmt.query_row([], |row| row.get(0))?
        };
        if !has_any {
            return Ok(HashMap::new());
        }
        let mut stmt = conn.prepare_cached(
            "SELECT vm_id, owner, expires_at FROM vm_expirations WHERE vm_id = ?1",
        )?;
        let mut out = HashMap::new();
        for &id in vm_ids {
            if let Some(exp) = stmt
                .query_row(params![id.to_string()], row_to_vm_expiration_record)
                .optional()?
            {
                out.insert(exp.vm_id, exp);
            }
        }
        Ok(out)
    }

    /// List every configured hard-lifetime policy, ordered by deadline.
    pub fn list_vm_expirations(&self) -> Result<Vec<VmExpirationRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT vm_id, owner, expires_at FROM vm_expirations ORDER BY expires_at",
        )?;
        Ok(stmt
            .query_map([], row_to_vm_expiration_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// List VM generations whose hard lifetime has elapsed.
    pub fn list_expired_vm_ids(&self, now: jiff::Timestamp) -> Result<Vec<Uuid>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT vm_id FROM vm_expirations WHERE expires_at <= ?1 ORDER BY expires_at",
        )?;
        Ok(stmt
            .query_map(params![now.as_second()], |row| {
                let id = row.get_ref(0)?.as_str()?;
                parse_uuid(id)
            })?
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// Get a VM by its ID.
    pub fn get_vm(&self, id: Uuid) -> Result<VmRecord, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                    tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                    created_at, updated_at, userdata, userdata_status, userdata_env,
                    service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                    network, last_activity_at, suspended_at, idle_timeout_secs,
                    suspend_ttl_secs, auto_resume, forked_from, egress_policy
             FROM vms WHERE id = ?1",
        )?;
        stmt.query_row(params![id.to_string()], row_to_vm_record)
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => StateError::VmNotFound(id),
                other => StateError::Database(other),
            })
    }

    /// Get a VM by name.
    pub fn get_vm_by_name(&self, name: &str) -> Result<VmRecord, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                    tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                    created_at, updated_at, userdata, userdata_status, userdata_env,
                    service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                    network, last_activity_at, suspended_at, idle_timeout_secs,
                    suspend_ttl_secs, auto_resume, forked_from, egress_policy
             FROM vms WHERE name = ?1",
        )?;
        stmt.query_row(params![name], row_to_vm_record)
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    StateError::VmNotFoundByName(name.to_string())
                }
                other => StateError::Database(other),
            })
    }

    /// List all VMs.
    pub fn list_vms(&self) -> Result<Vec<VmRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                    tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                    created_at, updated_at, userdata, userdata_status, userdata_env,
                    service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                    network, last_activity_at, suspended_at, idle_timeout_secs,
                    suspend_ttl_secs, auto_resume, forked_from, egress_policy
             FROM vms ORDER BY created_at, rowid",
        )?;

        let records = stmt
            .query_map([], row_to_vm_record)?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(records)
    }

    /// List one page of VMs using SQL `LIMIT`/`OFFSET` and return `(items, total)`
    /// from the same connection, avoiding loading the full fleet into memory.
    pub fn list_vms_page(
        &self,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<(Vec<VmRecord>, usize), StateError> {
        let conn = self.lock()?;
        let total: i64 = {
            let mut count_stmt = conn.prepare_cached("SELECT COUNT(*) FROM vms")?;
            count_stmt.query_row([], |row| row.get(0))?
        };
        let total = usize::try_from(total).unwrap_or(0);
        if total == 0 || offset >= total || limit == Some(0) {
            return Ok((Vec::new(), total));
        }
        let sql_limit = match limit {
            Some(l) => i64::try_from(l).unwrap_or(i64::MAX),
            None => -1, // SQLite treats negative LIMIT as unbounded.
        };
        let sql_offset = i64::try_from(offset).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                    tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                    created_at, updated_at, userdata, userdata_status, userdata_env,
                    service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                    network, last_activity_at, suspended_at, idle_timeout_secs,
                    suspend_ttl_secs, auto_resume, forked_from, egress_policy
             FROM vms ORDER BY created_at, rowid LIMIT ?1 OFFSET ?2",
        )?;
        let records = stmt
            .query_map(params![sql_limit, sql_offset], row_to_vm_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((records, total))
    }

    /// Count the VMs and the running ones in one query, so a health probe
    /// stays cheap however large the fleet grows.
    pub fn count_vms(&self) -> Result<VmCounts, StateError> {
        let conn = self.lock()?;
        let count = |row: &rusqlite::Row<'_>, index: usize| {
            let raw: i64 = row.get(index)?;
            u64::try_from(raw).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, raw))
        };
        let mut stmt = conn
            .prepare_cached("SELECT COUNT(*), COUNT(CASE WHEN state = ?1 THEN 1 END) FROM vms")?;
        let (total, running) = stmt
            .query_row(params![VmLifecycleState::Running.as_str()], |row| {
                Ok((count(row, 0)?, count(row, 1)?))
            })?;
        Ok(VmCounts { total, running })
    }

    /// Release the database connection before reading any host counters.
    pub fn live_vm_memory(&self) -> Result<Vec<LiveVmMemory>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, pid, mem_size_mib FROM vms WHERE state IN (?1, ?2) ORDER BY id",
        )?;
        let rows = stmt.query_map(
            params![
                VmLifecycleState::Running.as_str(),
                VmLifecycleState::Paused.as_str()
            ],
            |row| {
                Ok(LiveVmMemory {
                    id: parse_uuid(row.get_ref(0)?.as_str()?)?,
                    pid: row.get(1)?,
                    mem_size_mib: row.get(2)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Aggregate VM counts by lifecycle state and by owning service directly in
    /// SQL, avoiding full-table VM row deserialization on `/v1/metrics` and
    /// N+1 queries on `/v1/services`.
    pub fn vm_fleet_stats(&self) -> Result<VmFleetStats, StateError> {
        let conn = self.lock()?;
        let mut stats = VmFleetStats::default();
        {
            let mut stmt = conn.prepare_cached("SELECT state, COUNT(*) FROM vms GROUP BY state")?;
            let rows = stmt.query_map([], |row| {
                let state = row.get_ref(0)?.as_str()?.to_owned();
                let count: i64 = row.get(1)?;
                Ok((state, u64::try_from(count).unwrap_or(0)))
            })?;
            for row in rows {
                let (state, count) = row?;
                stats.total += count;
                match state.as_str() {
                    "running" => stats.running += count,
                    "stopped" => stats.stopped += count,
                    "failed" => stats.failed += count,
                    "suspended" => stats.suspended += count,
                    _ => {}
                }
            }
        }
        {
            let mut stmt = conn.prepare_cached(
                "SELECT service_id, COUNT(*), COUNT(CASE WHEN state = ?1 THEN 1 END)
                 FROM vms WHERE service_id IS NOT NULL GROUP BY service_id",
            )?;
            let rows = stmt.query_map(params![VmLifecycleState::Running.as_str()], |row| {
                let id_str = row.get_ref(0)?.as_str()?;
                let id = parse_uuid(id_str)?;
                let total: i64 = row.get(1)?;
                let running: i64 = row.get(2)?;
                Ok((
                    id,
                    u64::try_from(total).unwrap_or(0),
                    u64::try_from(running).unwrap_or(0),
                ))
            })?;
            for row in rows {
                let (id, total, running) = row?;
                stats.service_total.insert(id, total);
                stats.service_running.insert(id, running);
            }
        }
        Ok(stats)
    }

    /// List all VMs owned by a given service, ordered by ordinal.
    pub fn list_vms_for_service(&self, service_id: Uuid) -> Result<Vec<VmRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                    tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                    created_at, updated_at, userdata, userdata_status, userdata_env,
                    service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                    network, last_activity_at, suspended_at, idle_timeout_secs,
                    suspend_ttl_secs, auto_resume, forked_from, egress_policy
             FROM vms WHERE service_id = ?1 ORDER BY service_ordinal",
        )?;
        let records = stmt
            .query_map(params![service_id.to_string()], row_to_vm_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Update a VM's state.
    pub fn update_vm_state(&self, id: Uuid, state: VmLifecycleState) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![
                state,
                format_timestamp(jiff::Timestamp::now()),
                id.to_string()
            ],
        )?;
        if updated == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Atomically update the lifecycle state and the VMM process that owns it.
    ///
    /// Snapshot suspend destroys the old process and restore starts a new one;
    /// persisting only the state would leave clients and crash recovery pointing
    /// at the pre-suspend PID.
    pub fn update_vm_runtime(
        &self,
        id: Uuid,
        state: VmLifecycleState,
        pid: Option<u32>,
    ) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms SET state = ?1, pid = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                state,
                pid,
                format_timestamp(jiff::Timestamp::now()),
                id.to_string()
            ],
        )?;
        if updated == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Retire a VM's live runtime identity when it reaches the stopped state.
    ///
    /// State, PID, and suspend ownership are one lifecycle invariant: a stopped
    /// VM has no VMM process and no resumable suspend slot. Keeping this update
    /// atomic prevents callers from persisting a terminal state that still
    /// points at an obsolete process or remains fenced as suspended.
    pub fn mark_vm_stopped(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms
             SET state = 'stopped', pid = NULL, suspended_at = NULL, updated_at = ?1
             WHERE id = ?2",
            params![format_timestamp(jiff::Timestamp::now()), id.to_string()],
        )?;
        if updated == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Retire a VM's runtime identity only if the row is still the one the
    /// caller read (same `updated_at`). Returns whether the row was changed.
    ///
    /// A liveness probe runs outside the name lock, so a lifecycle operation
    /// can publish a newer state (for example `suspended` with a checkpoint)
    /// between the read and this write; an unconditional stop would orphan it.
    pub fn mark_vm_stopped_if_unchanged(&self, seen: &VmRecord) -> Result<bool, StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms
             SET state = 'stopped', pid = NULL, suspended_at = NULL, updated_at = ?1
             WHERE id = ?2 AND updated_at = ?3",
            params![
                format_timestamp(jiff::Timestamp::now()),
                seen.id.to_string(),
                format_timestamp(seen.updated_at)
            ],
        )?;
        Ok(updated > 0)
    }

    /// Publish a completed suspend: state, no process, and the reap-timer
    /// anchor in one statement, so no crash leaves a suspended row whose TTL
    /// can never run.
    pub fn mark_vm_suspended(
        &self,
        id: Uuid,
        suspended_at: jiff::Timestamp,
    ) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms
             SET state = 'suspended', pid = NULL, suspended_at = ?1, updated_at = ?2
             WHERE id = ?3",
            params![
                format_timestamp(suspended_at),
                format_timestamp(jiff::Timestamp::now()),
                id.to_string()
            ],
        )?;
        if updated == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Clear a VM's host network fields (`tap_device`, `host_ip`, `guest_ip`)
    /// after its leaked resources have been reclaimed, keeping the (stopped)
    /// record. The record no longer references a freed TAP/IP, so a later
    /// same-name re-create replaces it without double-releasing.
    pub fn clear_vm_network_resources(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms SET tap_device = NULL, host_ip = NULL, guest_ip = NULL, updated_at = ?2 \
             WHERE id = ?1",
            params![id.to_string(), format_timestamp(jiff::Timestamp::now())],
        )?;
        if updated == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Update the debounced last-activity mirror.
    pub fn touch_last_activity(&self, id: Uuid, at: jiff::Timestamp) -> Result<(), StateError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE vms SET last_activity_at = ?1 WHERE id = ?2",
            params![format_timestamp(at), id.to_string()],
        )?;
        if n == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Set or clear the reap timer anchor.
    pub fn set_suspended_at(
        &self,
        id: Uuid,
        at: Option<jiff::Timestamp>,
    ) -> Result<(), StateError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE vms SET suspended_at = ?1 WHERE id = ?2",
            params![at.map(format_timestamp), id.to_string()],
        )?;
        if n == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Set the idle policy fields.
    pub fn set_idle_policy(
        &self,
        id: Uuid,
        idle_timeout_secs: Option<u64>,
        suspend_ttl_secs: Option<u64>,
        auto_resume: bool,
    ) -> Result<(), StateError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE vms SET idle_timeout_secs = ?1, suspend_ttl_secs = ?2, auto_resume = ?3 WHERE id = ?4",
            params![
                idle_timeout_secs.map(|v| v as i64),
                suspend_ttl_secs.map(|v| v as i64),
                auto_resume as i64,
                id.to_string()
            ],
        )?;
        if n == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Count children forked from `source_id` that are in a non-terminal state.
    pub fn count_live_forks_of(&self, source_id: Uuid) -> Result<usize, StateError> {
        let conn = self.lock()?;
        let non_terminal = VmLifecycleState::ALL
            .into_iter()
            .filter(|s| !s.is_terminal());
        let n: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM vms WHERE forked_from = ?1 AND state IN ({})",
                sql_state_list(non_terminal),
            ),
            params![source_id.to_string()],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Persist the DHCP-assigned guest IP for a VM.
    ///
    /// Used by the lazy guest-IP discovery path for cloud (EFI-boot) VMs whose
    /// IP is not known at creation time.
    pub fn update_vm_guest_ip(&self, id: Uuid, ip: &str) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms SET guest_ip = ?1, updated_at = ?2 WHERE id = ?3",
            params![ip, format_timestamp(jiff::Timestamp::now()), id.to_string()],
        )?;
        if updated == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Delete a VM record.
    pub fn delete_vm(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM vms WHERE id = ?1", params![id.to_string()])?;
        if deleted == 0 {
            return Err(StateError::VmNotFound(id));
        }
        Ok(())
    }

    /// Atomically delete a VM and return its CID to the allocator. Until the
    /// deletion commits, the VM record remains the durable CID owner.
    pub fn retire_vm(&self, id: Uuid) -> Result<(), StateError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(pool) = tx
            .query_row(
                "SELECT name FROM pools WHERE template_vm_id = ?1 LIMIT 1",
                params![id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Err(StateError::PoolTemplateOwned { template: id, pool });
        }
        let cid = tx
            .query_row(
                "SELECT vsock_cid FROM vms WHERE id = ?1",
                params![id.to_string()],
                |row| row.get::<_, u32>(0),
            )
            .optional()?
            .ok_or(StateError::VmNotFound(id))?;
        tx.execute(
            "INSERT OR IGNORE INTO freed_cids (cid) VALUES (?1)",
            params![cid],
        )?;
        tx.execute("DELETE FROM vms WHERE id = ?1", params![id.to_string()])?;
        tx.commit()?;
        debug!(%id, cid, "retired VM and released CID");
        Ok(())
    }

    // ── Host Groups ───────────────────────────────────────────────────

    /// Insert a new host group record.
    pub fn insert_host_group(&self, record: &HostGroupRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO host_groups (id, name, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.id.to_string(),
                record.name,
                record.description,
                format_timestamp(record.created_at),
                format_timestamp(record.updated_at),
            ],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::HostGroupAlreadyExists(record.name.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Get a host group by ID.
    pub fn get_host_group(&self, id: Uuid) -> Result<HostGroupRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, description, created_at, updated_at
             FROM host_groups WHERE id = ?1",
            params![id.to_string()],
            row_to_host_group_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::HostGroupNotFound(id),
            other => StateError::Database(other),
        })
    }

    /// Get a host group by name.
    pub fn get_host_group_by_name(&self, name: &str) -> Result<HostGroupRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, description, created_at, updated_at
             FROM host_groups WHERE name = ?1",
            params![name],
            row_to_host_group_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => {
                StateError::HostGroupNotFoundByName(name.to_string())
            }
            other => StateError::Database(other),
        })
    }

    /// List all host groups.
    pub fn list_host_groups(&self) -> Result<Vec<HostGroupRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, description, created_at, updated_at
             FROM host_groups ORDER BY created_at",
        )?;

        let records = stmt
            .query_map([], row_to_host_group_record)?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(records)
    }

    /// Delete a host group record.
    pub fn delete_host_group(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM host_groups WHERE id = ?1",
            params![id.to_string()],
        )?;
        if deleted == 0 {
            return Err(StateError::HostGroupNotFound(id));
        }
        Ok(())
    }

    // ── Services ──────────────────────────────────────────────────────

    /// Insert a new service record.
    pub fn insert_service(&self, record: &ServiceRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        let disk_size_i64 = record
            .disk_size
            .map(i64::try_from)
            .transpose()
            .map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Integer,
                    "disk_size exceeds SQLite INTEGER range".into(),
                )
            })?;
        conn.execute(
            "INSERT INTO services (id, name, host_group_id, desired_instances, image,
                                   kernel_path, rootfs_path, initrd_path, vcpu_count,
                                   mem_size_mib, userdata, userdata_env, created_at, updated_at,
                                   cloud_image, disk_size, balloon, volume)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                record.id.to_string(),
                record.name,
                record.host_group_id.map(|id| id.to_string()),
                record.desired_instances,
                record.image,
                record.kernel_path,
                record.rootfs_path,
                record.initrd_path,
                record.vcpu_count,
                record.mem_size_mib,
                record.userdata,
                record.userdata_env,
                format_timestamp(record.created_at),
                format_timestamp(record.updated_at),
                record.cloud_image,
                disk_size_i64,
                record.balloon as i64,
                record.volume,
            ],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::ServiceAlreadyExists(record.name.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Get a service by ID.
    pub fn get_service(&self, id: Uuid) -> Result<ServiceRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, host_group_id, desired_instances, image, kernel_path, rootfs_path,
                    initrd_path, vcpu_count, mem_size_mib, userdata, userdata_env,
                    created_at, updated_at, cloud_image, disk_size, balloon, volume
             FROM services WHERE id = ?1",
            params![id.to_string()],
            row_to_service_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::ServiceNotFound(id),
            other => StateError::Database(other),
        })
    }

    /// Get a service by name.
    pub fn get_service_by_name(&self, name: &str) -> Result<ServiceRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, host_group_id, desired_instances, image, kernel_path, rootfs_path,
                    initrd_path, vcpu_count, mem_size_mib, userdata, userdata_env,
                    created_at, updated_at, cloud_image, disk_size, balloon, volume
             FROM services WHERE name = ?1",
            params![name],
            row_to_service_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::ServiceNotFoundByName(name.into()),
            other => StateError::Database(other),
        })
    }

    /// List all services.
    pub fn list_services(&self) -> Result<Vec<ServiceRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, host_group_id, desired_instances, image, kernel_path, rootfs_path,
                    initrd_path, vcpu_count, mem_size_mib, userdata, userdata_env,
                    created_at, updated_at, cloud_image, disk_size, balloon, volume
             FROM services ORDER BY created_at",
        )?;

        let records = stmt
            .query_map([], row_to_service_record)?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(records)
    }

    /// Update desired instance count for a service.
    pub fn update_service_desired_instances(
        &self,
        id: Uuid,
        desired_instances: u32,
    ) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE services
             SET desired_instances = ?2, updated_at = ?3
             WHERE id = ?1",
            params![
                id.to_string(),
                desired_instances,
                format_timestamp(jiff::Timestamp::now())
            ],
        )?;
        if updated == 0 {
            return Err(StateError::ServiceNotFound(id));
        }
        Ok(())
    }

    /// Delete a service record.
    pub fn delete_service(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM services WHERE id = ?1",
            params![id.to_string()],
        )?;
        if deleted == 0 {
            return Err(StateError::ServiceNotFound(id));
        }
        Ok(())
    }

    // ── Pools ─────────────────────────────────────────────────────────

    /// Insert a new pool record.
    pub fn insert_pool(&self, record: &PoolRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        let name_exists = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pools WHERE name = ?1)",
            params![&record.name],
            |row| row.get::<_, bool>(0),
        )?;
        if name_exists {
            return Err(StateError::PoolAlreadyExists(record.name.clone()));
        }
        let template_state = conn
            .query_row(
                "SELECT state FROM vms WHERE id = ?1",
                params![record.template_vm_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if template_state.as_deref() != Some("suspended") {
            return Err(StateError::PoolTemplateUnavailable {
                pool: record.name.clone(),
                template: record.template_vm_id,
            });
        }
        if let Some(pool) = conn
            .query_row(
                "SELECT name FROM pools WHERE template_vm_id = ?1 LIMIT 1",
                params![record.template_vm_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Err(StateError::PoolTemplateOwned {
                template: record.template_vm_id,
                pool,
            });
        }
        let insert_result = conn.execute(
            "INSERT INTO pools (id, name, template_vm_id, rootfs_path, kernel_path,
                                initrd_path, vcpu_count, mem_size_mib, created_at, updated_at, readiness)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.id.to_string(),
                record.name,
                record.template_vm_id.to_string(),
                record.rootfs_path,
                record.kernel_path,
                record.initrd_path,
                record.vcpu_count,
                record.mem_size_mib,
                format_timestamp(record.created_at),
                format_timestamp(record.updated_at),
                record.readiness.as_ref().map(serde_json::to_string).transpose()
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
            ],
        );
        if let Err(error) = insert_result {
            match &error {
                rusqlite::Error::SqliteFailure(err, Some(message))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation
                        && message.contains("pools.name") =>
                {
                    return Err(StateError::PoolAlreadyExists(record.name.clone()));
                }
                rusqlite::Error::SqliteFailure(err, Some(message))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation
                        && message.contains("pools.template_vm_id") =>
                {
                    let pool = conn.query_row(
                        "SELECT name FROM pools WHERE template_vm_id = ?1 LIMIT 1",
                        params![record.template_vm_id.to_string()],
                        |row| row.get::<_, String>(0),
                    )?;
                    return Err(StateError::PoolTemplateOwned {
                        template: record.template_vm_id,
                        pool,
                    });
                }
                rusqlite::Error::SqliteFailure(err, Some(message))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation
                        && message.contains("pool template is unavailable or not suspended") =>
                {
                    return Err(StateError::PoolTemplateUnavailable {
                        pool: record.name.clone(),
                        template: record.template_vm_id,
                    });
                }
                _ => return Err(StateError::Database(error)),
            }
        }
        Ok(())
    }

    /// Get a pool by name.
    pub fn get_pool_by_name(&self, name: &str) -> Result<PoolRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, template_vm_id, rootfs_path, kernel_path, initrd_path,
                    vcpu_count, mem_size_mib, created_at, updated_at, readiness
             FROM pools WHERE name = ?1",
            params![name],
            row_to_pool_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::PoolNotFoundByName(name.into()),
            other => StateError::Database(other),
        })
    }

    /// Find the pool that owns a template VM, if any.
    pub fn get_pool_by_template_vm_id(
        &self,
        template_vm_id: Uuid,
    ) -> Result<Option<PoolRecord>, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, template_vm_id, rootfs_path, kernel_path, initrd_path,
                    vcpu_count, mem_size_mib, created_at, updated_at, readiness
             FROM pools WHERE template_vm_id = ?1",
            params![template_vm_id.to_string()],
            row_to_pool_record,
        )
        .optional()
        .map_err(StateError::Database)
    }

    /// List all pools, oldest first.
    pub fn list_pools(&self) -> Result<Vec<PoolRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, template_vm_id, rootfs_path, kernel_path, initrd_path,
                    vcpu_count, mem_size_mib, created_at, updated_at, readiness
             FROM pools ORDER BY created_at",
        )?;
        let records = stmt
            .query_map([], row_to_pool_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Delete a pool record by name.
    pub fn delete_pool_by_name(&self, name: &str) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM pools WHERE name = ?1", params![name])?;
        if deleted == 0 {
            return Err(StateError::PoolNotFoundByName(name.into()));
        }
        Ok(())
    }

    /// Atomically retire a pool and the exact template VM it owns, returning
    /// the template's CID to the allocator in the same transaction.
    pub fn retire_pool_template(
        &self,
        pool_id: Uuid,
        template_vm_id: Uuid,
    ) -> Result<(), StateError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored_template = tx
            .query_row(
                "SELECT template_vm_id FROM pools WHERE id = ?1",
                params![pool_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or(StateError::PoolNotFound(pool_id))?;
        if parse_uuid(&stored_template).map_err(StateError::Database)? != template_vm_id {
            return Err(StateError::PoolTemplateMismatch {
                pool: pool_id,
                template: template_vm_id,
            });
        }
        let cid = tx
            .query_row(
                "SELECT vsock_cid FROM vms WHERE id = ?1",
                params![template_vm_id.to_string()],
                |row| row.get::<_, u32>(0),
            )
            .optional()?
            .ok_or(StateError::VmNotFound(template_vm_id))?;
        tx.execute(
            "INSERT OR IGNORE INTO freed_cids (cid) VALUES (?1)",
            params![cid],
        )?;
        tx.execute(
            "DELETE FROM pools WHERE id = ?1",
            params![pool_id.to_string()],
        )?;
        tx.execute(
            "DELETE FROM vms WHERE id = ?1",
            params![template_vm_id.to_string()],
        )?;
        tx.commit()?;
        debug!(%pool_id, %template_vm_id, cid, "retired pool template and released CID");
        Ok(())
    }

    // ── Snapshots ─────────────────────────────────────────────────────

    /// Insert a new snapshot record.
    pub fn insert_snapshot(&self, record: &SnapshotRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO snapshots (id, name, source_vm_name, file_path, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.id.to_string(),
                record.name,
                record.source_vm_name,
                record.file_path,
                format_timestamp(record.created_at),
            ],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::SnapshotAlreadyExists(record.name.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Get a snapshot by ID.
    pub fn get_snapshot(&self, id: Uuid) -> Result<SnapshotRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, source_vm_name, file_path, created_at
             FROM snapshots WHERE id = ?1",
            params![id.to_string()],
            row_to_snapshot_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::SnapshotNotFound(id),
            other => StateError::Database(other),
        })
    }

    /// Get a snapshot by name.
    pub fn get_snapshot_by_name(&self, name: &str) -> Result<SnapshotRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, source_vm_name, file_path, created_at
             FROM snapshots WHERE name = ?1",
            params![name],
            row_to_snapshot_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::SnapshotNotFoundByName(name.into()),
            other => StateError::Database(other),
        })
    }

    /// List all snapshots.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, source_vm_name, file_path, created_at
             FROM snapshots ORDER BY created_at",
        )?;
        let records = stmt
            .query_map([], row_to_snapshot_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Delete a snapshot record.
    pub fn delete_snapshot(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM snapshots WHERE id = ?1",
            params![id.to_string()],
        )?;
        if deleted == 0 {
            return Err(StateError::SnapshotNotFound(id));
        }
        Ok(())
    }

    // ── Images ───────────────────────────────────────────────────────

    /// Insert a new image record.
    pub fn insert_image(&self, record: &ImageRecord) -> Result<(), StateError> {
        let size_bytes_i64 =
            i64::try_from(record.size_bytes).map_err(|_| StateError::CorruptData {
                column: "size_bytes",
                message: format!("value {} exceeds SQLite INTEGER range", record.size_bytes),
            })?;

        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO images (id, name, source_path, file_path, format, kind, size_bytes, created_at, boot_init, content_digest, parent_image)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.id.to_string(),
                record.name,
                record.source_path,
                record.file_path,
                record.format,
                record.kind.as_str(),
                size_bytes_i64,
                format_timestamp(record.created_at),
                record.boot_init,
                record.content_digest,
                record.parent_image,
            ],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::ImageAlreadyExists(record.name.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Get an image by ID.
    pub fn get_image(&self, id: Uuid) -> Result<ImageRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, source_path, file_path, format, kind, size_bytes, created_at, boot_init, content_digest, parent_image
             FROM images WHERE id = ?1",
            params![id.to_string()],
            row_to_image_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::ImageNotFound(id),
            other => StateError::Database(other),
        })
    }

    /// Get an image by name.
    pub fn get_image_by_name(&self, name: &str) -> Result<ImageRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, source_path, file_path, format, kind, size_bytes, created_at, boot_init, content_digest, parent_image
             FROM images WHERE name = ?1",
            params![name],
            row_to_image_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::ImageNotFoundByName(name.into()),
            other => StateError::Database(other),
        })
    }

    /// List all images.
    pub fn list_images(&self) -> Result<Vec<ImageRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, source_path, file_path, format, kind, size_bytes, created_at, boot_init, content_digest, parent_image
             FROM images ORDER BY created_at",
        )?;
        let records = stmt
            .query_map([], row_to_image_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Delete an image record.
    pub fn delete_image(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM images WHERE id = ?1", params![id.to_string()])?;
        if deleted == 0 {
            return Err(StateError::ImageNotFound(id));
        }
        Ok(())
    }

    // ── Secrets ──────────────────────────────────────────────────────

    /// Insert a new secret record.
    pub fn insert_secret(&self, record: &SecretRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "INSERT INTO secrets (id, name, ciphertext, nonce, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        stmt.execute(params![
            record.id.to_string(),
            record.name,
            record.ciphertext,
            record.nonce,
            format_timestamp(record.created_at),
            format_timestamp(record.updated_at),
        ])
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::SecretAlreadyExists(record.name.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Get a secret by ID.
    pub fn get_secret(&self, id: Uuid) -> Result<SecretRecord, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, ciphertext, nonce, created_at, updated_at
             FROM secrets WHERE id = ?1",
        )?;
        stmt.query_row(params![id.to_string()], row_to_secret_record)
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => StateError::SecretNotFound(id),
                other => StateError::Database(other),
            })
    }

    /// Get a secret by name.
    pub fn get_secret_by_name(&self, name: &str) -> Result<SecretRecord, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, ciphertext, nonce, created_at, updated_at
             FROM secrets WHERE name = ?1",
        )?;
        stmt.query_row(params![name], row_to_secret_record)
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    StateError::SecretNotFoundByName(name.into())
                }
                other => StateError::Database(other),
            })
    }

    /// List all secrets.
    pub fn list_secrets(&self) -> Result<Vec<SecretRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, ciphertext, nonce, created_at, updated_at
             FROM secrets ORDER BY created_at",
        )?;
        let records = stmt
            .query_map([], row_to_secret_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Update encrypted payload and nonce for a secret by ID.
    pub fn update_secret_payload(
        &self,
        id: Uuid,
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<(), StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE secrets
             SET ciphertext = ?2, nonce = ?3, updated_at = ?4
             WHERE id = ?1",
            params![
                id.to_string(),
                ciphertext,
                nonce,
                format_timestamp(jiff::Timestamp::now())
            ],
        )?;
        if updated == 0 {
            return Err(StateError::SecretNotFound(id));
        }
        Ok(())
    }

    /// Delete a secret record.
    pub fn delete_secret(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM secrets WHERE id = ?1", params![id.to_string()])?;
        if deleted == 0 {
            return Err(StateError::SecretNotFound(id));
        }
        Ok(())
    }

    /// Allocate the next vsock CID.
    ///
    /// Reuses previously released CIDs (lowest first) before incrementing.
    /// CIDs start at 3 (0=hypervisor, 1=reserved, 2=host).
    pub fn allocate_cid(&self) -> Result<u32, StateError> {
        let mut conn = self.lock()?;
        // BEGIN IMMEDIATE takes the write lock up front so two concurrent
        // allocations (now possible with the connection pool) serialize on the
        // lock instead of both reading the same next_cid and one failing with a
        // write conflict. busy_timeout makes the loser wait rather than error.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        // Try freed CIDs first (lowest available)
        let freed: Option<u32> = tx
            .query_row(
                "SELECT cid FROM freed_cids ORDER BY cid LIMIT 1",
                [],
                |row| row.get(0),
            )
            .ok();

        let cid = if let Some(cid) = freed {
            tx.execute("DELETE FROM freed_cids WHERE cid = ?1", params![cid])?;
            debug!(cid, "reusing freed CID");
            cid
        } else {
            let cid: u32 = tx.query_row(
                "SELECT next_cid FROM cid_allocator WHERE id = 1",
                [],
                |row| row.get(0),
            )?;
            tx.execute(
                "UPDATE cid_allocator SET next_cid = next_cid + 1 WHERE id = 1",
                [],
            )?;
            debug!(cid, "allocated new CID");
            cid
        };

        tx.commit()?;
        Ok(cid)
    }

    /// Raise the CID allocator's floor to `base` (never lowers it), so a second
    /// daemon configured with a distinct base hands out a disjoint CID range
    /// (and thus disjoint `husker<cid>` TAP names and vsock CIDs). CIDs 0-2 are
    /// reserved by vsock, so `base` is clamped to >= 3.
    pub fn ensure_cid_base(&self, base: u32) -> Result<(), StateError> {
        let base = base.max(3);
        let conn = self.lock()?;
        // Purge freed CIDs below the new floor so allocate_cid (which returns
        // the lowest freed entry first) cannot hand out a CID outside the
        // intended range, breaking the disjoint-range guarantee.
        conn.execute("DELETE FROM freed_cids WHERE cid < ?1", params![base])?;
        conn.execute(
            "UPDATE cid_allocator SET next_cid = MAX(next_cid, ?1) WHERE id = 1",
            params![base],
        )?;
        Ok(())
    }

    /// Release a vsock CID back to the pool.
    ///
    /// Idempotent — releasing an already-freed CID is a no-op.
    pub fn release_cid(&self, cid: u32) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO freed_cids (cid) VALUES (?1)",
            params![cid],
        )?;
        debug!(cid, "released CID");
        Ok(())
    }

    /// Limit the VM generations owned by this daemon, including allocations in flight.
    pub fn with_vm_limit(mut self, limit: Option<usize>) -> Self {
        self.vm_limit = limit;
        self
    }

    /// Atomically allocate a CID and persist its creation-attempt owner.
    pub fn begin_host_resource_lease(
        &self,
        vm_name: &str,
    ) -> Result<HostResourceLease, StateError> {
        self.begin_host_resource_lease_inner(vm_name, None, self.vm_limit)
    }

    /// Reserve the planned generation atomically with its CID, before storage
    /// work. Entering the backend later cannot change this identity.
    pub fn begin_host_resource_lease_for_vm(
        &self,
        vm_name: &str,
        vm_id: Uuid,
    ) -> Result<HostResourceLease, StateError> {
        self.begin_host_resource_lease_inner(vm_name, Some(vm_id), self.vm_limit)
    }

    /// Reserve under both the daemon limit and a caller's more restrictive ceiling.
    pub fn begin_limited_vm_lease(
        &self,
        vm_name: &str,
        vm_id: Uuid,
        limit: Option<usize>,
    ) -> Result<HostResourceLease, StateError> {
        let ceiling = self.vm_limit.into_iter().chain(limit).min();
        self.begin_host_resource_lease_inner(vm_name, Some(vm_id), ceiling)
    }

    fn begin_host_resource_lease_inner(
        &self,
        vm_name: &str,
        vm_id: Option<Uuid>,
        limit: Option<usize>,
    ) -> Result<HostResourceLease, StateError> {
        let mut conn = self.lock_durable()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let lease = insert_host_resource_lease(&tx, vm_name, vm_id, limit)?;
        tx.commit()?;
        debug!(
            cid = lease.vsock_cid,
            vm = vm_name,
            "leased CID for VM creation"
        );
        Ok(lease)
    }

    /// List creation-attempt leases that still own host resources.
    pub fn list_host_resource_leases(&self) -> Result<Vec<HostResourceLease>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, vm_name, vsock_cid, tap_device, guest_ip, created_at, vm_id, backend_entered, vm_destroyed, allocation_aborted
             FROM host_resource_leases ORDER BY created_at, id",
        )?;
        let leases = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let created_at: String = row.get(5)?;
                Ok(HostResourceLease {
                    id: parse_uuid(&id)?,
                    vm_name: row.get(1)?,
                    vsock_cid: row.get(2)?,
                    tap_device: row.get(3)?,
                    guest_ip: row.get(4)?,
                    created_at: parse_datetime(&created_at)?,
                    vm_id: row
                        .get::<_, Option<String>>(6)?
                        .map(|id| parse_uuid(&id))
                        .transpose()?,
                    backend_entered: row.get(7)?,
                    vm_destroyed: row.get(8)?,
                    allocation_aborted: row.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(leases)
    }

    pub fn get_host_resource_lease(&self, id: Uuid) -> Result<HostResourceLease, StateError> {
        let conn = self.lock()?;
        conn.query_row("SELECT id, vm_name, vsock_cid, tap_device, guest_ip, created_at, vm_id, backend_entered, vm_destroyed, allocation_aborted FROM host_resource_leases WHERE id=?1",
            [id.to_string()], |row| Ok(HostResourceLease {
                id: parse_uuid(&row.get::<_, String>(0)?)?,
                vm_name: row.get(1)?, vsock_cid: row.get(2)?,
                tap_device: row.get(3)?, guest_ip: row.get(4)?,
                created_at: parse_datetime(&row.get::<_, String>(5)?)?,
                vm_id: row.get::<_, Option<String>>(6)?.map(|id| parse_uuid(&id)).transpose()?,
                backend_entered: row.get(7)?, vm_destroyed: row.get(8)?, allocation_aborted: row.get(9)?,
            })).optional()?.ok_or(StateError::HostResourceLeaseNotFound(id))
    }

    /// Commit the exact backend identity before entering allocation. An already
    /// entered or legacy uncertain lease cannot authorize a new attempt.
    pub fn enter_host_resource_lease_backend(
        &self,
        id: Uuid,
        vm_id: Uuid,
    ) -> Result<(), StateError> {
        let mut conn = self.lock_durable()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let eligible: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM host_resource_leases WHERE id=?1 AND backend_entered=0 AND (vm_id IS NULL OR vm_id=?2) AND vm_destroyed=0 AND allocation_aborted=0)",
            params![id.to_string(),vm_id.to_string()], |row| row.get(0))?;
        if !eligible || vm_id.is_nil() {
            return Err(StateError::HostResourceLeaseMismatch(id));
        }
        boot_epoch::prepare_entry_on(&tx, id, boot_epoch::current())?;
        if tx.execute("UPDATE host_resource_leases SET vm_id=?2,backend_entered=1 WHERE id=?1 AND backend_entered=0 AND (vm_id IS NULL OR vm_id=?2) AND vm_destroyed=0 AND allocation_aborted=0",
            params![id.to_string(), vm_id.to_string()])? != 1 {
            return Err(StateError::HostResourceLeaseMismatch(id));
        }
        tx.commit()?;
        Ok(())
    }

    /// Persist positive backend destruction before storage or identity cleanup.
    pub fn record_host_resource_lease_destruction(
        &self,
        id: Uuid,
        vm_id: Uuid,
    ) -> Result<(), StateError> {
        let conn = self.lock_durable()?;
        if conn.execute("UPDATE host_resource_leases SET vm_destroyed=1 WHERE id=?1 AND vm_id=?2 AND backend_entered=1",
            params![id.to_string(), vm_id.to_string()])? != 1 {
            return Err(StateError::HostResourceLeaseMismatch(id));
        }
        Ok(())
    }

    /// Persist the network identity a lease will create before touching the
    /// host, so restart recovery knows the exact TAP and address to reclaim.
    pub fn set_host_resource_lease_network(
        &self,
        id: Uuid,
        tap_device: Option<&str>,
        guest_ip: Option<&str>,
    ) -> Result<(), StateError> {
        let conn = self.lock_durable()?;
        let updated = conn.execute(
            "UPDATE host_resource_leases SET tap_device = ?2, guest_ip = ?3 WHERE id = ?1",
            params![id.to_string(), tap_device, guest_ip],
        )?;
        if updated == 0 {
            return Err(StateError::HostResourceLeaseNotFound(id));
        }
        Ok(())
    }

    /// Atomically transfer a creation lease to its final VM record. The
    /// identity check prevents a caller from adopting another attempt's CID or
    /// network resources.
    pub fn commit_vm_from_host_resource_lease(
        &self,
        record: &VmRecord,
        lease_id: Uuid,
    ) -> Result<(), StateError> {
        self.commit_vm_from_host_resource_lease_with_expiration(record, lease_id, None)
    }

    /// Atomically transfer a creation lease to its final VM record and attach
    /// an optional hard-lifetime policy to the same VM generation.
    pub fn commit_vm_from_host_resource_lease_with_expiration(
        &self,
        record: &VmRecord,
        lease_id: Uuid,
        expiration: Option<&VmExpirationRecord>,
    ) -> Result<(), StateError> {
        if expiration.is_some_and(|value| value.vm_id != record.id) {
            return Err(StateError::VmExpirationMismatch(record.id));
        }
        let mut conn = self.lock_durable()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let lease = tx
            .query_row(
                "SELECT id, vm_name, vsock_cid, tap_device, guest_ip, created_at, vm_id, backend_entered, vm_destroyed, allocation_aborted
                 FROM host_resource_leases WHERE id = ?1",
                params![lease_id.to_string()],
                |row| {
                    let id: String = row.get(0)?;
                    let created_at: String = row.get(5)?;
                    Ok(HostResourceLease {
                        id: parse_uuid(&id)?,
                        vm_name: row.get(1)?,
                        vsock_cid: row.get(2)?,
                        tap_device: row.get(3)?,
                        guest_ip: row.get(4)?,
                        created_at: parse_datetime(&created_at)?,
                        vm_id: row.get::<_, Option<String>>(6)?.map(|id| parse_uuid(&id)).transpose()?,
                        backend_entered: row.get(7)?, vm_destroyed: row.get(8)?, allocation_aborted: row.get(9)?,
                    })
                },
            )
            .optional()?
            .ok_or(StateError::HostResourceLeaseNotFound(lease_id))?;
        if !lease.backend_entered
            || lease.vm_destroyed
            || lease.vm_id != Some(record.id)
            || lease.vm_name != record.name
            || lease.vsock_cid != record.vsock_cid
            || lease.tap_device != record.tap_device
            || lease.guest_ip != record.guest_ip
        {
            return Err(StateError::HostResourceLeaseMismatch(lease_id));
        }

        insert_vm_on(&tx, record)?;
        if let Some(expiration) = expiration {
            insert_vm_expiration_on(&tx, expiration)?;
        }
        tx.execute(
            "DELETE FROM host_resource_leases WHERE id = ?1",
            params![lease_id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Release a creation lease and return its CID to the allocator atomically.
    pub fn release_host_resource_lease(&self, id: Uuid) -> Result<(), StateError> {
        let mut conn = self.lock_durable()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let ownership: Option<(u32, bool, bool)> = tx
            .query_row(
                "SELECT vsock_cid,backend_entered,vm_destroyed FROM host_resource_leases WHERE id = ?1",
                params![id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((cid, entered, destroyed)) = ownership {
            if entered && !destroyed && !boot_epoch::confirmed_on(&tx, id)? {
                return Err(StateError::HostResourceLeaseMismatch(id));
            }
            tx.execute(
                "INSERT OR IGNORE INTO freed_cids (cid) VALUES (?1)",
                params![cid],
            )?;
            tx.execute(
                "DELETE FROM host_resource_leases WHERE id = ?1",
                params![id.to_string()],
            )?;
            debug!(cid, %id, "released host-resource lease");
        }
        tx.commit()?;
        Ok(())
    }

    // ── Port Forwards ─────────────────────────────────────────────────

    /// Insert a new port forward record.
    ///
    /// Returns `StateError::PortAlreadyForwarded` if the host port is already in use.
    pub fn insert_port_forward(&self, record: &PortForwardRecord) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO port_forwards (vm_id, host_port, guest_port, protocol, bind_addr, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.vm_id.to_string(),
                record.host_port,
                record.guest_port,
                record.protocol,
                record.bind_addr,
                format_timestamp(record.created_at),
            ],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::PortAlreadyForwarded(record.host_port)
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Delete a port forward by host port.
    pub fn delete_port_forward(&self, host_port: u16) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM port_forwards WHERE host_port = ?1",
            params![host_port],
        )?;
        Ok(())
    }

    /// List all port forwards for a VM, ordered by host port.
    pub fn list_port_forwards_for_vm(
        &self,
        vm_id: Uuid,
    ) -> Result<Vec<PortForwardRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, host_port, guest_port, protocol, bind_addr, created_at
             FROM port_forwards WHERE vm_id = ?1 ORDER BY host_port",
        )?;
        let records = stmt
            .query_map(params![vm_id.to_string()], |row| {
                let vm_id_str: String = row.get(1)?;
                let created_str: String = row.get(6)?;
                Ok(PortForwardRecord {
                    id: row.get(0)?,
                    vm_id: parse_uuid(&vm_id_str)?,
                    host_port: row.get::<_, u32>(2)? as u16,
                    guest_port: row.get::<_, u32>(3)? as u16,
                    protocol: row.get(4)?,
                    bind_addr: row.get(5)?,
                    created_at: parse_datetime(&created_str)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Atomically transition userdata execution state when the persisted state
    /// still matches `expected`.
    ///
    /// Returns `false` for a known VM whose state was changed or claimed by a
    /// concurrent worker. Missing VMs remain an error so teardown cannot be
    /// mistaken for transition contention.
    pub fn transition_userdata_status(
        &self,
        id: Uuid,
        expected: UserdataStatus,
        next: UserdataStatus,
    ) -> Result<bool, StateError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE vms SET userdata_status = ?1, updated_at = ?2
             WHERE id = ?3 AND userdata_status = ?4",
            params![
                next.as_str(),
                format_timestamp(jiff::Timestamp::now()),
                id.to_string(),
                expected.as_str()
            ],
        )?;
        if updated == 0 {
            let exists = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM vms WHERE id = ?1)",
                params![id.to_string()],
                |row| row.get::<_, bool>(0),
            )?;
            if !exists {
                return Err(StateError::VmNotFound(id));
            }
        }
        Ok(updated == 1)
    }

    /// Mark all VMs in transient states (`running`, `creating`, `paused`) as `stopped`.
    ///
    /// Called on daemon startup to reconcile persisted state with reality —
    /// VMs cannot survive a daemon restart, so any that claim to be running
    /// or paused are stale. Returns the number of VMs that were transitioned.
    ///
    /// Also records scripts that cannot survive the daemon as `interrupted`.
    /// A standalone VM cannot be resumed after this reconciliation, so leaving
    /// its script `pending` would promise a retry that can never happen.
    ///
    /// The three updates are one transaction: a daemon that fails between
    /// them would otherwise start serving from a half-reconciled database,
    /// with stopped rows still carrying a PID or a script still `running`.
    pub fn mark_stale_vms_stopped(&self) -> Result<usize, StateError> {
        use VmLifecycleState as S;
        let conn = self.lock()?;
        let tx = conn.unchecked_transaction()?;
        let now = format_timestamp(jiff::Timestamp::now());
        let count = tx.execute(
            &format!(
                "UPDATE vms
                 SET state = '{stopped}', pid = NULL, suspended_at = NULL, updated_at = ?1
                 WHERE state IN ({stale})",
                stopped = S::Stopped,
                stale = sql_state_list([S::Running, S::Creating, S::Paused]),
            ),
            params![now],
        )?;
        // Terminal and suspended rows are not counted as stale transitions, but
        // none has a live VMM process after daemon restart. Clear legacy or
        // partially-persisted identities while preserving suspended_at for the
        // resumable suspended lifecycle. A row mid-suspend keeps its PID for
        // the suspend reconcile, which reaps the orphaned VMM by it.
        tx.execute(
            &format!(
                "UPDATE vms SET pid = NULL WHERE state IN ({})",
                sql_state_list([S::Stopped, S::Failed, S::Suspended]),
            ),
            [],
        )?;
        tx.execute(
            &format!(
                "UPDATE vms SET userdata_status = 'interrupted', updated_at = ?1
                 WHERE userdata_status = 'running'
                    OR (userdata_status = 'pending' AND state IN ({}))",
                sql_state_list([S::Stopped, S::Failed]),
            ),
            params![now],
        )?;
        tx.commit()?;
        Ok(count)
    }

    /// Create the partial unique index that prevents two VMs from claiming the
    /// same (service_id, service_ordinal). Idempotent. Must be called only after
    /// a core-level dedupe pass has removed any existing duplicates, since the
    /// index creation fails if duplicates already exist.
    pub fn create_service_ordinal_index(&self) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_service_ordinal
               ON vms(service_id, service_ordinal)
               WHERE service_id IS NOT NULL AND service_ordinal IS NOT NULL;",
        )?;
        Ok(())
    }

    /// Delete all port forwards for a VM.
    pub fn delete_port_forwards_for_vm(&self, vm_id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM port_forwards WHERE vm_id = ?1",
            params![vm_id.to_string()],
        )?;
        Ok(())
    }

    /// Delete every port forward row. Used on macOS daemon startup, where
    /// userspace proxies do not survive a restart, so all rows are stale.
    pub fn clear_all_port_forwards(&self) -> Result<(), StateError> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM port_forwards", [])?;
        Ok(())
    }

    // ── Volumes ───────────────────────────────────────────────────────

    /// Insert a new volume record.
    ///
    /// Returns `StateError::VolumeAlreadyExists` if a volume with the same name exists.
    pub fn insert_volume(&self, record: &VolumeRecord) -> Result<(), StateError> {
        let size_bytes_i64 =
            i64::try_from(record.size_bytes).map_err(|_| StateError::CorruptData {
                column: "size_bytes",
                message: format!("value {} exceeds SQLite INTEGER range", record.size_bytes),
            })?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO volumes (id, name, file_path, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.id.to_string(),
                record.name,
                record.file_path,
                size_bytes_i64,
                format_timestamp(record.created_at),
            ],
        )
        .map_err(|e| match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StateError::VolumeAlreadyExists(record.name.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(())
    }

    /// Get a volume by name.
    pub fn get_volume_by_name(&self, name: &str) -> Result<VolumeRecord, StateError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, file_path, size_bytes, created_at
             FROM volumes WHERE name = ?1",
            params![name],
            row_to_volume_record,
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => StateError::VolumeNotFoundByName(name.into()),
            other => StateError::Database(other),
        })
    }

    /// List all volumes.
    pub fn list_volumes(&self) -> Result<Vec<VolumeRecord>, StateError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, file_path, size_bytes, created_at
             FROM volumes ORDER BY created_at",
        )?;
        let records = stmt
            .query_map([], row_to_volume_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    /// Delete a volume record by ID.
    pub fn delete_volume(&self, id: Uuid) -> Result<(), StateError> {
        let conn = self.lock()?;
        let deleted = conn.execute("DELETE FROM volumes WHERE id = ?1", params![id.to_string()])?;
        if deleted == 0 {
            return Err(StateError::VolumeNotFound(id));
        }
        Ok(())
    }

    /// Atomically remove an unattached volume from the catalog and return the
    /// deleted record. The immediate transaction serializes the holder check
    /// with deletion, while schema triggers prevent callers from bypassing it.
    pub fn delete_unattached_volume_by_name(&self, name: &str) -> Result<VolumeRecord, StateError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let record = tx
            .query_row(
                "SELECT id, name, file_path, size_bytes, created_at
                 FROM volumes WHERE name = ?1",
                params![name],
                row_to_volume_record,
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => {
                    StateError::VolumeNotFoundByName(name.to_string())
                }
                other => StateError::Database(other),
            })?;
        if let Some(vm) = tx
            .query_row(
                "SELECT name FROM vms WHERE volume = ?1 LIMIT 1",
                params![name],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Err(StateError::VolumeAttached {
                volume: name.to_string(),
                vm,
            });
        }
        tx.execute(
            "DELETE FROM volumes WHERE id = ?1",
            params![record.id.to_string()],
        )?;
        tx.commit()?;
        Ok(record)
    }

    /// Find the first VM that currently has the named volume attached.
    ///
    /// Used to enforce single-attach exclusivity: a volume may be attached to
    /// at most one VM at a time. Returns `None` when no VM references the volume.
    pub fn find_vm_by_volume(&self, volume_name: &str) -> Result<Option<VmRecord>, StateError> {
        let conn = self.lock()?;
        let result = conn.query_row(
            "SELECT id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                    tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                    created_at, updated_at, userdata, userdata_status, userdata_env,
                    service_id, service_ordinal, vmm, boot_mode, balloon, volume,
                    network, last_activity_at, suspended_at, idle_timeout_secs,
                    suspend_ttl_secs, auto_resume, forked_from, egress_policy
             FROM vms WHERE volume = ?1 LIMIT 1",
            params![volume_name],
            row_to_vm_record,
        );
        match result {
            Ok(record) => Ok(Some(record)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(other) => Err(StateError::Database(other)),
        }
    }
}

fn parse_uuid(s: &str) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// Keep the numeric UTC offset and fractional precision used by existing
/// database rows and API fields. The offset also keeps whole-second values
/// sorted before fractional values of the same second in SQLite.
pub fn format_timestamp(timestamp: jiff::Timestamp) -> String {
    use jiff::{fmt::temporal::DateTimePrinter, tz::Offset};

    let nanos = timestamp.subsec_nanosecond();
    let precision = if nanos == 0 {
        0
    } else if nanos % 1_000_000 == 0 {
        3
    } else if nanos % 1_000 == 0 {
        6
    } else {
        9
    };
    let mut formatted = String::with_capacity(35);
    DateTimePrinter::new()
        .precision(Some(precision))
        .print_timestamp_with_offset(&timestamp, Offset::UTC, &mut formatted)
        .expect("writing a timestamp to String cannot fail");
    formatted
}

fn parse_datetime(s: &str) -> rusqlite::Result<jiff::Timestamp> {
    s.parse::<jiff::Timestamp>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn parse_backend_kind(s: &str) -> rusqlite::Result<BackendKind> {
    s.parse()
        .map_err(|error: husker_types::InvalidBackendKind| {
            rusqlite::Error::FromSqlConversionFailure(
                19,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

fn parse_network_mode(s: &str) -> rusqlite::Result<NetworkMode> {
    s.parse()
        .map_err(|error: husker_types::InvalidNetworkMode| {
            rusqlite::Error::FromSqlConversionFailure(
                23,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

fn parse_boot_kind(s: &str) -> rusqlite::Result<BootKind> {
    s.parse().map_err(|error: husker_types::InvalidBootKind| {
        rusqlite::Error::FromSqlConversionFailure(20, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn parse_userdata_status(s: &str) -> rusqlite::Result<UserdataStatus> {
    s.parse()
        .map_err(|error: husker_types::InvalidUserdataStatus| {
            rusqlite::Error::FromSqlConversionFailure(
                15,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

fn row_to_vm_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<VmRecord> {
    let id_str = row.get_ref(0)?.as_str()?;
    let created_str = row.get_ref(12)?.as_str()?;
    let updated_str = row.get_ref(13)?.as_str()?;
    let created = parse_datetime(created_str)?;

    Ok(VmRecord {
        id: parse_uuid(id_str)?,
        name: row.get(1)?,
        state: row.get(2)?,
        pid: row.get(3)?,
        vcpu_count: row.get(4)?,
        mem_size_mib: row.get(5)?,
        vsock_cid: row.get(6)?,
        tap_device: row.get(7)?,
        host_ip: row.get(8)?,
        guest_ip: row.get(9)?,
        kernel_path: row.get(10)?,
        rootfs_path: row.get(11)?,
        created_at: created,
        updated_at: parse_datetime(updated_str)?,
        userdata: row.get(14)?,
        userdata_status: row
            .get_ref(15)?
            .as_str_or_null()?
            .map(parse_userdata_status)
            .transpose()?,
        userdata_env: row.get(16)?,
        service_id: row
            .get_ref(17)?
            .as_str_or_null()?
            .map(parse_uuid)
            .transpose()?,
        service_ordinal: {
            let raw: Option<i64> = row.get(18)?;
            match raw {
                None => None,
                Some(v) => Some(u32::try_from(v).map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        18,
                        rusqlite::types::Type::Integer,
                        format!("service_ordinal {v} out of u32 range").into(),
                    )
                })?),
            }
        },
        vmm: parse_backend_kind(row.get_ref(19)?.as_str()?)?,
        boot_mode: parse_boot_kind(row.get_ref(20)?.as_str()?)?,
        balloon: {
            let raw: i64 = row.get(21)?;
            raw != 0
        },
        volume: row.get(22)?,
        network: parse_network_mode(row.get_ref(23)?.as_str()?)?,
        last_activity_at: match row.get_ref(24)?.as_str_or_null()? {
            Some(s) => parse_datetime(s)?,
            None => created, // legacy rows: fall back to created_at
        },
        suspended_at: row
            .get_ref(25)?
            .as_str_or_null()?
            .map(parse_datetime)
            .transpose()?,
        idle_timeout_secs: row.get::<_, Option<i64>>(26)?.map(|v| v as u64),
        suspend_ttl_secs: row.get::<_, Option<i64>>(27)?.map(|v| v as u64),
        auto_resume: row.get::<_, i64>(28)? != 0,
        forked_from: row
            .get_ref(29)?
            .as_str_or_null()?
            .map(parse_uuid)
            .transpose()?,
        egress_policy: row.get(30)?,
    })
}

fn row_to_vm_expiration_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<VmExpirationRecord> {
    let vm_id = row.get_ref(0)?.as_str()?;
    let expires_at: i64 = row.get(2)?;
    Ok(VmExpirationRecord {
        vm_id: parse_uuid(vm_id)?,
        owner: row.get(1)?,
        expires_at: jiff::Timestamp::from_second(expires_at).map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Integer,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "expiration timestamp is out of range",
                )
                .into(),
            )
        })?,
    })
}

fn row_to_host_group_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostGroupRecord> {
    let id_str: String = row.get(0)?;
    let created_str: String = row.get(3)?;
    let updated_str: String = row.get(4)?;

    Ok(HostGroupRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        description: row.get(2)?,
        created_at: parse_datetime(&created_str)?,
        updated_at: parse_datetime(&updated_str)?,
    })
}

fn row_to_service_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ServiceRecord> {
    let id_str: String = row.get(0)?;
    let host_group_id_str: Option<String> = row.get(2)?;
    let created_str: String = row.get(12)?;
    let updated_str: String = row.get(13)?;

    let disk_size: Option<u64> = {
        let raw: Option<i64> = row.get(15)?;
        match raw {
            None => None,
            Some(v) => Some(
                u64::try_from(v).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(15, v))?,
            ),
        }
    };

    Ok(ServiceRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        host_group_id: host_group_id_str.as_deref().map(parse_uuid).transpose()?,
        desired_instances: row.get(3)?,
        image: row.get(4)?,
        kernel_path: row.get(5)?,
        rootfs_path: row.get(6)?,
        initrd_path: row.get(7)?,
        vcpu_count: row.get(8)?,
        mem_size_mib: row.get(9)?,
        userdata: row.get(10)?,
        userdata_env: row.get(11)?,
        created_at: parse_datetime(&created_str)?,
        updated_at: parse_datetime(&updated_str)?,
        cloud_image: row.get(14)?,
        disk_size,
        balloon: {
            let raw: i64 = row.get(16)?;
            raw != 0
        },
        volume: row.get(17)?,
    })
}

fn row_to_pool_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<PoolRecord> {
    let id_str: String = row.get(0)?;
    let template_vm_id_str: String = row.get(2)?;
    let created_str: String = row.get(8)?;
    let updated_str: String = row.get(9)?;
    Ok(PoolRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        template_vm_id: parse_uuid(&template_vm_id_str)?,
        readiness: row
            .get::<_, Option<String>>(10)?
            .map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
        rootfs_path: row.get(3)?,
        kernel_path: row.get(4)?,
        initrd_path: row.get(5)?,
        vcpu_count: row.get(6)?,
        mem_size_mib: row.get(7)?,
        created_at: parse_datetime(&created_str)?,
        updated_at: parse_datetime(&updated_str)?,
    })
}

fn row_to_snapshot_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRecord> {
    let id_str: String = row.get(0)?;
    let created_str: String = row.get(4)?;

    Ok(SnapshotRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        source_vm_name: row.get(2)?,
        file_path: row.get(3)?,
        created_at: parse_datetime(&created_str)?,
    })
}

fn row_to_image_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ImageRecord> {
    let id_str: String = row.get(0)?;
    let created_str: String = row.get(7)?;
    let size_bytes: i64 = row.get(6)?;
    let size_bytes = u64::try_from(size_bytes)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(6, size_bytes))?;

    Ok(ImageRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        source_path: row.get(2)?,
        file_path: row.get(3)?,
        format: row.get(4)?,
        kind: {
            let value: String = row.get(5)?;
            value
                .parse()
                .map_err(|error: husker_types::InvalidImageKind| {
                    rusqlite::Error::FromSqlConversionFailure(
                        5,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?
        },
        boot_init: row.get(8)?,
        content_digest: row.get(9)?,
        parent_image: row.get(10)?,
        size_bytes,
        created_at: parse_datetime(&created_str)?,
    })
}

fn row_to_secret_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<SecretRecord> {
    let id_str: String = row.get(0)?;
    let created_str: String = row.get(4)?;
    let updated_str: String = row.get(5)?;

    Ok(SecretRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        ciphertext: row.get(2)?,
        nonce: row.get(3)?,
        created_at: parse_datetime(&created_str)?,
        updated_at: parse_datetime(&updated_str)?,
    })
}

fn row_to_volume_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<VolumeRecord> {
    let id_str: String = row.get(0)?;
    let created_str: String = row.get(4)?;
    let size_bytes: i64 = row.get(3)?;
    let size_bytes = u64::try_from(size_bytes)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, size_bytes))?;

    Ok(VolumeRecord {
        id: parse_uuid(&id_str)?,
        name: row.get(1)?,
        file_path: row.get(2)?,
        size_bytes,
        created_at: parse_datetime(&created_str)?,
    })
}

/// Insert a creation lease inside the caller's transaction. A refused insert
/// rolls back with the transaction, so it never consumes the CID it picked.
pub(crate) fn insert_host_resource_lease(
    tx: &rusqlite::Transaction<'_>,
    vm_name: &str,
    vm_id: Option<Uuid>,
    limit: Option<usize>,
) -> Result<HostResourceLease, StateError> {
    if let Some(limit) = limit {
        let used: i64 = tx.query_row(
            "SELECT (SELECT count(*) FROM vms) + (SELECT count(*) FROM host_resource_leases)",
            [],
            |row| row.get(0),
        )?;
        if used >= i64::try_from(limit).unwrap_or(i64::MAX) {
            return Err(StateError::VmLimitReached { used, limit });
        }
    }
    let freed: Option<u32> = tx
        .query_row(
            "SELECT cid FROM freed_cids ORDER BY cid LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let vsock_cid = if let Some(cid) = freed {
        tx.execute("DELETE FROM freed_cids WHERE cid = ?1", params![cid])?;
        cid
    } else {
        let cid = tx.query_row(
            "SELECT next_cid FROM cid_allocator WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        tx.execute(
            "UPDATE cid_allocator SET next_cid = next_cid + 1 WHERE id = 1",
            [],
        )?;
        cid
    };

    let lease = HostResourceLease {
        id: Uuid::new_v4(),
        vm_name: vm_name.to_string(),
        vsock_cid,
        tap_device: None,
        guest_ip: None,
        created_at: jiff::Timestamp::now(),
        vm_id,
        backend_entered: false,
        vm_destroyed: false,
        allocation_aborted: false,
    };
    let inserted = tx.execute(
        "INSERT INTO host_resource_leases
            (id, vm_name, vsock_cid, tap_device, guest_ip, created_at, backend_entered, vm_id)
         VALUES (?1, ?2, ?3, NULL, NULL, ?4, 0, ?5)",
        params![
            lease.id.to_string(),
            lease.vm_name,
            lease.vsock_cid,
            format_timestamp(lease.created_at),
            lease.vm_id.map(|id| id.to_string()),
        ],
    );
    if let Err(error) = inserted {
        // The transaction rolls back with `tx`, so the refused attempt does
        // not consume the CID it had picked.
        return Err(match error {
            rusqlite::Error::SqliteFailure(err, Some(ref message))
                if err.code == rusqlite::ErrorCode::ConstraintViolation
                    && message.contains("host_resource_leases.vm_name") =>
            {
                StateError::HostResourcesLeased(vm_name.to_string())
            }
            other => StateError::Database(other),
        });
    }
    boot_epoch::observe_on(tx, lease.id)?;
    Ok(lease)
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, Once};

    use super::*;

    #[test]
    fn legacy_timestamp_text_round_trips_in_sqlite_order() {
        let values = [
            "2026-01-02T03:04:05+00:00",
            "2026-01-02T03:04:05.100+00:00",
            "2026-01-02T03:04:05.100100+00:00",
            "2026-01-02T03:04:05.100100100+00:00",
        ];
        for value in values {
            assert_eq!(format_timestamp(parse_datetime(value).unwrap()), value);
        }
        assert!(values.is_sorted());
    }

    #[test]
    fn vm_lifecycle_state_has_a_stable_round_trip_for_every_value() {
        for state in VmLifecycleState::ALL {
            let wire_value = state.as_str();
            assert_eq!(wire_value.parse::<VmLifecycleState>().unwrap(), state);
            assert_eq!(state.to_string(), wire_value);
            assert_eq!(
                serde_json::to_string(&state).unwrap(),
                format!("\"{wire_value}\"")
            );
            assert_eq!(
                serde_json::from_str::<VmLifecycleState>(&format!("\"{wire_value}\"")).unwrap(),
                state
            );
        }

        assert!("RUNNING".parse::<VmLifecycleState>().is_err());
        assert!("unknown".parse::<VmLifecycleState>().is_err());
    }

    #[test]
    fn vm_lifecycle_state_classification_is_explicit() {
        assert!(VmLifecycleState::Running.is_live());
        assert!(VmLifecycleState::Paused.is_live());
        assert!(!VmLifecycleState::Creating.is_live());
        assert!(!VmLifecycleState::Suspending.is_live());
        assert!(!VmLifecycleState::Suspended.is_live());

        assert!(VmLifecycleState::Stopped.is_terminal());
        assert!(VmLifecycleState::Failed.is_terminal());
        assert!(!VmLifecycleState::Running.is_terminal());
    }

    #[test]
    fn add_column_ignores_duplicate_but_propagates_real_errors() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (id TEXT);").unwrap();
        // First add succeeds.
        add_column(&conn, "ALTER TABLE t ADD COLUMN extra TEXT").unwrap();
        // Re-adding the same column is the idempotent no-op (duplicate column).
        add_column(&conn, "ALTER TABLE t ADD COLUMN extra TEXT").unwrap();
        // A genuine error (the table does not exist) must propagate, not be
        // swallowed the way the old `let _ = conn.execute(...)` did.
        assert!(add_column(&conn, "ALTER TABLE missing ADD COLUMN x TEXT").is_err());
    }

    fn make_record(name: &str) -> VmRecord {
        VmRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            state: VmLifecycleState::Running,
            pid: Some(1234),
            vcpu_count: 2,
            mem_size_mib: 256,
            vsock_cid: 3,
            tap_device: Some("tap0".into()),
            host_ip: Some("172.20.0.1".into()),
            guest_ip: Some("172.20.0.2".into()),
            kernel_path: "/boot/vmlinux".into(),
            rootfs_path: "/images/rootfs.ext4".into(),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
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
            last_activity_at: jiff::Timestamp::now(),
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
            egress_policy: None,
        }
    }

    fn make_host_group(name: &str) -> HostGroupRecord {
        HostGroupRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            description: Some(format!("{name} group")),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
        }
    }

    fn make_service(name: &str, host_group_id: Option<Uuid>) -> ServiceRecord {
        ServiceRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            host_group_id,
            desired_instances: 1,
            image: Some("ghcr.io/example/service:latest".into()),
            kernel_path: String::new(),
            rootfs_path: String::new(),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            userdata: None,
            userdata_env: None,
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
            cloud_image: None,
            disk_size: None,
            balloon: false,
            volume: None,
        }
    }

    fn make_snapshot(name: &str, source_vm_name: &str) -> SnapshotRecord {
        SnapshotRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            source_vm_name: source_vm_name.into(),
            file_path: format!("/tmp/husker-snapshots/{name}.ext4"),
            created_at: jiff::Timestamp::now(),
        }
    }

    fn make_image(name: &str) -> ImageRecord {
        ImageRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            source_path: format!("/tmp/source/{name}.ext4"),
            file_path: format!("/tmp/husker-images/{name}.ext4"),
            format: "ext4".into(),
            kind: ImageKind::Rootfs,
            boot_init: None,
            content_digest: None,
            parent_image: None,
            size_bytes: 1024,
            created_at: jiff::Timestamp::now(),
        }
    }

    #[test]
    fn image_boot_init_round_trips() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_image("rust-sandbox");
        rec.boot_init = Some("/usr/local/bin/husker-agent".into());
        store.insert_image(&rec).unwrap();
        let got = store.get_image_by_name("rust-sandbox").unwrap();
        assert_eq!(
            got.boot_init.as_deref(),
            Some("/usr/local/bin/husker-agent")
        );
    }

    fn make_secret(name: &str, payload: &[u8]) -> SecretRecord {
        SecretRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            ciphertext: payload.to_vec(),
            nonce: vec![7; 12],
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
        }
    }

    #[test]
    fn vmm_field_round_trips() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("qemu-vm");
        rec.vmm = BackendKind::Qemu;
        store.insert_vm(&rec).unwrap();
        let fetched = store.get_vm_by_name("qemu-vm").unwrap();
        assert_eq!(fetched.vmm, BackendKind::Qemu);
    }

    #[test]
    fn vmm_migration_default_applied() {
        // Simulate an older database that lacks the vmm column and verify
        // that after StateStore::open_memory() runs migrations, a VM inserted
        // via raw SQL (without vmm) gets the default "firecracker" value.
        let store = StateStore::open_memory().unwrap();

        // Insert a pre-vmm row by omitting the vmm column. The DEFAULT
        // 'firecracker' set by the migration must fill it.
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO vms (id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                                  tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                                  created_at, updated_at, userdata, userdata_status, userdata_env,
                                  service_id, service_ordinal)
                 VALUES ('11111111-1111-1111-1111-111111111111', 'legacy-vm', 'stopped',
                         NULL, 1, 128, 5, NULL, NULL, NULL, '/kernel', '/rootfs',
                         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z',
                         NULL, NULL, NULL, NULL, NULL)",
                [],
            )
            .unwrap();
        }

        let fetched = store.get_vm_by_name("legacy-vm").unwrap();
        assert_eq!(
            fetched.vmm,
            BackendKind::Firecracker,
            "legacy row should default to firecracker"
        );
    }

    #[test]
    fn insert_and_get() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("test-vm");
        store.insert_vm(&rec).unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.name, "test-vm");
        assert_eq!(fetched.vcpu_count, 2);
    }

    #[test]
    fn vm_expiration_is_atomic_queryable_and_cascades_on_retire() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("ephemeral-vm");
        let expiration = VmExpirationRecord {
            vm_id: rec.id,
            owner: Some("werkt/run-123".into()),
            expires_at: jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - 1)
                .unwrap(),
        };

        store
            .insert_vm_with_expiration(&rec, Some(&expiration))
            .unwrap();

        assert_eq!(store.get_vm_expiration(rec.id).unwrap(), Some(expiration));
        assert_eq!(store.list_vm_expirations().unwrap().len(), 1);
        assert_eq!(
            store.list_expired_vm_ids(jiff::Timestamp::now()).unwrap(),
            vec![rec.id]
        );

        store.retire_vm(rec.id).unwrap();
        assert_eq!(store.get_vm_expiration(rec.id).unwrap(), None);
    }

    #[test]
    fn vm_expiration_cannot_be_attached_to_a_different_generation() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("ephemeral-vm");
        let expiration = VmExpirationRecord {
            vm_id: Uuid::new_v4(),
            owner: Some("werkt/run-123".into()),
            expires_at: jiff::Timestamp::now(),
        };

        assert!(matches!(
            store.insert_vm_with_expiration(&rec, Some(&expiration)),
            Err(StateError::VmExpirationMismatch(id)) if id == rec.id
        ));
        assert!(matches!(
            store.get_vm(rec.id),
            Err(StateError::VmNotFound(id)) if id == rec.id
        ));
    }

    #[test]
    fn clear_vm_network_resources_nulls_fields_and_keeps_record() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("crashed-vm");
        rec.state = VmLifecycleState::Stopped;
        rec.tap_device = Some("tap-crashed".into());
        rec.host_ip = Some("192.0.2.1".into());
        rec.guest_ip = Some("192.0.2.2".into());
        store.insert_vm(&rec).unwrap();

        store.clear_vm_network_resources(rec.id).unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.name, "crashed-vm", "record is kept");
        assert_eq!(fetched.state, "stopped", "non-network state preserved");
        assert!(fetched.tap_device.is_none(), "tap_device cleared");
        assert!(fetched.host_ip.is_none(), "host_ip cleared");
        assert!(fetched.guest_ip.is_none(), "guest_ip cleared");
    }

    #[test]
    fn clear_vm_network_resources_unknown_id_is_not_found() {
        let store = StateStore::open_memory().unwrap();
        let err = store
            .clear_vm_network_resources(Uuid::new_v4())
            .unwrap_err();
        assert!(matches!(err, StateError::VmNotFound(_)));
    }

    #[test]
    fn get_by_name() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("my-vm");
        store.insert_vm(&rec).unwrap();

        let fetched = store.get_vm_by_name("my-vm").unwrap();
        assert_eq!(fetched.id, rec.id);
    }

    #[test]
    fn list_vms() {
        let store = StateStore::open_memory().unwrap();
        store.insert_vm(&make_record("vm-a")).unwrap();
        store.insert_vm(&make_record("vm-b")).unwrap();

        let list = store.list_vms().unwrap();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn memory_targets_only_include_live_generations_and_keep_missing_pids() {
        let store = StateStore::open_memory().unwrap();
        for state in VmLifecycleState::ALL {
            let mut record = make_record(state.as_str());
            record.state = state;
            if state == VmLifecycleState::Paused {
                record.pid = None;
            }
            store.insert_vm(&record).unwrap();
        }
        let targets = store.live_vm_memory().unwrap();
        assert_eq!(targets.len(), 2);
        for (name, pid) in [("running", Some(1234)), ("paused", None)] {
            let id = store.get_vm_by_name(name).unwrap().id;
            let target = targets.iter().find(|t| t.id == id).unwrap();
            assert_eq!(target.pid, pid);
            assert_eq!(target.mem_size_mib, 256);
        }
    }

    #[test]
    fn count_vms_agrees_with_the_listing() {
        let store = StateStore::open_memory().unwrap();
        assert_eq!(
            store.count_vms().unwrap(),
            VmCounts {
                total: 0,
                running: 0
            }
        );

        let stopped = make_record("vm-stopped");
        let suspended = make_record("vm-suspended");
        for record in [&make_record("vm-running"), &stopped, &suspended] {
            store.insert_vm(record).unwrap();
        }
        store
            .update_vm_state(stopped.id, VmLifecycleState::Stopped)
            .unwrap();
        store
            .update_vm_state(suspended.id, VmLifecycleState::Suspended)
            .unwrap();

        let counts = store.count_vms().unwrap();
        assert_eq!(
            counts,
            VmCounts {
                total: 3,
                running: 1
            }
        );
        let listed = store.list_vms().unwrap();
        assert_eq!(counts.total as usize, listed.len());
        assert_eq!(
            counts.running as usize,
            listed
                .iter()
                .filter(|vm| vm.state == VmLifecycleState::Running)
                .count()
        );
    }

    #[test]
    fn update_state() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("state-test");
        store.insert_vm(&rec).unwrap();

        store
            .update_vm_state(rec.id, VmLifecycleState::Stopped)
            .unwrap();
        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.state, "stopped");
    }

    #[test]
    fn update_runtime_replaces_state_and_pid_atomically() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("runtime-test");
        store.insert_vm(&rec).unwrap();

        store
            .update_vm_runtime(rec.id, VmLifecycleState::Suspended, None)
            .unwrap();
        let suspended = store.get_vm(rec.id).unwrap();
        assert_eq!(suspended.state, "suspended");
        assert_eq!(suspended.pid, None);

        store
            .update_vm_runtime(rec.id, VmLifecycleState::Running, Some(5678))
            .unwrap();
        let resumed = store.get_vm(rec.id).unwrap();
        assert_eq!(resumed.state, "running");
        assert_eq!(resumed.pid, Some(5678));
    }

    #[test]
    fn mark_vm_stopped_retires_runtime_and_suspend_identity() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("retired-runtime");
        rec.state = VmLifecycleState::Suspended;
        rec.pid = Some(4242);
        rec.suspended_at = Some(jiff::Timestamp::now());
        store.insert_vm(&rec).unwrap();

        store.mark_vm_stopped(rec.id).unwrap();

        let stopped = store.get_vm(rec.id).unwrap();
        assert_eq!(stopped.state, "stopped");
        assert_eq!(stopped.pid, None);
        assert_eq!(stopped.suspended_at, None);
    }

    #[test]
    fn update_vm_guest_ip_persists() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("ip-test");
        store.insert_vm(&rec).unwrap();

        store.update_vm_guest_ip(rec.id, "192.0.2.9").unwrap();
        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.guest_ip.as_deref(), Some("192.0.2.9"));
    }

    #[test]
    fn delete_vm() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("delete-me");
        store.insert_vm(&rec).unwrap();
        store.delete_vm(rec.id).unwrap();
        assert!(store.get_vm(rec.id).is_err());
    }

    #[test]
    fn retiring_a_vm_releases_its_cid_with_the_record_deletion() {
        let store = StateStore::open_memory().unwrap();
        let cid = store.allocate_cid().unwrap();
        let mut rec = make_record("retire-me");
        rec.vsock_cid = cid;
        store.insert_vm(&rec).unwrap();

        store.retire_vm(rec.id).unwrap();

        assert!(matches!(
            store.get_vm(rec.id),
            Err(StateError::VmNotFound(_))
        ));
        assert_eq!(store.allocate_cid().unwrap(), cid);
    }

    #[test]
    fn vm_record_roundtrips_idle_policy_fields() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("idle-vm");
        rec.idle_timeout_secs = Some(1800);
        rec.suspend_ttl_secs = Some(3600);
        rec.auto_resume = false;
        rec.forked_from = None;
        store.insert_vm(&rec).unwrap();

        let got = store.get_vm_by_name("idle-vm").unwrap();
        assert_eq!(got.idle_timeout_secs, Some(1800));
        assert_eq!(got.suspend_ttl_secs, Some(3600));
        assert!(!got.auto_resume);
        assert_eq!(got.last_activity_at, rec.last_activity_at);
        assert_eq!(got.suspended_at, None);
    }

    #[test]
    fn a_conditional_stop_does_not_overwrite_a_newer_state() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("cas");
        rec.state = VmLifecycleState::Running;
        store.insert_vm(&rec).unwrap();
        let seen = store.get_vm(rec.id).unwrap();
        let at = jiff::Timestamp::now();
        store.mark_vm_suspended(rec.id, at).unwrap();
        assert!(!store.mark_vm_stopped_if_unchanged(&seen).unwrap());
        let now = store.get_vm(rec.id).unwrap();
        assert_eq!(now.state, VmLifecycleState::Suspended);
        assert_eq!(
            now.suspended_at.map(|t| t.as_second()),
            Some(at.as_second())
        );
        assert!(store.mark_vm_stopped_if_unchanged(&now).unwrap());
        let stopped = store.get_vm(rec.id).unwrap();
        assert_eq!(stopped.state, VmLifecycleState::Stopped);
        assert_eq!(stopped.suspended_at, None);
    }

    #[test]
    fn setters_update_activity_suspend_and_policy() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("s1");
        store.insert_vm(&rec).unwrap();
        let t = jiff::Timestamp::now();
        store.touch_last_activity(rec.id, t).unwrap();
        store.set_suspended_at(rec.id, Some(t)).unwrap();
        store
            .set_idle_policy(rec.id, Some(60), Some(120), true)
            .unwrap();
        let got = store.get_vm(rec.id).unwrap();
        assert_eq!(got.suspended_at.map(|d| d.as_second()), Some(t.as_second()));
        assert_eq!(got.idle_timeout_secs, Some(60));
        store.set_suspended_at(rec.id, None).unwrap();
        assert_eq!(store.get_vm(rec.id).unwrap().suspended_at, None);
    }

    #[test]
    fn count_live_forks_counts_only_non_terminal_children() {
        let store = StateStore::open_memory().unwrap();
        let src = make_record("src");
        store.insert_vm(&src).unwrap();
        let mut child = make_record("child");
        child.forked_from = Some(src.id);
        child.state = VmLifecycleState::Running;
        store.insert_vm(&child).unwrap();
        let mut dead = make_record("dead");
        dead.forked_from = Some(src.id);
        dead.state = VmLifecycleState::Stopped;
        store.insert_vm(&dead).unwrap();
        assert_eq!(store.count_live_forks_of(src.id).unwrap(), 1);
    }

    #[test]
    fn cid_allocation() {
        let store = StateStore::open_memory().unwrap();
        assert_eq!(store.allocate_cid().unwrap(), 3);
        assert_eq!(store.allocate_cid().unwrap(), 4);
        assert_eq!(store.allocate_cid().unwrap(), 5);
    }

    /// A file-backed store runs in WAL mode with synchronous=NORMAL on every
    /// pooled connection: the pragmas are per-connection, so a second
    /// connection drawn while the first is held must carry them too.
    #[test]
    fn file_store_connections_use_wal_with_normal_synchronous() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(&dir.path().join("state.db")).unwrap();

        let first = store.lock().unwrap();
        let second = store.lock().unwrap();
        for conn in [&first, &second] {
            let journal_mode: String = conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert_eq!(journal_mode, "wal");
            let synchronous: i64 = conn
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, 1, "ordinary connections must use NORMAL (1)");
        }
    }

    /// Records every `log` record emitted in this process. r2d2 reports a
    /// failed connection setup through `log::error!` and retries silently, so
    /// the records are the only surface on which a pool race shows up.
    struct RecordingLogger(Mutex<Vec<String>>);

    impl log::Log for RecordingLogger {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &log::Record<'_>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("{} {}", record.target(), record.args()));
        }

        fn flush(&self) {}
    }

    static RECORDING_LOGGER: RecordingLogger = RecordingLogger(Mutex::new(Vec::new()));

    fn install_recording_logger() -> &'static RecordingLogger {
        static INSTALLED: Once = Once::new();
        INSTALLED.call_once(|| {
            log::set_logger(&RECORDING_LOGGER).expect("no other logger in the test process");
            log::set_max_level(log::LevelFilter::Trace);
        });
        &RECORDING_LOGGER
    }

    /// Opening a fresh database while another connection holds the write lock
    /// must succeed once the lock is released, without any pooled connection
    /// failing on the way: the switch to WAL runs on one connection that
    /// retries until the lock is free, so the pool's concurrent setup never
    /// contends for it. Without that, the pool workers race each other and the
    /// writer for the switch and r2d2 logs "database is locked" per loser.
    #[test]
    fn open_waits_for_a_live_writer_without_pool_errors() {
        let logger = install_recording_logger();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");

        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let opener = {
            let path = path.clone();
            std::thread::spawn(move || StateStore::open(&path).map(drop))
        };
        std::thread::sleep(Duration::from_millis(200));
        writer.execute_batch("COMMIT").unwrap();
        drop(writer);

        opener
            .join()
            .unwrap()
            .expect("open waits for the writer to release the lock");
        let locked: Vec<String> = logger
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.contains("database is locked"))
            .cloned()
            .collect();
        assert!(
            locked.is_empty(),
            "pool connections contended for the write lock: {locked:?}"
        );
    }

    /// Once the database is open its file is in WAL mode, so configuring a
    /// further connection is a read: the pool can grow while a writer holds
    /// the lock without contending for it.
    #[test]
    fn connection_setup_on_an_open_database_does_not_need_the_write_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = StateStore::open(&path).unwrap();

        let writer = store.lock().unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut fresh = Connection::open(&path).unwrap();
        init_connection(&mut fresh).expect("connection setup must not need the write lock");
        writer.execute_batch("ROLLBACK").unwrap();
    }

    /// A path that cannot be opened is reported at once with the SQLite
    /// reason, not after the pool has waited out its connection timeout.
    #[test]
    fn open_reports_an_unusable_path_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("state.db");

        let started = Instant::now();
        let error = StateStore::open(&path)
            .map(drop)
            .expect_err("a missing directory cannot hold the database");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "open took {:?}",
            started.elapsed()
        );
        assert!(
            matches!(error, StateError::Database(_)),
            "expected the SQLite open error, got {error}"
        );
    }

    #[test]
    fn host_resource_lease_survives_restart_until_cleanup_releases_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");

        let abandoned = {
            let store = StateStore::open(&path).unwrap();
            store
                .begin_host_resource_lease("interrupted-create")
                .unwrap()
        };

        let store = StateStore::open(&path).unwrap();
        assert_eq!(
            store.list_host_resource_leases().unwrap(),
            vec![abandoned.clone()]
        );
        let next = store.begin_host_resource_lease("next-create").unwrap();
        assert_eq!(abandoned.vsock_cid, 3);
        assert_eq!(next.vsock_cid, 4, "the abandoned lease still owns CID 3");

        store.release_host_resource_lease(abandoned.id).unwrap();
        let reused = store.begin_host_resource_lease("after-cleanup").unwrap();
        assert_eq!(reused.vsock_cid, 3);
    }

    #[test]
    fn a_second_lease_for_the_same_name_is_a_conflict_that_consumes_no_cid() {
        let store = StateStore::open_memory().unwrap();
        let first = store.begin_host_resource_lease("held").unwrap();

        let err = store.begin_host_resource_lease("held").unwrap_err();
        assert!(
            matches!(&err, StateError::HostResourcesLeased(name) if name == "held"),
            "expected the lease conflict, got {err:?}"
        );

        let next = store.begin_host_resource_lease("other").unwrap();
        assert_eq!(
            next.vsock_cid,
            first.vsock_cid + 1,
            "the refused attempt must not consume a CID"
        );
        assert_eq!(store.list_host_resource_leases().unwrap().len(), 2);
    }

    #[test]
    fn host_resource_lease_records_network_identity_before_host_setup() {
        let store = StateStore::open_memory().unwrap();
        let lease = store.begin_host_resource_lease("network-owner").unwrap();

        store
            .set_host_resource_lease_network(lease.id, Some("husker3"), Some("172.20.0.2"))
            .unwrap();

        let recorded = store.list_host_resource_leases().unwrap().remove(0);
        assert_eq!(recorded.tap_device.as_deref(), Some("husker3"));
        assert_eq!(recorded.guest_ip.as_deref(), Some("172.20.0.2"));
    }

    #[test]
    fn entered_creation_lease_keeps_its_generation_and_cid_until_durable_destruction() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lease.db");
        let store = StateStore::open(&path).unwrap();
        let lease = store.begin_host_resource_lease("entered").unwrap();
        let vm_id = Uuid::new_v4();
        store
            .enter_host_resource_lease_backend(lease.id, vm_id)
            .unwrap();
        assert!(
            store
                .enter_host_resource_lease_backend(lease.id, vm_id)
                .is_err()
        );
        assert!(
            store
                .record_host_resource_lease_destruction(lease.id, Uuid::new_v4())
                .is_err()
        );
        assert!(store.release_host_resource_lease(lease.id).is_err());
        drop(store);
        let store = StateStore::open(&path).unwrap();
        let retained = store.list_host_resource_leases().unwrap().remove(0);
        assert_eq!(retained.vm_id, Some(vm_id));
        assert!(retained.backend_entered && !retained.vm_destroyed);
        assert_ne!(store.allocate_cid().unwrap(), lease.vsock_cid);
        store
            .record_host_resource_lease_destruction(lease.id, vm_id)
            .unwrap();
        store
            .record_host_resource_lease_destruction(lease.id, vm_id)
            .unwrap();
        drop(store);
        let store = StateStore::open(&path).unwrap();
        assert!(store.list_host_resource_leases().unwrap()[0].vm_destroyed);
        store.release_host_resource_lease(lease.id).unwrap();
        assert_eq!(store.allocate_cid().unwrap(), lease.vsock_cid);
    }

    #[test]
    fn migration_21_preserves_legacy_creation_leases_as_uncertain() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("legacy.db");
        drop(StateStore::open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("ALTER TABLE pools DROP COLUMN readiness;
            DROP TRIGGER creation_lease_release_requires_proof;
        DROP TRIGGER creation_lease_cannot_reenter_after_reboot;
        DROP TABLE creation_lease_boot_epochs;
        DROP TRIGGER creation_lease_planned_identity_is_immutable;
            ALTER TABLE host_resource_leases DROP COLUMN allocation_aborted;
            DROP TRIGGER creation_lease_identity_is_immutable;
            ALTER TABLE host_resource_leases DROP COLUMN vm_destroyed;
            ALTER TABLE host_resource_leases DROP COLUMN backend_entered;
            ALTER TABLE host_resource_leases DROP COLUMN vm_id;
            INSERT INTO host_resource_leases VALUES ('00000000-0000-0000-0000-000000000001','legacy',3,NULL,NULL,'2026-10-07T00:00:00Z');
            PRAGMA user_version=20;").unwrap();
        drop(conn);
        let store = StateStore::open(&path).unwrap();
        let lease = store.list_host_resource_leases().unwrap().remove(0);
        assert!(lease.backend_entered && !lease.vm_destroyed);
        assert_eq!(lease.vm_id, None);
        assert!(store.release_host_resource_lease(lease.id).is_err());
        assert!(
            store
                .enter_host_resource_lease_backend(lease.id, Uuid::new_v4())
                .is_err()
        );
    }

    #[test]
    fn committing_a_vm_atomically_transfers_its_host_resource_lease() {
        let store = StateStore::open_memory().unwrap();
        let lease = store.begin_host_resource_lease("committed-vm").unwrap();
        store
            .set_host_resource_lease_network(lease.id, Some("husker3"), Some("172.20.0.2"))
            .unwrap();
        let mut vm = make_record("committed-vm");
        vm.vsock_cid = lease.vsock_cid;
        vm.tap_device = Some("husker3".into());
        vm.guest_ip = Some("172.20.0.2".into());

        store
            .enter_host_resource_lease_backend(lease.id, vm.id)
            .unwrap();
        store
            .commit_vm_from_host_resource_lease(&vm, lease.id)
            .unwrap();

        assert_eq!(store.get_vm(vm.id).unwrap().name, "committed-vm");
        assert!(store.list_host_resource_leases().unwrap().is_empty());
        assert_eq!(
            store
                .begin_host_resource_lease("next-vm")
                .unwrap()
                .vsock_cid,
            4,
            "the committed VM, not the journal, still owns CID 3"
        );
    }

    #[test]
    fn concurrent_allocate_cid_never_duplicates() {
        // The connection pool lets allocate_cid run on multiple connections at
        // once. Its read-then-write must stay atomic (BEGIN IMMEDIATE + busy
        // timeout) so no two concurrent allocations hand out the same CID. Uses a
        // file-backed store (the 8-connection pool; open_memory is single-conn).
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(StateStore::open(&dir.path().join("cids.db")).unwrap());
        let n = 200usize;
        let handles: Vec<_> = (0..n)
            .map(|_| {
                let s = Arc::clone(&store);
                std::thread::spawn(move || s.allocate_cid().unwrap())
            })
            .collect();
        let cids: Vec<u32> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let unique: std::collections::HashSet<u32> = cids.iter().copied().collect();
        assert_eq!(
            unique.len(),
            n,
            "concurrent allocate_cid produced duplicate CIDs (race)"
        );
    }

    #[test]
    fn ensure_cid_base_raises_floor_only() {
        let store = StateStore::open_memory().unwrap();
        store.ensure_cid_base(1000).unwrap();
        assert_eq!(store.allocate_cid().unwrap(), 1000);
        assert_eq!(store.allocate_cid().unwrap(), 1001);
        // A lower base never rewinds the allocator.
        store.ensure_cid_base(5).unwrap();
        assert_eq!(store.allocate_cid().unwrap(), 1002);
        // Below the reserved floor is clamped to >= 3.
        let store2 = StateStore::open_memory().unwrap();
        store2.ensure_cid_base(0).unwrap();
        assert_eq!(store2.allocate_cid().unwrap(), 3);
        // A freed CID below the new base must not be handed out.
        let store3 = StateStore::open_memory().unwrap();
        let _ = store3.allocate_cid().unwrap(); // 3
        store3.release_cid(3).unwrap(); // freed: {3}
        store3.ensure_cid_base(1000).unwrap();
        assert_eq!(
            store3.allocate_cid().unwrap(),
            1000,
            "freed CID below base must not be returned"
        );
    }

    #[test]
    fn vm_not_found() {
        let store = StateStore::open_memory().unwrap();
        let result = store.get_vm(Uuid::new_v4());
        assert!(matches!(result, Err(StateError::VmNotFound(_))));
    }

    #[test]
    fn roundtrip_preserves_timestamps() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("ts-test");
        let original_created = rec.created_at;
        store.insert_vm(&rec).unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        // RFC3339 roundtrip loses sub-nanosecond precision, compare seconds
        assert_eq!(fetched.created_at.as_second(), original_created.as_second());
    }

    #[test]
    fn vm_not_found_by_name() {
        let store = StateStore::open_memory().unwrap();
        let result = store.get_vm_by_name("nonexistent");
        assert!(matches!(result, Err(StateError::VmNotFoundByName(_))));
    }

    // ── CID Recycling ──────────────────────────────────────────────────

    #[test]
    fn cid_release_and_reuse() {
        let store = StateStore::open_memory().unwrap();
        let cid1 = store.allocate_cid().unwrap(); // 3
        let cid2 = store.allocate_cid().unwrap(); // 4
        assert_eq!(cid1, 3);
        assert_eq!(cid2, 4);

        // Release CID 3
        store.release_cid(cid1).unwrap();

        // Next allocation reuses CID 3
        let reused = store.allocate_cid().unwrap();
        assert_eq!(reused, 3);

        // Then fresh CID 5
        let fresh = store.allocate_cid().unwrap();
        assert_eq!(fresh, 5);
    }

    #[test]
    fn cid_release_reuses_lowest() {
        let store = StateStore::open_memory().unwrap();
        let cid3 = store.allocate_cid().unwrap(); // 3
        let _cid4 = store.allocate_cid().unwrap(); // 4
        let cid5 = store.allocate_cid().unwrap(); // 5

        // Release 5 then 3
        store.release_cid(cid5).unwrap();
        store.release_cid(cid3).unwrap();

        // Lowest freed (3) is reused first
        assert_eq!(store.allocate_cid().unwrap(), 3);
        assert_eq!(store.allocate_cid().unwrap(), 5);
        // Then fresh
        assert_eq!(store.allocate_cid().unwrap(), 6);
    }

    #[test]
    fn cid_double_release_is_idempotent() {
        let store = StateStore::open_memory().unwrap();
        let cid = store.allocate_cid().unwrap();

        store.release_cid(cid).unwrap();
        // Double release should not error
        store.release_cid(cid).unwrap();

        // Only allocated once on reuse
        assert_eq!(store.allocate_cid().unwrap(), cid);
        // Next is fresh, not cid again
        assert_eq!(store.allocate_cid().unwrap(), 4);
    }

    // ── Duplicate Name ─────────────────────────────────────────────────

    #[test]
    fn duplicate_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store.insert_vm(&make_record("dup")).unwrap();

        let mut dup = make_record("dup");
        dup.id = Uuid::new_v4(); // different ID, same name
        let err = store.insert_vm(&dup).unwrap_err();
        assert!(
            matches!(err, StateError::VmAlreadyExists(ref name) if name == "dup"),
            "expected VmAlreadyExists, got: {err}"
        );
    }

    // ── Update / Delete Edge Cases ─────────────────────────────────────

    #[test]
    fn update_state_nonexistent_vm() {
        let store = StateStore::open_memory().unwrap();
        let result = store.update_vm_state(Uuid::new_v4(), VmLifecycleState::Stopped);
        assert!(matches!(result, Err(StateError::VmNotFound(_))));
    }

    #[test]
    fn delete_nonexistent_vm() {
        let store = StateStore::open_memory().unwrap();
        let result = store.delete_vm(Uuid::new_v4());
        assert!(matches!(result, Err(StateError::VmNotFound(_))));
    }

    #[test]
    fn update_state_updates_timestamp() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("ts-update");
        store.insert_vm(&rec).unwrap();

        let before = store.get_vm(rec.id).unwrap().updated_at;
        std::thread::sleep(std::time::Duration::from_millis(10));
        store
            .update_vm_state(rec.id, VmLifecycleState::Stopped)
            .unwrap();
        let after = store.get_vm(rec.id).unwrap().updated_at;

        assert!(after >= before);
    }

    // ── File-backed Store ──────────────────────────────────────────────

    #[test]
    fn file_backed_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");

        let id;
        {
            let store = StateStore::open(&db_path).unwrap();
            let rec = make_record("persistent");
            id = rec.id;
            store.insert_vm(&rec).unwrap();
        }

        // Reopen and verify data persists
        let store = StateStore::open(&db_path).unwrap();
        let fetched = store.get_vm(id).unwrap();
        assert_eq!(fetched.name, "persistent");
    }

    // ── Port Forward CRUD ─────────────────────────────────────────────

    fn make_port_forward(vm_id: Uuid, host_port: u16, guest_port: u16) -> PortForwardRecord {
        PortForwardRecord {
            id: 0,
            vm_id,
            host_port,
            guest_port,
            protocol: "tcp".into(),
            bind_addr: None,
            created_at: jiff::Timestamp::now(),
        }
    }

    #[test]
    fn port_forward_persists_bind_addr() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-bind");
        store.insert_vm(&vm).unwrap();
        let mut rec = make_port_forward(vm.id, 8080, 80);
        rec.bind_addr = Some("127.0.0.1".to_string());
        store.insert_port_forward(&rec).unwrap();
        let listed = store.list_port_forwards_for_vm(vm.id).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].bind_addr.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn clear_all_port_forwards_empties_table() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-clear");
        store.insert_vm(&vm).unwrap();
        store
            .insert_port_forward(&make_port_forward(vm.id, 8080, 80))
            .unwrap();
        store.clear_all_port_forwards().unwrap();
        assert!(store.list_port_forwards_for_vm(vm.id).unwrap().is_empty());
    }

    #[test]
    fn insert_and_list_port_forwards() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-vm");
        store.insert_vm(&vm).unwrap();

        store
            .insert_port_forward(&make_port_forward(vm.id, 8080, 80))
            .unwrap();
        store
            .insert_port_forward(&make_port_forward(vm.id, 8443, 443))
            .unwrap();

        let forwards = store.list_port_forwards_for_vm(vm.id).unwrap();
        assert_eq!(forwards.len(), 2);
        assert_eq!(forwards[0].host_port, 8080);
        assert_eq!(forwards[0].guest_port, 80);
        assert_eq!(forwards[1].host_port, 8443);
        assert_eq!(forwards[1].guest_port, 443);
    }

    #[test]
    fn duplicate_host_port_rejected() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-dup");
        store.insert_vm(&vm).unwrap();

        store
            .insert_port_forward(&make_port_forward(vm.id, 8080, 80))
            .unwrap();

        let err = store
            .insert_port_forward(&make_port_forward(vm.id, 8080, 8080))
            .unwrap_err();
        assert!(
            matches!(err, StateError::PortAlreadyForwarded(8080)),
            "expected PortAlreadyForwarded(8080), got: {err}"
        );
    }

    #[test]
    fn delete_port_forward() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-del");
        store.insert_vm(&vm).unwrap();

        store
            .insert_port_forward(&make_port_forward(vm.id, 8080, 80))
            .unwrap();
        store
            .insert_port_forward(&make_port_forward(vm.id, 9090, 90))
            .unwrap();

        store.delete_port_forward(8080).unwrap();

        let forwards = store.list_port_forwards_for_vm(vm.id).unwrap();
        assert_eq!(forwards.len(), 1);
        assert_eq!(forwards[0].host_port, 9090);
    }

    #[test]
    fn delete_port_forwards_for_vm() {
        let store = StateStore::open_memory().unwrap();
        let vm1 = make_record("pf-vm1");
        let vm2 = make_record("pf-vm2");
        store.insert_vm(&vm1).unwrap();
        store.insert_vm(&vm2).unwrap();

        store
            .insert_port_forward(&make_port_forward(vm1.id, 8080, 80))
            .unwrap();
        store
            .insert_port_forward(&make_port_forward(vm1.id, 8443, 443))
            .unwrap();
        store
            .insert_port_forward(&make_port_forward(vm2.id, 9090, 90))
            .unwrap();

        store.delete_port_forwards_for_vm(vm1.id).unwrap();

        assert!(store.list_port_forwards_for_vm(vm1.id).unwrap().is_empty());
        assert_eq!(store.list_port_forwards_for_vm(vm2.id).unwrap().len(), 1);
    }

    #[test]
    fn cascade_delete_removes_port_forwards() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-cascade");
        store.insert_vm(&vm).unwrap();

        store
            .insert_port_forward(&make_port_forward(vm.id, 8080, 80))
            .unwrap();
        store
            .insert_port_forward(&make_port_forward(vm.id, 8443, 443))
            .unwrap();

        // Deleting the VM should cascade to port_forwards
        store.delete_vm(vm.id).unwrap();

        let forwards = store.list_port_forwards_for_vm(vm.id).unwrap();
        assert!(forwards.is_empty());
    }

    #[test]
    fn list_port_forwards_empty() {
        let store = StateStore::open_memory().unwrap();
        let vm = make_record("pf-empty");
        store.insert_vm(&vm).unwrap();

        let forwards = store.list_port_forwards_for_vm(vm.id).unwrap();
        assert!(forwards.is_empty());
    }

    // ── Stale VM Reconciliation ───────────────────────────────────────

    #[test]
    fn mark_stale_vms_stopped() {
        let store = StateStore::open_memory().unwrap();

        let running = make_record("vm-running");
        store.insert_vm(&running).unwrap();
        // make_record defaults to "running" state

        let mut creating = make_record("vm-creating");
        creating.state = VmLifecycleState::Creating;
        store.insert_vm(&creating).unwrap();

        let mut paused = make_record("vm-paused");
        paused.state = VmLifecycleState::Paused;
        store.insert_vm(&paused).unwrap();

        let mut stopped = make_record("vm-stopped");
        stopped.state = VmLifecycleState::Stopped;
        store.insert_vm(&stopped).unwrap();

        let mut failed = make_record("vm-failed");
        failed.state = VmLifecycleState::Failed;
        store.insert_vm(&failed).unwrap();

        let count = store.mark_stale_vms_stopped().unwrap();
        assert_eq!(
            count, 3,
            "should mark running + creating + paused as stopped"
        );

        assert_eq!(store.get_vm(running.id).unwrap().state, "stopped");
        assert_eq!(store.get_vm(creating.id).unwrap().state, "stopped");
        assert_eq!(store.get_vm(paused.id).unwrap().state, "stopped");
        assert_eq!(store.get_vm(stopped.id).unwrap().state, "stopped");
        assert_eq!(store.get_vm(failed.id).unwrap().state, "failed");
    }

    #[test]
    fn mark_stale_vms_noop_when_none_running() {
        let store = StateStore::open_memory().unwrap();

        let mut stopped = make_record("vm-stopped");
        stopped.state = VmLifecycleState::Stopped;
        store.insert_vm(&stopped).unwrap();

        let count = store.mark_stale_vms_stopped().unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn stale_reconcile_retires_non_live_runtime_identities() {
        let store = StateStore::open_memory().unwrap();

        for state in [
            "running",
            "creating",
            "paused",
            "stopped",
            "failed",
            "suspended",
        ] {
            let mut vm = make_record(&format!("vm-{state}"));
            vm.state = state.parse().expect("test fixture uses a known VM state");
            vm.pid = Some(4242);
            store.insert_vm(&vm).unwrap();
        }

        store.mark_stale_vms_stopped().unwrap();

        for vm in store.list_vms().unwrap() {
            assert_eq!(
                vm.pid, None,
                "non-live VM '{}' in state '{}' retained a stale PID",
                vm.name, vm.state
            );
        }
    }

    #[test]
    fn suspended_vms_survive_stale_reconcile() {
        let store = StateStore::open_memory().unwrap();

        let running = make_record("vm-run");
        store.insert_vm(&running).unwrap();

        let mut suspended = make_record("vm-susp");
        suspended.state = VmLifecycleState::Suspended;
        store.insert_vm(&suspended).unwrap();

        let marked = store.mark_stale_vms_stopped().unwrap();
        assert_eq!(marked, 1, "only the running VM is marked stopped");

        assert_eq!(store.get_vm(running.id).unwrap().state, "stopped");
        assert_eq!(
            store.get_vm(suspended.id).unwrap().state,
            "suspended",
            "suspend slot must survive daemon restart"
        );
    }

    // ── Userdata ──────────────────────────────────────────────────────

    #[test]
    fn insert_and_get_with_userdata() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("ud-vm");
        rec.userdata = Some("#!/bin/sh\necho hello".into());
        rec.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&rec).unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.userdata.as_deref(), Some("#!/bin/sh\necho hello"));
        assert_eq!(fetched.userdata_status, Some(UserdataStatus::Pending));
    }

    #[test]
    fn insert_without_userdata_returns_none() {
        let store = StateStore::open_memory().unwrap();
        let rec = make_record("no-ud-vm");
        store.insert_vm(&rec).unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert!(fetched.userdata.is_none());
        assert!(fetched.userdata_status.is_none());
    }

    #[test]
    fn userdata_status_transition_is_atomic() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("ud-status");
        rec.userdata = Some("#!/bin/sh".into());
        rec.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&rec).unwrap();

        store
            .transition_userdata_status(rec.id, UserdataStatus::Pending, UserdataStatus::Running)
            .unwrap();
        assert_eq!(
            store.get_vm(rec.id).unwrap().userdata_status,
            Some(UserdataStatus::Running)
        );

        store
            .transition_userdata_status(rec.id, UserdataStatus::Running, UserdataStatus::Completed)
            .unwrap();
        assert_eq!(
            store.get_vm(rec.id).unwrap().userdata_status,
            Some(UserdataStatus::Completed)
        );
    }

    #[test]
    fn userdata_status_transition_conflict_preserves_the_winner() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("ud-status-conflict");
        rec.userdata = Some("#!/bin/sh".into());
        rec.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&rec).unwrap();

        assert!(
            store
                .transition_userdata_status(
                    rec.id,
                    UserdataStatus::Pending,
                    UserdataStatus::Running,
                )
                .unwrap()
        );
        assert!(
            !store
                .transition_userdata_status(
                    rec.id,
                    UserdataStatus::Pending,
                    UserdataStatus::Running,
                )
                .unwrap()
        );
        assert_eq!(
            store.get_vm(rec.id).unwrap().userdata_status,
            Some(UserdataStatus::Running)
        );
    }

    #[test]
    fn concurrent_userdata_claim_has_exactly_one_winner() {
        let store = std::sync::Arc::new(StateStore::open_memory().unwrap());
        let mut rec = make_record("ud-concurrent-claim");
        rec.userdata = Some("#!/bin/sh".into());
        rec.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&rec).unwrap();
        let vm_id = rec.id;

        let contenders = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(contenders));
        let mut threads = Vec::new();
        for _ in 0..contenders {
            let store = std::sync::Arc::clone(&store);
            let barrier = std::sync::Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                store
                    .transition_userdata_status(
                        vm_id,
                        UserdataStatus::Pending,
                        UserdataStatus::Running,
                    )
                    .unwrap()
            }));
        }

        let winners = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|won| *won)
            .count();
        assert_eq!(winners, 1);
        assert_eq!(
            store.get_vm(vm_id).unwrap().userdata_status,
            Some(UserdataStatus::Running)
        );
    }

    #[test]
    fn transition_userdata_status_nonexistent_vm() {
        let store = StateStore::open_memory().unwrap();
        let result = store.transition_userdata_status(
            Uuid::new_v4(),
            UserdataStatus::Pending,
            UserdataStatus::Running,
        );
        assert!(matches!(result, Err(StateError::VmNotFound(_))));
    }

    #[test]
    fn mark_stale_interrupts_running_userdata() {
        let store = StateStore::open_memory().unwrap();

        let mut rec = make_record("ud-stale");
        rec.userdata = Some("#!/bin/sh".into());
        rec.userdata_status = Some(UserdataStatus::Running);
        store.insert_vm(&rec).unwrap();

        store.mark_stale_vms_stopped().unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.state, "stopped");
        assert_eq!(fetched.userdata_status, Some(UserdataStatus::Interrupted));
    }

    #[test]
    fn mark_stale_preserves_completed_userdata() {
        let store = StateStore::open_memory().unwrap();

        let mut rec = make_record("ud-complete");
        rec.userdata = Some("#!/bin/sh".into());
        rec.userdata_status = Some(UserdataStatus::Completed);
        store.insert_vm(&rec).unwrap();

        store.mark_stale_vms_stopped().unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.userdata_status, Some(UserdataStatus::Completed));
    }

    /// The reconcile is one transaction: when its last statement fails, the
    /// rows the earlier statements touched are rolled back, so the daemon
    /// never serves from a database where a VM is stopped on paper but its
    /// script still reads `running`.
    #[test]
    fn mark_stale_rolls_back_every_update_when_one_fails() {
        let store = StateStore::open_memory().unwrap();

        let mut rec = make_record("ud-atomic");
        rec.pid = Some(4242);
        rec.userdata = Some("#!/bin/sh".into());
        rec.userdata_status = Some(UserdataStatus::Running);
        store.insert_vm(&rec).unwrap();

        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_userdata_update
                 BEFORE UPDATE OF userdata_status ON vms
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
            )
            .unwrap();

        let error = store.mark_stale_vms_stopped().unwrap_err();
        assert!(error.to_string().contains("injected failure"), "{error}");

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.state, VmLifecycleState::Running);
        assert_eq!(fetched.pid, Some(4242));
        assert_eq!(fetched.userdata_status, Some(UserdataStatus::Running));
    }

    #[test]
    fn sql_state_list_quotes_every_state_for_an_in_clause() {
        use VmLifecycleState as S;
        assert_eq!(sql_state_list([S::Running]), "'running'");
        assert_eq!(
            sql_state_list([S::Running, S::Creating, S::Paused]),
            "'running', 'creating', 'paused'"
        );
        assert_eq!(sql_state_list([]), "");
    }

    /// The schema's state guard accepts every state the enum defines. A
    /// variant added without a migration that widens the trigger would be
    /// rejected by the database at the first insert.
    #[test]
    fn database_accepts_every_vm_lifecycle_state() {
        let store = StateStore::open_memory().unwrap();
        for state in VmLifecycleState::ALL {
            let mut record = make_record(&format!("state-{state}"));
            record.state = state;
            store.insert_vm(&record).unwrap();
            assert_eq!(store.get_vm(record.id).unwrap().state, state);
            for next in VmLifecycleState::ALL {
                store.update_vm_state(record.id, next).unwrap();
            }
        }
    }

    // ── Host Groups ───────────────────────────────────────────────────

    #[test]
    fn insert_and_get_host_group() {
        let store = StateStore::open_memory().unwrap();
        let group = make_host_group("platform");
        store.insert_host_group(&group).unwrap();

        let fetched = store.get_host_group(group.id).unwrap();
        assert_eq!(fetched.name, "platform");
        assert_eq!(fetched.description.as_deref(), Some("platform group"));
    }

    #[test]
    fn get_host_group_by_name() {
        let store = StateStore::open_memory().unwrap();
        let group = make_host_group("edge");
        store.insert_host_group(&group).unwrap();

        let fetched = store.get_host_group_by_name("edge").unwrap();
        assert_eq!(fetched.id, group.id);
    }

    #[test]
    fn duplicate_host_group_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store.insert_host_group(&make_host_group("core")).unwrap();

        let dup = make_host_group("core");
        let err = store.insert_host_group(&dup).unwrap_err();
        assert!(
            matches!(err, StateError::HostGroupAlreadyExists(ref name) if name == "core"),
            "expected HostGroupAlreadyExists, got: {err}"
        );
    }

    #[test]
    fn delete_nonexistent_host_group() {
        let store = StateStore::open_memory().unwrap();
        let err = store.delete_host_group(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, StateError::HostGroupNotFound(_)));
    }

    // ── Services ──────────────────────────────────────────────────────

    #[test]
    fn insert_and_list_services() {
        let store = StateStore::open_memory().unwrap();
        let group = make_host_group("service-hosts");
        store.insert_host_group(&group).unwrap();

        store
            .insert_service(&make_service("api", Some(group.id)))
            .unwrap();
        store
            .insert_service(&make_service("worker", Some(group.id)))
            .unwrap();

        let services = store.list_services().unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].name, "api");
        assert_eq!(services[1].name, "worker");
        assert_eq!(services[0].host_group_id, Some(group.id));
    }

    #[test]
    fn get_service_by_name() {
        let store = StateStore::open_memory().unwrap();
        let service = make_service("queue", None);
        store.insert_service(&service).unwrap();

        let fetched = store.get_service_by_name("queue").unwrap();
        assert_eq!(fetched.id, service.id);
        assert_eq!(fetched.desired_instances, 1);
    }

    #[test]
    fn duplicate_service_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store.insert_service(&make_service("cache", None)).unwrap();

        let dup = make_service("cache", None);
        let err = store.insert_service(&dup).unwrap_err();
        assert!(
            matches!(err, StateError::ServiceAlreadyExists(ref name) if name == "cache"),
            "expected ServiceAlreadyExists, got: {err}"
        );
    }

    #[test]
    fn delete_nonexistent_service() {
        let store = StateStore::open_memory().unwrap();
        let err = store.delete_service(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, StateError::ServiceNotFound(_)));
    }

    #[test]
    fn update_service_desired_instances_persists() {
        let store = StateStore::open_memory().unwrap();
        let service = make_service("api", None);
        store.insert_service(&service).unwrap();

        store
            .update_service_desired_instances(service.id, 5)
            .unwrap();

        let fetched = store.get_service(service.id).unwrap();
        assert_eq!(fetched.desired_instances, 5);
    }

    #[test]
    fn update_nonexistent_service_desired_instances_returns_not_found() {
        let store = StateStore::open_memory().unwrap();
        let err = store
            .update_service_desired_instances(Uuid::new_v4(), 3)
            .unwrap_err();
        assert!(matches!(err, StateError::ServiceNotFound(_)));
    }

    #[test]
    fn deleting_host_group_nulls_service_reference() {
        let store = StateStore::open_memory().unwrap();
        let group = make_host_group("batch");
        store.insert_host_group(&group).unwrap();

        let service = make_service("etl", Some(group.id));
        store.insert_service(&service).unwrap();

        store.delete_host_group(group.id).unwrap();
        let fetched = store.get_service(service.id).unwrap();
        assert_eq!(fetched.host_group_id, None);
    }

    // ── Snapshots ─────────────────────────────────────────────────────

    #[test]
    fn insert_and_get_snapshot() {
        let store = StateStore::open_memory().unwrap();
        let snapshot = make_snapshot("base", "vm-a");
        store.insert_snapshot(&snapshot).unwrap();

        let fetched = store.get_snapshot(snapshot.id).unwrap();
        assert_eq!(fetched.name, "base");
        assert_eq!(fetched.source_vm_name, "vm-a");
    }

    #[test]
    fn get_snapshot_by_name() {
        let store = StateStore::open_memory().unwrap();
        let snapshot = make_snapshot("nightly", "vm-b");
        store.insert_snapshot(&snapshot).unwrap();

        let fetched = store.get_snapshot_by_name("nightly").unwrap();
        assert_eq!(fetched.id, snapshot.id);
    }

    #[test]
    fn list_snapshots_returns_all() {
        let store = StateStore::open_memory().unwrap();
        store
            .insert_snapshot(&make_snapshot("snap-a", "vm-a"))
            .unwrap();
        store
            .insert_snapshot(&make_snapshot("snap-b", "vm-b"))
            .unwrap();

        let snapshots = store.list_snapshots().unwrap();
        assert_eq!(snapshots.len(), 2);
    }

    #[test]
    fn duplicate_snapshot_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store
            .insert_snapshot(&make_snapshot("dup", "vm-a"))
            .unwrap();

        let err = store
            .insert_snapshot(&make_snapshot("dup", "vm-b"))
            .unwrap_err();
        assert!(
            matches!(err, StateError::SnapshotAlreadyExists(ref name) if name == "dup"),
            "expected SnapshotAlreadyExists, got: {err}"
        );
    }

    #[test]
    fn delete_nonexistent_snapshot() {
        let store = StateStore::open_memory().unwrap();
        let err = store.delete_snapshot(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, StateError::SnapshotNotFound(_)));
    }

    // ── Images ───────────────────────────────────────────────────────

    #[test]
    fn insert_and_get_image() {
        let store = StateStore::open_memory().unwrap();
        let image = make_image("ubuntu-base");
        store.insert_image(&image).unwrap();

        let fetched = store.get_image(image.id).unwrap();
        assert_eq!(fetched.name, "ubuntu-base");
        assert_eq!(fetched.format, "ext4");
    }

    #[test]
    fn get_image_by_name() {
        let store = StateStore::open_memory().unwrap();
        let image = make_image("debian-base");
        store.insert_image(&image).unwrap();

        let fetched = store.get_image_by_name("debian-base").unwrap();
        assert_eq!(fetched.id, image.id);
    }

    #[test]
    fn list_images_returns_all() {
        let store = StateStore::open_memory().unwrap();
        store.insert_image(&make_image("img-a")).unwrap();
        store.insert_image(&make_image("img-b")).unwrap();

        let images = store.list_images().unwrap();
        assert_eq!(images.len(), 2);
    }

    #[test]
    fn duplicate_image_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store.insert_image(&make_image("dup")).unwrap();

        let err = store.insert_image(&make_image("dup")).unwrap_err();
        assert!(
            matches!(err, StateError::ImageAlreadyExists(ref name) if name == "dup"),
            "expected ImageAlreadyExists, got: {err}"
        );
    }

    #[test]
    fn delete_nonexistent_image() {
        let store = StateStore::open_memory().unwrap();
        let err = store.delete_image(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, StateError::ImageNotFound(_)));
    }

    // ── Secrets ──────────────────────────────────────────────────────

    #[test]
    fn insert_and_get_secret() {
        let store = StateStore::open_memory().unwrap();
        let secret = make_secret("db-password", b"ciphertext");
        store.insert_secret(&secret).unwrap();

        let fetched = store.get_secret(secret.id).unwrap();
        assert_eq!(fetched.name, "db-password");
        assert_eq!(fetched.ciphertext, b"ciphertext");
    }

    #[test]
    fn get_secret_by_name() {
        let store = StateStore::open_memory().unwrap();
        let secret = make_secret("api-token", b"abc");
        store.insert_secret(&secret).unwrap();

        let fetched = store.get_secret_by_name("api-token").unwrap();
        assert_eq!(fetched.id, secret.id);
    }

    #[test]
    fn list_secrets_returns_all() {
        let store = StateStore::open_memory().unwrap();
        store.insert_secret(&make_secret("sec-a", b"a")).unwrap();
        store.insert_secret(&make_secret("sec-b", b"b")).unwrap();

        let secrets = store.list_secrets().unwrap();
        assert_eq!(secrets.len(), 2);
    }

    #[test]
    fn update_secret_payload_persists() {
        let store = StateStore::open_memory().unwrap();
        let secret = make_secret("rotated", b"old");
        store.insert_secret(&secret).unwrap();

        store
            .update_secret_payload(secret.id, b"new", &[1, 2, 3, 4])
            .unwrap();

        let fetched = store.get_secret(secret.id).unwrap();
        assert_eq!(fetched.ciphertext, b"new");
        assert_eq!(fetched.nonce, vec![1, 2, 3, 4]);
    }

    #[test]
    fn duplicate_secret_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store.insert_secret(&make_secret("dup", b"a")).unwrap();

        let err = store.insert_secret(&make_secret("dup", b"b")).unwrap_err();
        assert!(
            matches!(err, StateError::SecretAlreadyExists(ref name) if name == "dup"),
            "expected SecretAlreadyExists, got: {err}"
        );
    }

    #[test]
    fn delete_nonexistent_secret() {
        let store = StateStore::open_memory().unwrap();
        let err = store.delete_secret(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, StateError::SecretNotFound(_)));
    }

    // ── Service VM template ───────────────────────────────────────────

    #[test]
    fn service_template_roundtrip() {
        let store = StateStore::open_memory().unwrap();
        let mut svc = make_service("web", None);
        svc.kernel_path = "/boot/vmlinux".into();
        svc.rootfs_path = "/images/web.ext4".into();
        svc.vcpu_count = Some(2);
        svc.mem_size_mib = Some(512);
        svc.userdata = Some("echo hi".into());
        store.insert_service(&svc).unwrap();

        let got = store.get_service_by_name("web").unwrap();
        assert_eq!(got.kernel_path, "/boot/vmlinux");
        assert_eq!(got.rootfs_path, "/images/web.ext4");
        assert_eq!(got.vcpu_count, Some(2));
        assert_eq!(got.mem_size_mib, Some(512));
        assert_eq!(got.userdata.as_deref(), Some("echo hi"));
    }

    // ── Service Ordinal Index ─────────────────────────────────────────

    #[test]
    fn create_service_ordinal_index_rejects_duplicate_ordinal() {
        let store = StateStore::open_memory().unwrap();
        store.create_service_ordinal_index().unwrap();
        let sid = Uuid::new_v4();
        let mut a = make_record("web-0");
        a.service_id = Some(sid);
        a.service_ordinal = Some(0);
        store.insert_vm(&a).unwrap();

        let mut dup = make_record("web-0-dup");
        dup.service_id = Some(sid);
        dup.service_ordinal = Some(0); // same (service_id, ordinal)
        let err = store.insert_vm(&dup).unwrap_err();
        assert!(matches!(err, StateError::Database(_)));
    }

    #[test]
    fn create_service_ordinal_index_allows_null_ordinals() {
        let store = StateStore::open_memory().unwrap();
        store.create_service_ordinal_index().unwrap();
        // Two standalone VMs (NULL service_id/ordinal) must not collide under the partial index.
        store.insert_vm(&make_record("a")).unwrap();
        store.insert_vm(&make_record("b")).unwrap();
        assert_eq!(store.list_vms().unwrap().len(), 2);
    }

    // ── Service ownership tags ────────────────────────────────────────

    #[test]
    fn vm_service_tags_roundtrip() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("svc-inst");
        let sid = Uuid::new_v4();
        rec.service_id = Some(sid);
        rec.service_ordinal = Some(0);
        store.insert_vm(&rec).unwrap();

        let fetched = store.get_vm(rec.id).unwrap();
        assert_eq!(fetched.service_id, Some(sid));
        assert_eq!(fetched.service_ordinal, Some(0));
    }

    #[test]
    fn list_vms_for_service_filters_by_owner() {
        let store = StateStore::open_memory().unwrap();
        let sid = Uuid::new_v4();
        let mut a = make_record("web-0");
        a.service_id = Some(sid);
        a.service_ordinal = Some(0);
        let mut b = make_record("web-1");
        b.service_id = Some(sid);
        b.service_ordinal = Some(1);
        let standalone = make_record("other"); // no service_id
        store.insert_vm(&a).unwrap();
        store.insert_vm(&b).unwrap();
        store.insert_vm(&standalone).unwrap();

        let owned = store.list_vms_for_service(sid).unwrap();
        assert_eq!(owned.len(), 2);
        assert!(owned.iter().all(|v| v.service_id == Some(sid)));
        assert_eq!(owned[0].service_ordinal, Some(0));
        assert_eq!(owned[1].service_ordinal, Some(1));
    }

    // ── boot_mode field ───────────────────────────────────────────────

    #[test]
    fn boot_mode_migration_default_applied() {
        // A row inserted via the raw column set (no boot_mode) must read back "direct".
        let store = StateStore::open_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO vms (id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                                  tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                                  created_at, updated_at, userdata, userdata_status, userdata_env,
                                  service_id, service_ordinal, vmm)
                 VALUES ('22222222-2222-2222-2222-222222222222', 'legacy', 'stopped',
                         NULL, 1, 128, 5, NULL, NULL, NULL, '/kernel', '/rootfs',
                         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z',
                         NULL, NULL, NULL, NULL, NULL, 'qemu')",
                [],
            )
            .unwrap();
        }
        let rec = store.get_vm_by_name("legacy").unwrap();
        assert_eq!(rec.boot_mode, BootKind::DirectKernel);
    }

    // ── images.kind field ─────────────────────────────────────────────

    #[test]
    fn image_kind_migration_default_applied() {
        // A row inserted via the legacy column set (no kind column) must read
        // back "rootfs" because the migration DEFAULT backfills it.
        let store = StateStore::open_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO images (id, name, source_path, file_path, format, size_bytes, created_at)
                 VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'legacy',
                         '/tmp/source/legacy.ext4', '/tmp/husker-images/legacy.ext4',
                         'ext4', 1024, '2024-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        let fetched = store.get_image_by_name("legacy").unwrap();
        assert_eq!(fetched.kind, ImageKind::Rootfs);
    }

    #[test]
    fn cloud_image_kind_round_trips() {
        let store = StateStore::open_memory().unwrap();
        let mut image = make_image("cloud");
        image.kind = ImageKind::CloudImage;
        store.insert_image(&image).unwrap();

        assert_eq!(
            store.get_image_by_name("cloud").unwrap().kind,
            ImageKind::CloudImage
        );
    }

    #[test]
    fn insert_and_read_uefi_boot_mode() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("uefi-vm");
        rec.boot_mode = BootKind::Uefi;
        store.insert_vm(&rec).unwrap();
        assert_eq!(
            store.get_vm_by_name("uefi-vm").unwrap().boot_mode,
            BootKind::Uefi
        );
    }

    // ── cloud-image service columns ───────────────────────────────────

    #[test]
    fn service_cloud_fields_roundtrip_and_default_null() {
        let store = StateStore::open_memory().unwrap();

        // Roundtrip: Some values survive insert + fetch.
        let mut svc = make_service("cloudy", None);
        svc.cloud_image = Some("ubuntu-2404".into());
        svc.disk_size = Some(10 * 1024 * 1024 * 1024);
        svc.balloon = true;
        store.insert_service(&svc).unwrap();
        let got = store.get_service_by_name("cloudy").unwrap();
        assert_eq!(got.cloud_image.as_deref(), Some("ubuntu-2404"));
        assert_eq!(got.disk_size, Some(10 * 1024 * 1024 * 1024));
        assert!(got.balloon);

        // Legacy row: a raw insert omitting cloud_image/disk_size/balloon reads
        // back as None/None/false because of the migration DEFAULT values.
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO services
                     (id, name, desired_instances, kernel_path, rootfs_path,
                      created_at, updated_at)
                 VALUES
                     ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'legacy-svc', 1, '', '',
                      '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        let legacy = store.get_service_by_name("legacy-svc").unwrap();
        assert_eq!(
            legacy.cloud_image, None,
            "legacy row must have cloud_image = None"
        );
        assert_eq!(
            legacy.disk_size, None,
            "legacy row must have disk_size = None"
        );
        assert!(!legacy.balloon, "legacy row must have balloon = false");
    }

    // ── vms.balloon migration default ────────────────────────────────

    #[test]
    fn vm_balloon_migration_default_applied() {
        // A row inserted without the balloon column must read back as false
        // because the migration DEFAULT 0 backfills it.
        let store = StateStore::open_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO vms (id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                                  tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                                  created_at, updated_at, userdata, userdata_status, userdata_env,
                                  service_id, service_ordinal, vmm, boot_mode)
                 VALUES ('cccccccc-cccc-cccc-cccc-cccccccccccc', 'legacy-balloon', 'stopped',
                         NULL, 1, 128, 5, NULL, NULL, NULL, '/kernel', '/rootfs',
                         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z',
                         NULL, NULL, NULL, NULL, NULL, 'firecracker', 'direct')",
                [],
            )
            .unwrap();
        }
        let rec = store.get_vm_by_name("legacy-balloon").unwrap();
        assert!(
            !rec.balloon,
            "legacy VM row without balloon column must default to false"
        );
    }

    // ── Volumes ───────────────────────────────────────────────────────

    fn make_volume(name: &str, size_bytes: u64) -> VolumeRecord {
        VolumeRecord {
            id: Uuid::new_v4(),
            name: name.into(),
            file_path: format!("/var/lib/husker/volumes/{name}.img"),
            size_bytes,
            created_at: jiff::Timestamp::now(),
        }
    }

    #[test]
    fn insert_and_get_volume_by_name() {
        let store = StateStore::open_memory().unwrap();
        let vol = make_volume("data", 1024 * 1024 * 1024);
        store.insert_volume(&vol).unwrap();

        let fetched = store.get_volume_by_name("data").unwrap();
        assert_eq!(fetched.id, vol.id);
        assert_eq!(fetched.name, "data");
        assert_eq!(fetched.size_bytes, 1024 * 1024 * 1024);
        assert_eq!(fetched.file_path, "/var/lib/husker/volumes/data.img");
    }

    #[test]
    fn list_volumes_returns_all() {
        let store = StateStore::open_memory().unwrap();
        store.insert_volume(&make_volume("vol-a", 512)).unwrap();
        store.insert_volume(&make_volume("vol-b", 1024)).unwrap();

        let volumes = store.list_volumes().unwrap();
        assert_eq!(volumes.len(), 2);
        assert_eq!(volumes[0].name, "vol-a");
        assert_eq!(volumes[1].name, "vol-b");
    }

    #[test]
    fn duplicate_volume_name_rejected() {
        let store = StateStore::open_memory().unwrap();
        store.insert_volume(&make_volume("dup", 1024)).unwrap();

        let err = store.insert_volume(&make_volume("dup", 2048)).unwrap_err();
        assert!(
            matches!(err, StateError::VolumeAlreadyExists(ref name) if name == "dup"),
            "expected VolumeAlreadyExists, got: {err}"
        );
    }

    #[test]
    fn delete_volume_by_id() {
        let store = StateStore::open_memory().unwrap();
        let vol = make_volume("todel", 512);
        store.insert_volume(&vol).unwrap();
        store.delete_volume(vol.id).unwrap();

        let err = store.get_volume_by_name("todel").unwrap_err();
        assert!(matches!(err, StateError::VolumeNotFoundByName(_)));
    }

    #[test]
    fn delete_nonexistent_volume() {
        let store = StateStore::open_memory().unwrap();
        let err = store.delete_volume(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, StateError::VolumeNotFound(_)));
    }

    #[test]
    fn get_volume_by_name_not_found() {
        let store = StateStore::open_memory().unwrap();
        let err = store.get_volume_by_name("missing").unwrap_err();
        assert!(matches!(err, StateError::VolumeNotFoundByName(_)));
    }

    #[test]
    fn find_vm_by_volume_returns_attached_vm() {
        let store = StateStore::open_memory().unwrap();
        store.insert_volume(&make_volume("mydata", 512)).unwrap();

        let mut vm = make_record("vm-with-vol");
        vm.volume = Some("mydata".into());
        store.insert_vm(&vm).unwrap();

        // A standalone VM without the volume.
        store.insert_vm(&make_record("other-vm")).unwrap();

        let found = store.find_vm_by_volume("mydata").unwrap();
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(found.name, "vm-with-vol");
        assert_eq!(found.volume.as_deref(), Some("mydata"));
    }

    #[test]
    fn find_vm_by_volume_returns_none_when_unattached() {
        let store = StateStore::open_memory().unwrap();
        store.insert_vm(&make_record("standalone")).unwrap();

        let found = store.find_vm_by_volume("nonexistent-volume").unwrap();
        assert!(found.is_none());
    }

    #[test]
    fn vm_volume_field_roundtrips() {
        let store = StateStore::open_memory().unwrap();
        store
            .insert_volume(&make_volume("persistent-data", 512))
            .unwrap();
        let mut vm = make_record("vol-vm");
        vm.volume = Some("persistent-data".into());
        store.insert_vm(&vm).unwrap();

        let fetched = store.get_vm_by_name("vol-vm").unwrap();
        assert_eq!(fetched.volume.as_deref(), Some("persistent-data"));
    }

    #[test]
    fn vm_cannot_attach_a_missing_volume() {
        let store = StateStore::open_memory().unwrap();
        let mut vm = make_record("missing-volume-vm");
        vm.volume = Some("missing".into());

        let error = store.insert_vm(&vm).unwrap_err();

        assert!(matches!(
            error,
            StateError::VolumeNotFoundByName(ref name) if name == "missing"
        ));
    }

    #[test]
    fn two_vms_cannot_attach_the_same_volume() {
        let store = StateStore::open_memory().unwrap();
        store.insert_volume(&make_volume("exclusive", 512)).unwrap();
        let mut first = make_record("first-holder");
        first.volume = Some("exclusive".into());
        store.insert_vm(&first).unwrap();
        let mut second = make_record("second-holder");
        second.volume = Some("exclusive".into());

        let error = store.insert_vm(&second).unwrap_err();

        assert!(matches!(
            error,
            StateError::VolumeAttached { ref volume, ref vm }
                if volume == "exclusive" && vm == "first-holder"
        ));
    }

    #[test]
    fn concurrent_vm_inserts_have_exactly_one_volume_holder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let setup = StateStore::open(&path).unwrap();
        setup.insert_volume(&make_volume("contended", 512)).unwrap();
        drop(setup);

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let spawn = |name: &'static str| {
            let path = path.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                let store = StateStore::open(&path).unwrap();
                let mut vm = make_record(name);
                vm.volume = Some("contended".into());
                barrier.wait();
                store.insert_vm(&vm)
            })
        };
        let first = spawn("concurrent-a");
        let second = spawn("concurrent-b");
        let results = [first.join().unwrap(), second.join().unwrap()];

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(StateError::VolumeAttached { .. })))
                .count(),
            1
        );
        let store = StateStore::open(&path).unwrap();
        let holder = store.find_vm_by_volume("contended").unwrap().unwrap();
        assert!(holder.name == "concurrent-a" || holder.name == "concurrent-b");
    }

    #[test]
    fn deleting_an_attached_volume_is_atomic_and_non_destructive() {
        let store = StateStore::open_memory().unwrap();
        let volume = make_volume("in-use", 512);
        store.insert_volume(&volume).unwrap();
        let mut vm = make_record("holder");
        vm.volume = Some(volume.name.clone());
        store.insert_vm(&vm).unwrap();

        let error = store
            .delete_unattached_volume_by_name(&volume.name)
            .unwrap_err();

        assert!(matches!(
            error,
            StateError::VolumeAttached { ref volume, ref vm }
                if volume == "in-use" && vm == "holder"
        ));
        assert!(
            store.delete_volume(volume.id).is_err(),
            "the schema guard must also reject callers that bypass the atomic helper"
        );
        assert_eq!(store.get_volume_by_name("in-use").unwrap().id, volume.id);
    }

    #[test]
    fn concurrent_attach_and_delete_never_leave_a_dangling_vm() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let setup = StateStore::open(&path).unwrap();
        setup.insert_volume(&make_volume("raced", 512)).unwrap();
        drop(setup);

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let attach = {
            let path = path.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                let store = StateStore::open(&path).unwrap();
                let mut vm = make_record("raced-holder");
                vm.volume = Some("raced".into());
                barrier.wait();
                store.insert_vm(&vm)
            })
        };
        let delete = {
            let path = path.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                let store = StateStore::open(&path).unwrap();
                barrier.wait();
                store.delete_unattached_volume_by_name("raced")
            })
        };
        let attach_result = attach.join().unwrap();
        let delete_result = delete.join().unwrap();
        let store = StateStore::open(&path).unwrap();

        match (attach_result, delete_result) {
            (Ok(()), Err(StateError::VolumeAttached { volume, vm })) => {
                assert_eq!(volume, "raced");
                assert_eq!(vm, "raced-holder");
                assert!(store.get_volume_by_name("raced").is_ok());
                assert!(store.find_vm_by_volume("raced").unwrap().is_some());
            }
            (Err(StateError::VolumeNotFoundByName(volume)), Ok(deleted)) => {
                assert_eq!(volume, "raced");
                assert_eq!(deleted.name, "raced");
                assert!(matches!(
                    store.get_volume_by_name("raced"),
                    Err(StateError::VolumeNotFoundByName(_))
                ));
                assert!(store.find_vm_by_volume("raced").unwrap().is_none());
            }
            other => panic!("unexpected attach/delete outcome: {other:?}"),
        }
    }

    #[test]
    fn vm_volume_migration_default_applied() {
        // A row inserted without the volume column must read back as None
        // because the migration adds it as nullable.
        let store = StateStore::open_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO vms (id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                                  tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                                  created_at, updated_at, userdata, userdata_status, userdata_env,
                                  service_id, service_ordinal, vmm, boot_mode, balloon)
                 VALUES ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'legacy-vol', 'stopped',
                         NULL, 1, 128, 5, NULL, NULL, NULL, '/kernel', '/rootfs',
                         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z',
                         NULL, NULL, NULL, NULL, NULL, 'firecracker', 'direct', 0)",
                [],
            )
            .unwrap();
        }
        let rec = store.get_vm_by_name("legacy-vol").unwrap();
        assert!(
            rec.volume.is_none(),
            "legacy VM row without volume column must default to None"
        );
    }

    #[test]
    fn service_volume_field_roundtrips() {
        let store = StateStore::open_memory().unwrap();
        let mut svc = make_service("vol-svc", None);
        svc.volume = Some("svc-data".into());
        store.insert_service(&svc).unwrap();

        let fetched = store.get_service_by_name("vol-svc").unwrap();
        assert_eq!(fetched.volume.as_deref(), Some("svc-data"));
    }

    #[test]
    fn pool_crud_roundtrips() {
        let store = StateStore::open_memory().unwrap();
        let template = Uuid::new_v4();
        let mut template_record = make_record("web-template");
        template_record.id = template;
        template_record.state = VmLifecycleState::Suspended;
        template_record.pid = None;
        store.insert_vm(&template_record).unwrap();
        let rec = PoolRecord {
            id: Uuid::new_v4(),
            name: "web".into(),
            template_vm_id: template,
            readiness: Some(PoolReadiness {
                argv: vec!["true".into()],
                timeout_secs: 4,
            }),
            rootfs_path: "/img/base.ext4".into(),
            kernel_path: "/img/vmlinux".into(),
            initrd_path: Some("/img/initrd.gz".into()),
            vcpu_count: Some(2),
            mem_size_mib: Some(512),
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
        };
        store.insert_pool(&rec).unwrap();

        let got = store.get_pool_by_name("web").unwrap();
        assert_eq!(got.name, "web");
        assert_eq!(got.template_vm_id, template);
        assert_eq!(got.readiness, rec.readiness);
        assert_eq!(got.rootfs_path, "/img/base.ext4");
        assert_eq!(got.initrd_path.as_deref(), Some("/img/initrd.gz"));
        assert_eq!(got.vcpu_count, Some(2));
        assert_eq!(got.mem_size_mib, Some(512));
        assert_eq!(store.list_pools().unwrap().len(), 1);

        assert!(matches!(
            store.insert_pool(&rec),
            Err(StateError::PoolAlreadyExists(n)) if n == "web"
        ));

        store.delete_pool_by_name("web").unwrap();
        assert!(matches!(
            store.get_pool_by_name("web"),
            Err(StateError::PoolNotFoundByName(_))
        ));
        assert!(store.list_pools().unwrap().is_empty());
        assert!(matches!(
            store.delete_pool_by_name("web"),
            Err(StateError::PoolNotFoundByName(_))
        ));
    }

    #[test]
    fn pool_requires_an_existing_suspended_template() {
        let store = StateStore::open_memory().unwrap();
        let template_id = Uuid::new_v4();
        let now = jiff::Timestamp::now();
        let pool = PoolRecord {
            id: Uuid::new_v4(),
            name: "orphan".into(),
            template_vm_id: template_id,
            readiness: None,
            rootfs_path: "/img/base.ext4".into(),
            kernel_path: "/img/vmlinux".into(),
            initrd_path: None,
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            created_at: now,
            updated_at: now,
        };

        assert!(matches!(
            store.insert_pool(&pool),
            Err(StateError::PoolTemplateUnavailable { template, .. })
                if template == template_id
        ));

        let mut running = make_record("not-suspended");
        running.id = template_id;
        store.insert_vm(&running).unwrap();
        assert!(matches!(
            store.insert_pool(&pool),
            Err(StateError::PoolTemplateUnavailable { template, .. })
                if template == template_id
        ));
    }

    #[test]
    fn pool_template_cannot_be_reused_or_retired_directly() {
        let store = StateStore::open_memory().unwrap();
        let mut template = make_record("template");
        template.state = VmLifecycleState::Suspended;
        template.pid = None;
        store.insert_vm(&template).unwrap();
        let now = jiff::Timestamp::now();
        let first = PoolRecord {
            id: Uuid::new_v4(),
            name: "first".into(),
            template_vm_id: template.id,
            readiness: None,
            rootfs_path: template.rootfs_path.clone(),
            kernel_path: template.kernel_path.clone(),
            initrd_path: None,
            vcpu_count: Some(template.vcpu_count),
            mem_size_mib: Some(template.mem_size_mib),
            created_at: now,
            updated_at: now,
        };
        store.insert_pool(&first).unwrap();
        let mut second = first.clone();
        second.id = Uuid::new_v4();
        second.name = "second".into();

        assert!(matches!(
            store.insert_pool(&second),
            Err(StateError::PoolTemplateOwned { template: id, ref pool })
                if id == template.id && pool == "first"
        ));
        assert!(matches!(
            store.retire_vm(template.id),
            Err(StateError::PoolTemplateOwned { template: id, ref pool })
                if id == template.id && pool == "first"
        ));
        assert!(store.get_vm(template.id).is_ok());
        assert_eq!(store.get_pool_by_name("first").unwrap().id, first.id);
    }

    #[test]
    fn retiring_a_pool_template_atomically_removes_both_and_releases_its_cid() {
        let store = StateStore::open_memory().unwrap();
        let mut template = make_record("template");
        template.state = VmLifecycleState::Suspended;
        template.pid = None;
        store.insert_vm(&template).unwrap();
        let now = jiff::Timestamp::now();
        let pool = PoolRecord {
            id: Uuid::new_v4(),
            name: "aggregate".into(),
            template_vm_id: template.id,
            readiness: None,
            rootfs_path: template.rootfs_path.clone(),
            kernel_path: template.kernel_path.clone(),
            initrd_path: None,
            vcpu_count: Some(template.vcpu_count),
            mem_size_mib: Some(template.mem_size_mib),
            created_at: now,
            updated_at: now,
        };
        store.insert_pool(&pool).unwrap();

        store.retire_pool_template(pool.id, template.id).unwrap();

        assert!(matches!(
            store.get_pool_by_name("aggregate"),
            Err(StateError::PoolNotFoundByName(_))
        ));
        assert!(matches!(
            store.get_vm(template.id),
            Err(StateError::VmNotFound(_))
        ));
        assert_eq!(store.allocate_cid().unwrap(), template.vsock_cid);
    }

    #[test]
    fn service_volume_migration_default_null() {
        // A row inserted without the volume column must read back as None.
        let store = StateStore::open_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO services
                     (id, name, desired_instances, kernel_path, rootfs_path,
                      created_at, updated_at)
                 VALUES
                     ('eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee', 'legacy-vol-svc', 1, '', '',
                      '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        let fetched = store.get_service_by_name("legacy-vol-svc").unwrap();
        assert!(
            fetched.volume.is_none(),
            "legacy service row must have volume = None"
        );
    }

    // ── vms.network field ─────────────────────────────────────────────

    #[test]
    fn network_field_round_trips() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("net-vm");
        rec.network = NetworkMode::Bridged;
        store.insert_vm(&rec).unwrap();
        let fetched = store.get_vm_by_name("net-vm").unwrap();
        assert_eq!(fetched.network, NetworkMode::Bridged);
    }

    #[test]
    fn egress_policy_round_trips_without_interpretation() {
        let store = StateStore::open_memory().unwrap();
        let mut rec = make_record("egress-vm");
        rec.egress_policy =
            Some(r#"[{"destination":"203.0.113.8","protocol":"tcp","port":443}]"#.into());
        store.insert_vm(&rec).unwrap();
        let fetched = store.get_vm_by_name("egress-vm").unwrap();
        assert_eq!(fetched.egress_policy, rec.egress_policy);
    }

    #[test]
    fn network_migration_default_applied() {
        // A row inserted without the network column must read back as "nat"
        // because the migration NOT NULL DEFAULT 'nat' backfills it.
        let store = StateStore::open_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO vms (id, name, state, pid, vcpu_count, mem_size_mib, vsock_cid,
                                  tap_device, host_ip, guest_ip, kernel_path, rootfs_path,
                                  created_at, updated_at, userdata, userdata_status, userdata_env,
                                  service_id, service_ordinal, vmm, boot_mode, balloon, volume)
                 VALUES ('ffffffff-ffff-ffff-ffff-ffffffffffff', 'legacy-net', 'stopped',
                         NULL, 1, 128, 5, NULL, NULL, NULL, '/kernel', '/rootfs',
                         '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z',
                         NULL, NULL, NULL, NULL, NULL, 'firecracker', 'direct', 0, NULL)",
                [],
            )
            .unwrap();
        }
        let rec = store.get_vm_by_name("legacy-net").unwrap();
        assert_eq!(
            rec.network,
            NetworkMode::Nat,
            "legacy VM row without network column must default to nat"
        );
    }

    #[test]
    fn migrates_a_genuinely_old_on_disk_schema() {
        // A v0.2-era DB file predates the vmm/boot_mode/network/idle columns.
        // Opening it must ALTER TABLE the new columns in, backfill their
        // schema-correct defaults, and preserve the existing row - the real
        // upgrade path a user hits, which the open_memory migration tests (built by
        // the current binary) never exercise against a genuinely old file.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        let vm_id = Uuid::new_v4();

        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE vms (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    state TEXT NOT NULL DEFAULT 'creating',
                    pid INTEGER,
                    vcpu_count INTEGER NOT NULL,
                    mem_size_mib INTEGER NOT NULL,
                    vsock_cid INTEGER NOT NULL,
                    tap_device TEXT,
                    host_ip TEXT,
                    guest_ip TEXT,
                    kernel_path TEXT NOT NULL,
                    rootfs_path TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO vms (id, name, state, vcpu_count, mem_size_mib, vsock_cid,
                                  guest_ip, kernel_path, rootfs_path, created_at, updated_at)
                 VALUES (?1, 'legacy-vm', 'running', 2, 256, 7, '192.0.2.50', '/k', '/r', ?2, ?2)",
                params![vm_id.to_string(), format_timestamp(jiff::Timestamp::now())],
            )
            .unwrap();
        } // drop the raw connection so StateStore can reopen the file

        // Opening via StateStore runs migrate() against the old file.
        let store = StateStore::open(&path).unwrap();
        let vms = store.list_vms().unwrap();
        assert_eq!(vms.len(), 1, "the legacy row must survive migration");
        let vm = &vms[0];
        // Original data intact.
        assert_eq!(vm.id, vm_id);
        assert_eq!(vm.name, "legacy-vm");
        assert_eq!(vm.state, "running");
        assert_eq!(vm.vcpu_count, 2);
        assert_eq!(vm.guest_ip.as_deref(), Some("192.0.2.50"));
        // New columns backfilled with their schema-correct defaults.
        assert_eq!(vm.vmm, BackendKind::Firecracker);
        assert_eq!(vm.boot_mode, BootKind::DirectKernel);
        assert_eq!(vm.network, NetworkMode::Nat);
        assert!(vm.auto_resume, "auto_resume defaults to enabled");
        assert!(!vm.balloon, "balloon defaults to off");

        // The pre-versioning file (user_version 0) is stamped up to the baseline
        // without re-bootstrapping - the legacy row above survives, proving
        // baselining is safe on a real old database.
        let version: i64 = store
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version as u32, MIGRATIONS.last().unwrap().0);
        assert!(store.list_host_resource_leases().unwrap().is_empty());
    }

    /// Every schema object, by name, with whitespace collapsed so a migration
    /// applied by `apply_migrations` and the same SQL applied elsewhere compare
    /// equal.
    fn schema_objects(conn: &Connection) -> Vec<(String, String)> {
        let mut statement = conn
            .prepare(
                "SELECT name, sql FROM sqlite_master
                 WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get::<_, String>(1)?)))
            .unwrap()
            .map(|row| {
                let (name, sql) = row.unwrap();
                (name, sql.split_whitespace().collect::<Vec<_>>().join(" "))
            })
            .collect()
    }

    /// Rewrites a current database into the shape a pre-release
    /// execution-jobs build left behind: every job migration applied, but the
    /// boot-kind triggers still from migration 13 and the stamp one lower.
    fn stamp_as_preview_job_schema(conn: &Connection, version: u32) {
        conn.execute_batch(&format!(
            "DROP TRIGGER vm_boot_kind_must_be_known_on_insert;
             DROP TRIGGER vm_boot_kind_must_be_known_on_update;
             CREATE TRIGGER vm_boot_kind_must_be_known_on_insert
             BEFORE INSERT ON vms
             WHEN NEW.boot_mode NOT IN ('direct', 'uefi', 'efi')
             BEGIN
                 SELECT RAISE(ABORT, 'unknown VM boot kind');
             END;
             CREATE TRIGGER vm_boot_kind_must_be_known_on_update
             BEFORE UPDATE OF boot_mode ON vms
             WHEN NEW.boot_mode NOT IN ('direct', 'uefi', 'efi')
             BEGIN
                 SELECT RAISE(ABORT, 'unknown VM boot kind');
             END;
             PRAGMA user_version = {version};"
        ))
        .unwrap();
    }

    #[test]
    fn preview_job_schema_is_restamped_and_gains_the_boot_kind_migration() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("preview.db");
        let fresh_schema = schema_objects(&StateStore::open(&path).unwrap().lock().unwrap());
        stamp_as_preview_job_schema(
            &Connection::open(&path).unwrap(),
            SUPPORTED_SCHEMA_VERSION - 1,
        );

        let store = StateStore::open(&path).unwrap();
        let conn = store.lock().unwrap();
        assert_eq!(schema_version(&conn).unwrap(), SUPPORTED_SCHEMA_VERSION);
        assert_eq!(schema_objects(&conn), fresh_schema);
        drop(conn);
        let mut vm = make_record("macos-guest");
        vm.boot_mode = BootKind::MacOs;
        store.insert_vm(&vm).unwrap();
    }

    #[test]
    fn preview_restamp_leaves_released_schemas_alone() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("released.db");
        drop(StateStore::open(&path).unwrap());
        let conn = Connection::open(&path).unwrap();
        // A released database at 15 carries the macos trigger and no job
        // tables; one at 19 carries both. Neither may be restamped.
        for version in [BOOT_KIND_TRIGGER_MIGRATION, SUPPORTED_SCHEMA_VERSION - 3] {
            conn.execute_batch(&format!("PRAGMA user_version = {version};"))
                .unwrap();
            renumber_preview_job_schema(&conn).unwrap();
            assert_eq!(schema_version(&conn).unwrap(), version);
        }
        // Without job tables a missing macos trigger is not evidence of a
        // preview build, so the stamp is left for the migrations to judge.
        let version = SUPPORTED_SCHEMA_VERSION - 1;
        stamp_as_preview_job_schema(&conn, version);
        conn.execute_batch(
            "DROP TABLE execution_job_artifacts; DROP TABLE execution_job_events;
             DROP TABLE execution_jobs;",
        )
        .unwrap();
        renumber_preview_job_schema(&conn).unwrap();
        assert_eq!(schema_version(&conn).unwrap(), version);
    }

    #[test]
    fn fresh_db_reaches_the_latest_schema_version() {
        let store = StateStore::open_memory().unwrap();
        let version: i64 = store
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version as u32, MIGRATIONS.last().unwrap().0);
        assert_eq!(version as u32, SUPPORTED_SCHEMA_VERSION);
    }

    #[test]
    fn refuse_newer_schema_accepts_up_to_the_supported_version() {
        let conn = Connection::open_in_memory().unwrap();
        for version in [0, 1, 5, 6] {
            conn.execute_batch(&format!("PRAGMA user_version = {version};"))
                .unwrap();
            refuse_newer_schema(&conn, 6).unwrap();
        }
    }

    #[test]
    fn refuse_newer_schema_rejects_a_database_stamped_by_a_newer_husker() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA user_version = 7;").unwrap();
        let error = refuse_newer_schema(&conn, 6).unwrap_err();
        assert!(
            matches!(
                error,
                StateError::SchemaNewerThanBinary {
                    found: 7,
                    supported: 6
                }
            ),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("version 7"), "{message}");
        assert!(message.contains("supports (6)"), "{message}");
        assert!(message.contains("upgrade husker"), "{message}");
    }

    /// A database written by a newer husker is refused at open, before the
    /// baseline block or any migration touches it: a rolled-back binary leaves
    /// the file exactly as the newer one wrote it, rows and version included.
    #[test]
    fn open_refuses_a_database_written_by_a_newer_husker_and_leaves_it_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = StateStore::open(&path).unwrap();
        let record = make_record("from-the-future");
        store.insert_vm(&record).unwrap();
        drop(store);

        let newer = SUPPORTED_SCHEMA_VERSION + 1;
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!("PRAGMA user_version = {newer};"))
            .unwrap();

        let error = StateStore::open(&path).err().expect("open must refuse");
        assert!(
            matches!(
                error,
                StateError::SchemaNewerThanBinary { found, supported }
                    if found == newer && supported == SUPPORTED_SCHEMA_VERSION
            ),
            "{error:?}"
        );

        let conn = Connection::open(&path).unwrap();
        assert_eq!(schema_version(&conn).unwrap(), newer);
        let name: String = conn
            .query_row(
                "SELECT name FROM vms WHERE id = ?1",
                params![record.id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(name, "from-the-future");
    }

    #[test]
    fn open_accepts_a_database_at_the_supported_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let record = make_record("same-version");
        StateStore::open(&path).unwrap().insert_vm(&record).unwrap();

        let reopened = StateStore::open(&path).unwrap();
        assert_eq!(reopened.get_vm(record.id).unwrap().name, "same-version");
        assert_eq!(
            schema_version(&reopened.lock().unwrap()).unwrap(),
            SUPPORTED_SCHEMA_VERSION
        );
    }

    #[test]
    fn database_rejects_unknown_vm_lifecycle_states() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("guarded-state");
        store.insert_vm(&record).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE vms SET state = 'teleporting' WHERE id = ?1",
                params![record.id.to_string()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown VM lifecycle state"));
        assert_eq!(
            store.get_vm(record.id).unwrap().state,
            VmLifecycleState::Running
        );
    }

    #[test]
    fn row_decoder_surfaces_corrupt_vm_lifecycle_state() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("corrupt-state");
        store.insert_vm(&record).unwrap();

        // Simulate a database corrupted outside Husker by removing the guard.
        // The typed row boundary must still reject the value instead of passing
        // an unknown state into lifecycle policy.
        let conn = store.lock().unwrap();
        conn.execute_batch("DROP TRIGGER vm_state_must_be_known_on_update;")
            .unwrap();
        conn.execute(
            "UPDATE vms SET state = 'teleporting' WHERE id = ?1",
            params![record.id.to_string()],
        )
        .unwrap();
        drop(conn);

        let error = store.get_vm(record.id).unwrap_err();
        assert!(error.to_string().contains("unknown VM lifecycle state"));
    }

    #[test]
    fn database_rejects_unknown_vm_backend_kinds() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("guarded-backend");
        store.insert_vm(&record).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE vms SET vmm = 'xen' WHERE id = ?1",
                params![record.id.to_string()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown VM backend kind"));
        assert_eq!(
            store.get_vm(record.id).unwrap().vmm,
            BackendKind::Firecracker
        );
    }

    #[test]
    fn row_decoder_surfaces_corrupt_vm_backend_kind() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("corrupt-backend");
        store.insert_vm(&record).unwrap();

        // Simulate a database corrupted outside Husker by removing the guard.
        // The typed row boundary must still reject the value instead of
        // assigning capabilities to an implementation that does not exist.
        let conn = store.lock().unwrap();
        conn.execute_batch("DROP TRIGGER vm_backend_must_be_known_on_update;")
            .unwrap();
        conn.execute(
            "UPDATE vms SET vmm = 'xen' WHERE id = ?1",
            params![record.id.to_string()],
        )
        .unwrap();
        drop(conn);

        let error = store.get_vm(record.id).unwrap_err();
        assert!(error.to_string().contains("unknown backend kind 'xen'"));
    }

    #[test]
    fn every_boot_kind_round_trips_through_the_database() {
        let store = StateStore::open_memory().unwrap();
        for kind in [
            BootKind::DirectKernel,
            BootKind::Uefi,
            BootKind::Efi,
            BootKind::MacOs,
        ] {
            let mut record = make_record(&format!("boot-{kind}"));
            record.boot_mode = kind;
            store.insert_vm(&record).unwrap();
            assert_eq!(store.get_vm(record.id).unwrap().boot_mode, kind);
        }
    }

    #[test]
    fn database_rejects_unknown_vm_boot_kinds() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("guarded-boot");
        store.insert_vm(&record).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE vms SET boot_mode = 'bios' WHERE id = ?1",
                params![record.id.to_string()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown VM boot kind"));
        assert_eq!(
            store.get_vm(record.id).unwrap().boot_mode,
            BootKind::DirectKernel
        );
    }

    #[test]
    fn row_decoder_surfaces_corrupt_vm_boot_kind() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("corrupt-boot");
        store.insert_vm(&record).unwrap();

        // Simulate a database corrupted outside Husker by removing the guard.
        // The typed row boundary must reject the value instead of silently
        // assigning direct-kernel readiness or restoration policy.
        let conn = store.lock().unwrap();
        conn.execute_batch("DROP TRIGGER vm_boot_kind_must_be_known_on_update;")
            .unwrap();
        conn.execute(
            "UPDATE vms SET boot_mode = 'bios' WHERE id = ?1",
            params![record.id.to_string()],
        )
        .unwrap();
        drop(conn);

        let error = store.get_vm(record.id).unwrap_err();
        assert!(error.to_string().contains("unknown boot kind 'bios'"));
    }

    #[test]
    fn database_rejects_unknown_vm_network_modes() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("guarded-network");
        store.insert_vm(&record).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE vms SET network = 'host' WHERE id = ?1",
                params![record.id.to_string()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown VM network mode"));
        assert_eq!(store.get_vm(record.id).unwrap().network, NetworkMode::Nat);
    }

    #[test]
    fn row_decoder_surfaces_corrupt_vm_network_mode() {
        let store = StateStore::open_memory().unwrap();
        let record = make_record("corrupt-network");
        store.insert_vm(&record).unwrap();

        // Simulate a database corrupted outside Husker by removing the guard.
        // The typed row boundary must reject the value instead of letting it
        // fall through a NAT or bridge policy branch.
        let conn = store.lock().unwrap();
        conn.execute_batch("DROP TRIGGER vm_network_must_be_known_on_update;")
            .unwrap();
        conn.execute(
            "UPDATE vms SET network = 'host' WHERE id = ?1",
            params![record.id.to_string()],
        )
        .unwrap();
        drop(conn);

        let error = store.get_vm(record.id).unwrap_err();
        assert!(error.to_string().contains("unknown network mode 'host'"));
    }

    #[test]
    fn database_rejects_unknown_userdata_statuses() {
        let store = StateStore::open_memory().unwrap();
        let mut record = make_record("guarded-userdata-status");
        record.userdata = Some("#!/bin/sh".into());
        record.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&record).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE vms SET userdata_status = 'cancelled' WHERE id = ?1",
                params![record.id.to_string()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown userdata status"));
        assert_eq!(
            store.get_vm(record.id).unwrap().userdata_status,
            Some(UserdataStatus::Pending)
        );
    }

    #[test]
    fn database_rejects_invalid_userdata_status_transitions() {
        let store = StateStore::open_memory().unwrap();
        let mut record = make_record("guarded-userdata-transition");
        record.userdata = Some("#!/bin/sh".into());
        record.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&record).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE vms SET userdata_status = 'completed' WHERE id = ?1",
                params![record.id.to_string()],
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid userdata status transition")
        );
        assert_eq!(
            store.get_vm(record.id).unwrap().userdata_status,
            Some(UserdataStatus::Pending)
        );
    }

    #[test]
    fn row_decoder_surfaces_corrupt_userdata_status() {
        let store = StateStore::open_memory().unwrap();
        let mut record = make_record("corrupt-userdata-status");
        record.userdata = Some("#!/bin/sh".into());
        record.userdata_status = Some(UserdataStatus::Pending);
        store.insert_vm(&record).unwrap();

        // Simulate external database corruption. Unknown execution states
        // must fail at the typed row boundary instead of reaching retry or UI
        // policy as an unrecognized string.
        let conn = store.lock().unwrap();
        conn.execute_batch("DROP TRIGGER vm_userdata_status_must_be_known_on_update;")
            .unwrap();
        conn.execute(
            "UPDATE vms SET userdata_status = 'cancelled' WHERE id = ?1",
            params![record.id.to_string()],
        )
        .unwrap();
        drop(conn);

        let error = store.get_vm(record.id).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unknown userdata status 'cancelled'")
        );
    }

    #[test]
    fn database_rejects_unknown_image_kinds() {
        let store = StateStore::open_memory().unwrap();
        let image = make_image("guarded-image-kind");
        store.insert_image(&image).unwrap();

        let error = store
            .lock()
            .unwrap()
            .execute(
                "UPDATE images SET kind = 'disk' WHERE id = ?1",
                params![image.id.to_string()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("unknown image kind"));
        assert_eq!(store.get_image(image.id).unwrap().kind, ImageKind::Rootfs);
    }

    #[test]
    fn row_decoder_surfaces_corrupt_image_kind() {
        let store = StateStore::open_memory().unwrap();
        let image = make_image("corrupt-image-kind");
        store.insert_image(&image).unwrap();

        // Simulate an external database corruption. Catalog reads must fail
        // before an unknown artifact shape reaches validation or VM creation.
        let conn = store.lock().unwrap();
        conn.execute_batch("DROP TRIGGER image_kind_must_be_known_on_update;")
            .unwrap();
        conn.execute(
            "UPDATE images SET kind = 'disk' WHERE id = ?1",
            params![image.id.to_string()],
        )
        .unwrap();
        drop(conn);

        let error = store.get_image(image.id).unwrap_err();
        assert!(error.to_string().contains("unknown image kind 'disk'"));
    }

    #[test]
    fn volume_invariant_migration_repairs_legacy_dangling_and_duplicate_attachments() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE volumes (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE);
             CREATE TABLE vms (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL UNIQUE,
                 volume TEXT,
                 created_at TEXT NOT NULL
             );
             INSERT INTO volumes (id, name) VALUES ('volume-id', 'shared');
             INSERT INTO vms (id, name, volume, created_at) VALUES
                 ('a', 'keeper', 'shared', '2024-01-01T00:00:00Z'),
                 ('b', 'duplicate', 'shared', '2024-01-02T00:00:00Z'),
                 ('c', 'dangling', 'missing', '2024-01-03T00:00:00Z');
             PRAGMA user_version = 2;",
        )
        .unwrap();

        apply_migrations(&conn, BASELINE_SCHEMA_VERSION, &MIGRATIONS[..2]).unwrap();

        let attachments = conn
            .prepare("SELECT name, volume FROM vms ORDER BY name")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            attachments,
            vec![
                ("dangling".into(), None),
                ("duplicate".into(), None),
                ("keeper".into(), Some("shared".into())),
            ]
        );
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
                .unwrap(),
            3
        );
    }

    #[test]
    fn vm_limit_reserves_in_flight_capacity_across_connections_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = std::sync::Arc::new(StateStore::open(&path).unwrap().with_vm_limit(Some(1)));
        let barrier = std::sync::Barrier::new(2);
        let attempts = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                store.begin_host_resource_lease_for_vm("one", Uuid::new_v4())
            });
            barrier.wait();
            let b = store.begin_host_resource_lease_for_vm("two", Uuid::new_v4());
            [a.join().unwrap(), b]
        });
        assert_eq!(attempts.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            attempts
                .iter()
                .filter(|r| matches!(r, Err(StateError::VmLimitReached { used: 1, limit: 1 })))
                .count(),
            1
        );
        drop(store);
        let store = StateStore::open(&path).unwrap().with_vm_limit(Some(1));
        assert!(matches!(
            store.begin_host_resource_lease("three"),
            Err(StateError::VmLimitReached { .. })
        ));
        let winner = attempts.into_iter().find_map(Result::ok).unwrap();
        store.release_host_resource_lease(winner.id).unwrap();
        assert_eq!(
            store.begin_host_resource_lease("three").unwrap().vsock_cid,
            winner.vsock_cid
        );
    }

    #[test]
    fn pool_invariant_migration_repairs_legacy_invalid_ownership() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE vms (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL UNIQUE,
                 state TEXT NOT NULL
             );
             CREATE TABLE pools (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL UNIQUE,
                 template_vm_id TEXT NOT NULL,
                 created_at TEXT NOT NULL
             );
             INSERT INTO vms (id, name, state) VALUES
                 ('suspended-id', 'template', 'suspended'),
                 ('running-id', 'running', 'running');
             INSERT INTO pools (id, name, template_vm_id, created_at) VALUES
                 ('a', 'keeper', 'suspended-id', '2024-01-01T00:00:00Z'),
                 ('b', 'duplicate', 'suspended-id', '2024-01-02T00:00:00Z'),
                 ('c', 'dangling', 'missing-id', '2024-01-03T00:00:00Z'),
                 ('d', 'not-suspended', 'running-id', '2024-01-04T00:00:00Z');
             PRAGMA user_version = 3;",
        )
        .unwrap();

        // This intentionally minimal legacy schema contains only the tables
        // migration 4 owns. Do not couple the pool repair test to later,
        // unrelated table-specific migrations.
        apply_migrations(&conn, BASELINE_SCHEMA_VERSION, &MIGRATIONS[..3]).unwrap();

        let pools = conn
            .prepare("SELECT name, template_vm_id FROM pools ORDER BY name")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(pools, vec![("keeper".into(), "suspended-id".into())]);
        assert!(
            conn.execute(
                "UPDATE vms SET state = 'running' WHERE id = 'suspended-id'",
                [],
            )
            .is_err()
        );
        assert!(
            conn.execute("DELETE FROM vms WHERE id = 'suspended-id'", [])
                .is_err()
        );
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
                .unwrap(),
            4
        );
    }

    #[test]
    fn apply_migrations_stamps_baseline_then_applies_in_order() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER);").unwrap();
        let migrations: &[(u32, &str)] = &[
            (2, "ALTER TABLE t ADD COLUMN a TEXT"),
            (3, "ALTER TABLE t ADD COLUMN b TEXT"),
        ];
        apply_migrations(&conn, 1, migrations).unwrap();

        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 3, "version advances to the last migration");
        // Both columns exist (the INSERT would fail otherwise).
        conn.execute("INSERT INTO t (id, a, b) VALUES (1, 'x', 'y')", [])
            .unwrap();
    }

    #[test]
    fn apply_migrations_never_reruns_a_recorded_migration() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER);").unwrap();
        let m1: &[(u32, &str)] = &[(2, "ALTER TABLE t ADD COLUMN a TEXT")];
        apply_migrations(&conn, 1, m1).unwrap();
        // Re-running the same set is a no-op: migration 2 is already recorded,
        // so it is NOT re-applied (which would fail with "duplicate column a").
        apply_migrations(&conn, 1, m1).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 2);

        // Extending the set resumes from where it left off: only migration 3
        // runs; migration 2 is still skipped.
        let m2: &[(u32, &str)] = &[
            (2, "ALTER TABLE t ADD COLUMN a TEXT"),
            (3, "ALTER TABLE t ADD COLUMN b TEXT"),
        ];
        apply_migrations(&conn, 1, m2).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 3);
    }

    #[test]
    fn apply_migrations_rolls_back_a_failing_migration() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER);").unwrap();
        // Migration 2 succeeds; migration 3 is invalid SQL and must fail.
        let migrations: &[(u32, &str)] = &[
            (2, "ALTER TABLE t ADD COLUMN a TEXT"),
            (3, "THIS IS NOT VALID SQL"),
        ];
        assert!(apply_migrations(&conn, 1, migrations).is_err());
        // Migration 2 committed and its version is recorded; the failed
        // migration 3 left the version at 2 (its transaction rolled back).
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            version, 2,
            "a failed migration does not advance the version"
        );
    }
}

#[cfg(test)]
mod job_database_durability_tests {
    use super::*;

    /// Limit every already-open connection in this disposable file-backed pool.
    /// SQLite's pager, not an injected SQL trigger, must return SQLITE_FULL.
    fn page_limit(store: &StateStore, limit: u32) {
        let mut held = Vec::new();
        for _ in 0..8 {
            let connection = store.lock().unwrap();
            let actual: u32 = connection
                .query_row(&format!("PRAGMA max_page_count={limit}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(actual, limit);
            held.push(connection);
        }
    }

    fn assert_sqlite_full(error: jobs::JournalError) {
        let jobs::JournalError::Database(rusqlite::Error::SqliteFailure(code, _)) = error else {
            panic!("expected the pager's SQLITE_FULL, received {error:?}");
        };
        assert_eq!(code.code, rusqlite::ErrorCode::DiskFull);
        assert_eq!(code.extended_code, 13);
    }

    #[test]
    fn database_full_preserves_factory_receipts_and_retries_after_capacity_repair() {
        use jobs::{CollectionState, JobEvent, JobState};
        use sha2::{Digest, Sha256};
        for page_size in [512, 4096] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("full.sqlite");
            // Seed a legal page size before opening the actual production pool.
            let seed = Connection::open(&path).unwrap();
            seed.execute_batch(&format!("PRAGMA page_size={page_size}; VACUUM;"))
                .unwrap();
            drop(seed);
            let store = StateStore::open(&path).unwrap();
            let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
            let retention = deadline + jiff::SignedDuration::from_hours(1);
            let (job, fresh) = store
                .accept_job("owned", "{}", deadline, retention)
                .unwrap();
            assert!(fresh);
            let name = store.claim_job_vm(job.id).unwrap().vm_name.unwrap();
            let vm_id = Uuid::new_v4();
            store.bind_job_vm(job.id, vm_id, &name).unwrap();
            let lease = store
                .begin_host_resource_lease_for_vm(&name, vm_id)
                .unwrap();
            store
                .enter_host_resource_lease_backend(lease.id, vm_id)
                .unwrap();
            let lease = store.get_host_resource_lease(lease.id).unwrap();
            store.mark_job_running(job.id).unwrap();
            store
                .append_job_events(
                    job.id,
                    &[JobEvent {
                        sequence: 1,
                        stream: "stdout".into(),
                        data: b"committed prefix".to_vec(),
                    }],
                    false,
                )
                .unwrap();
            let staged = r#"{"receipt":"committed guest"}"#;
            store.stage_job_manifest(job.id, staged).unwrap();
            let original_artifact = b"committed artifact";
            let original_digest =
                format!("sha256:{}", hex::encode(Sha256::digest(original_artifact)));
            store
                .retain_job_artifact(
                    job.id,
                    0,
                    "results/original",
                    &original_digest,
                    original_artifact,
                )
                .unwrap();
            let stage_job = store
                .accept_job("stage-owner", "{}", deadline, retention)
                .unwrap()
                .0;
            let stage_name = store.claim_job_vm(stage_job.id).unwrap().vm_name.unwrap();
            store
                .bind_job_vm(stage_job.id, Uuid::new_v4(), &stage_name)
                .unwrap();
            store.mark_job_running(stage_job.id).unwrap();
            let pages: u32 = {
                let connection = store.lock().unwrap();
                assert_eq!(
                    connection
                        .query_row("PRAGMA page_size", [], |row| row.get::<_, u32>(0))
                        .unwrap(),
                    page_size
                );
                connection
                    .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
                    .unwrap();
                assert_eq!(
                    connection
                        .query_row("PRAGMA freelist_count", [], |row| row.get::<_, u32>(0))
                        .unwrap(),
                    0
                );
                assert_eq!(
                    connection
                        .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                        .unwrap(),
                    "wal"
                );
                connection
                    .query_row("PRAGMA page_count", [], |row| row.get(0))
                    .unwrap()
            };
            page_limit(&store, pages);
            let before = store.get_job(job.id).unwrap();
            let large = serde_json::json!({"payload": "x".repeat(60_000)}).to_string();
            assert_sqlite_full(
                store
                    .accept_job("failed-acceptance", &large, deadline, retention)
                    .unwrap_err(),
            );
            assert!(matches!(
                store.find_job_submission(
                    "failed-acceptance",
                    &format!("sha256:{}", hex::encode(Sha256::digest(large.as_bytes())))
                ),
                Err(jobs::JournalError::SubmissionNotFound)
            ));
            let replay = store
                .accept_job("owned", "{}", deadline, retention)
                .unwrap();
            assert!(!replay.1);
            assert_eq!(replay.0.id, job.id);
            assert_sqlite_full(store.stage_job_manifest(stage_job.id, &large).unwrap_err());
            assert!(store.get_job(stage_job.id).unwrap().manifest.is_none());
            assert_sqlite_full(
                store
                    .append_job_events(
                        job.id,
                        &[
                            JobEvent {
                                sequence: 2,
                                stream: "stdout".into(),
                                data: b"must roll back with batch".to_vec(),
                            },
                            JobEvent {
                                sequence: 3,
                                stream: "stderr".into(),
                                data: vec![b'x'; jobs::MAX_EVENT_BYTES],
                            },
                        ],
                        false,
                    )
                    .unwrap_err(),
            );
            let bytes = vec![b'x'; 60_000];
            let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
            assert_sqlite_full(
                store
                    .retain_job_artifact(job.id, 1, "results/next", &digest, &bytes)
                    .unwrap_err(),
            );
            let failure = serde_json::json!({"host_error": "x".repeat(
            if page_size == 512 { 512 } else { 32_000 })})
            .to_string();
            assert_sqlite_full(
                store
                    .finish_job_failure(job.id, JobState::Unknown, &failure)
                    .unwrap_err(),
            );
            let after = store.get_job(job.id).unwrap();
            assert_eq!(after.state, JobState::Running);
            assert_eq!(after.collection, CollectionState::Pending);
            assert_eq!(after.manifest, before.manifest);
            assert_eq!(after.capture_cursor, before.capture_cursor);
            assert_eq!(after.retained_bytes, before.retained_bytes);
            assert_eq!(after.vm_id, Some(vm_id));
            assert!(after.cleanup_pending && !after.vm_destroyed && !after.vm_allocation_aborted);
            assert_eq!(store.get_host_resource_lease(lease.id).unwrap(), lease);
            assert_eq!(store.job_events(job.id, 0).unwrap().events.len(), 1);
            assert_eq!(
                store.job_events(job.id, 0).unwrap().events[0].data,
                b"committed prefix"
            );
            assert_eq!(store.job_artifacts(job.id).unwrap().len(), 1);
            assert_eq!(store.job_artifact(job.id, 0).unwrap(), original_artifact);
            assert!(store.job_artifact(job.id, 1).is_err());
            // All pooled connections must remain outside any abandoned transaction.
            let mut held = Vec::new();
            for _ in 0..8 {
                let connection = store.lock().unwrap();
                assert!(connection.is_autocommit());
                held.push(connection);
            }
            drop(held);
            // One MiB of extra private database capacity, independent of page size.
            page_limit(&store, pages + 1024 * 1024 / page_size);
            let accepted = store
                .accept_job("failed-acceptance", &large, deadline, retention)
                .unwrap();
            assert!(accepted.1);
            store.stage_job_manifest(stage_job.id, &large).unwrap();
            store
                .append_job_events(
                    job.id,
                    &[JobEvent {
                        sequence: 2,
                        stream: "stdout".into(),
                        data: b"after repair".to_vec(),
                    }],
                    false,
                )
                .unwrap();
            store
                .retain_job_artifact(job.id, 1, "results/next", &digest, &bytes)
                .unwrap();
            let sealed = store
                .finish_job_failure(job.id, JobState::Unknown, &failure)
                .unwrap();
            assert_eq!(sealed.collection, CollectionState::Failed);
            let manifest: serde_json::Value =
                serde_json::from_str(sealed.manifest.as_deref().unwrap()).unwrap();
            assert_eq!(manifest["guest_result"]["receipt"], "committed guest");
            let replay = store
                .accept_job("owned", "{}", deadline, retention)
                .unwrap();
            assert_eq!(replay.0.state, JobState::Unknown);
            assert!(!replay.1);
            drop(store);
            let reopened = StateStore::open(&path).unwrap();
            assert_eq!(reopened.get_job(job.id).unwrap().manifest, sealed.manifest);
            assert_eq!(reopened.get_job(job.id).unwrap().state, JobState::Unknown);
            assert_eq!(reopened.job_events(job.id, 0).unwrap().events.len(), 2);
            assert_eq!(reopened.job_artifact(job.id, 1).unwrap(), bytes);
            assert_eq!(reopened.get_host_resource_lease(lease.id).unwrap(), lease);
            assert!(reopened.get_job(job.id).unwrap().cleanup_pending);
            let connection = reopened.lock().unwrap();
            assert_eq!(
                connection
                    .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                    .unwrap(),
                "ok"
            );
            // This fault is bounded to the private database; it does not fill a host
            // filesystem or exercise a live VM, physical WAL quota or orphan cleanup.
        }
    }

    #[test]
    fn durable_receipts_use_full_synchronous_on_every_connection() {
        let temp = tempfile::tempdir().unwrap();
        let store = StateStore::open(&temp.path().join("durable.sqlite")).unwrap();
        let mut held = Vec::new();
        for _ in 0..8 {
            let connection = store.lock_durable().unwrap();
            let synchronous: u32 = connection
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                synchronous, 2,
                "each connection must use SQLite FULL durability"
            );
            held.push(connection);
        }
    }
}

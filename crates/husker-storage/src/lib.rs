//! Storage utilities for validating kernels/rootfs images and cloning VM root disks.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tracing::warn;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("rootfs not found: {0}")]
    RootfsNotFound(PathBuf),
    #[error("kernel not found: {0}")]
    KernelNotFound(PathBuf),
    #[error("{0}")]
    InvalidKernel(String),
    #[error("invalid cloud image: {0}")]
    InvalidCloudImage(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command failed: {0}")]
    CommandFailed(String),
    #[error("volume image error: {0}")]
    VolumeImage(String),
    #[error("qemu-img error: {0}")]
    QemuImg(String),
    #[error(
        "requested disk size {requested} bytes is smaller than the source disk ({current} bytes); shrinking is not supported"
    )]
    DiskTooSmall { requested: u64, current: u64 },
}

pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Read-only available bytes for this account on an opened directory's
/// filesystem. This is neither a quota nor a reservation against other writers.
#[cfg(unix)]
pub fn available_directory_bytes(path: &Path) -> Result<u64, StorageError> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !directory.metadata()?.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "storage path is not a directory",
        )
        .into());
    }
    let mut statistics = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // Safety: valid owned fd and writable statvfs buffer, initialized on success.
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), statistics.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let statistics = unsafe { statistics.assume_init() };
    u64::try_from(u128::from(statistics.f_bavail) * u128::from(statistics.f_frsize))
        .map_err(|_| std::io::Error::other("available storage byte count overflow").into())
}

/// Everything needed to turn a catalog rootfs into a bootable private VM disk.
#[derive(Debug, Clone, Copy)]
pub struct RootDiskRequest<'a> {
    pub source: &'a Path,
    pub destination: &'a Path,
    pub size_bytes: Option<u64>,
    /// Empty when this daemon build has no embedded agent. In that case the
    /// cloned image contents are left unchanged; the private disk is writable.
    pub guest_agent: &'a [u8],
}

/// The representation required by the VMM that will attach a cloud disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudDiskFormat {
    /// Keep the source image in qcow2 form (QEMU-backed Linux hosts).
    Qcow2,
    /// Materialize a sparse raw disk (Apple Virtualization.framework).
    Raw,
}

impl CloudDiskFormat {
    /// The format name qemu-img takes for `-f` / `-O`.
    pub fn qemu_name(self) -> &'static str {
        match self {
            CloudDiskFormat::Qcow2 => "qcow2",
            CloudDiskFormat::Raw => "raw",
        }
    }
}

/// Everything needed to materialize a private cloud-image disk.
#[derive(Debug, Clone, Copy)]
pub struct CloudDiskRequest<'a> {
    pub source: &'a Path,
    pub destination: &'a Path,
    pub size_bytes: Option<u64>,
    pub format: CloudDiskFormat,
}

/// Abstraction for storage backends used to prepare VM root disks.
pub trait StorageDriver: Send + Sync {
    fn name(&self) -> &'static str;

    /// Bytes an unprivileged writer can still allocate in `directory`, the
    /// observation factory admission reserves boot and journal storage from.
    #[cfg(unix)]
    fn available_bytes(&self, directory: &Path) -> Result<u64, StorageError> {
        available_directory_bytes(directory)
    }

    fn clone_rootfs<'a>(
        &'a self,
        source: &'a Path,
        dest: &'a Path,
    ) -> StorageFuture<'a, Result<(), StorageError>>;

    /// Materialize a complete direct-kernel root disk. The boundary owns the
    /// order of cloning, offline growth, and guest-agent refresh so callers
    /// cannot accidentally boot a half-prepared artifact.
    fn prepare_root_disk<'a>(
        &'a self,
        request: RootDiskRequest<'a>,
    ) -> StorageFuture<'a, Result<Option<AgentRefresh>, StorageError>> {
        Box::pin(async move {
            match std::fs::symlink_metadata(request.destination) {
                Ok(_) => {
                    return Err(StorageError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "private root disk destination must be new",
                    )));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
            // Capture source identity BEFORE cloning so a concurrent replacement
            // of the catalog image cannot alias a cached refresh verdict.
            let source_id_before = file_identity(request.source);
            self.clone_rootfs(request.source, request.destination)
                .await?;
            let prepared = async {
                // A prepared image is sealed read-only. Cloning retains its
                // permissions, but only the fresh VM disk must be writable.
                // Do not change generic clone/export behavior or the source.
                let src_for_writable = request.source.to_owned();
                let dst_for_writable = request.destination.to_owned();
                tokio::task::spawn_blocking(move || {
                    make_private_root_disk_writable(&src_for_writable, &dst_for_writable)
                })
                .await
                .map_err(|e| {
                    StorageError::Io(std::io::Error::other(format!(
                        "make_private_root_disk_writable join error: {e}"
                    )))
                })??;
                if let Some(size) = request.size_bytes {
                    grow_rootfs_ext4(request.destination, size).await?;
                }
                if request.guest_agent.is_empty() {
                    Ok(None)
                } else {
                    let source_unchanged = source_id_before.is_some()
                        && source_id_before == file_identity(request.source);
                    if source_unchanged
                        && let Some(id) = source_id_before
                        && let Some(cached) = lookup_cached_agent_refresh(&id, request.guest_agent)
                    {
                        return Ok(Some(cached));
                    }
                    // Check whether the untouched source image has a clean
                    // journal (not `request.destination`, whose journal may
                    // have been replayed by `grow_rootfs_ext4` above). Only
                    // clean catalog images are safe to cache for future clones.
                    let source_clean =
                        matches!(ext4_needs_recovery(request.source).await, Ok(false));
                    let outcome =
                        refresh_guest_agent(request.destination, request.guest_agent).await?;
                    if source_clean
                        && source_id_before.is_some()
                        && source_id_before == file_identity(request.source)
                        && let Some(id) = source_id_before
                        && matches!(outcome, AgentRefresh::UpToDate | AgentRefresh::Absent)
                    {
                        store_cached_agent_refresh(id, request.guest_agent, outcome.clone());
                    }
                    Ok(Some(outcome))
                }
            }
            .await;
            if prepared.is_err() {
                let _ = tokio::fs::remove_file(request.destination).await;
            }
            prepared
        })
    }

    /// Materialize a complete cloud-image disk in the representation expected
    /// by its VMM. Validation and shrink rejection happen before creating the
    /// destination; any later failure removes the partial artifact.
    fn prepare_cloud_disk<'a>(
        &'a self,
        request: CloudDiskRequest<'a>,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            validate_cloud_image(request.source)?;
            if let Some(requested) = request.size_bytes {
                let current = qcow2_virtual_size(request.source).await?;
                if requested < current {
                    return Err(StorageError::DiskTooSmall { requested, current });
                }
            }
            if let Some(parent) = request.destination.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if request.destination.exists() {
                return Err(StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "destination disk already exists: {}",
                        request.destination.display()
                    ),
                )));
            }

            let materialized = match request.format {
                CloudDiskFormat::Qcow2 => {
                    self.clone_rootfs(request.source, request.destination).await
                }
                CloudDiskFormat::Raw => {
                    let source = request.source.to_owned();
                    let destination = request.destination.to_owned();
                    match tokio::task::spawn_blocking(move || {
                        convert_qcow2_to_raw(&source, &destination)
                    })
                    .await
                    {
                        Ok(result) => result,
                        Err(error) => Err(StorageError::QemuImg(format!(
                            "spawn_blocking join error: {error}"
                        ))),
                    }
                }
            };
            if let Err(error) = materialized {
                // A concurrent creator may win after the existence check. Its
                // AlreadyExists destination is not ours to remove.
                let preserves_existing = matches!(
                    &error,
                    StorageError::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists
                );
                if !preserves_existing {
                    let _ = tokio::fs::remove_file(request.destination).await;
                }
                return Err(error);
            }

            let prepared = async {
                if let Some(size) = request.size_bytes {
                    resize_disk(request.destination, request.format, size).await?;
                }
                Ok(())
            }
            .await;
            if prepared.is_err() {
                let _ = tokio::fs::remove_file(request.destination).await;
            }
            prepared
        })
    }
}

/// Default local storage driver backed by reflink-or-copy filesystem cloning.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalStorageDriver;

impl StorageDriver for LocalStorageDriver {
    fn name(&self) -> &'static str {
        "local-reflink"
    }

    fn clone_rootfs<'a>(
        &'a self,
        source: &'a Path,
        dest: &'a Path,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move { clone_rootfs_impl(source, dest).await })
    }
}

pub fn default_storage_driver() -> Arc<dyn StorageDriver> {
    Arc::new(LocalStorageDriver)
}

#[cfg(unix)]
type FileIdentity = (u64, u64, u64, std::time::SystemTime);
#[cfg(not(unix))]
type FileIdentity = (u64, std::time::SystemTime);

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((meta.dev(), meta.ino(), meta.len(), mtime))
}

#[cfg(not(unix))]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((meta.len(), mtime))
}

type AgentRefreshCache =
    std::sync::Mutex<std::collections::HashMap<FileIdentity, (Vec<u8>, AgentRefresh)>>;

fn agent_refresh_cache() -> &'static AgentRefreshCache {
    static CACHE: std::sync::OnceLock<AgentRefreshCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn lookup_cached_agent_refresh(id: &FileIdentity, agent: &[u8]) -> Option<AgentRefresh> {
    let guard = agent_refresh_cache().lock().ok()?;
    let (cached_agent, outcome) = guard.get(id)?;
    (cached_agent.as_slice() == agent).then(|| outcome.clone())
}

fn store_cached_agent_refresh(id: FileIdentity, agent: &[u8], outcome: AgentRefresh) {
    if let Ok(mut guard) = agent_refresh_cache().lock() {
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(id, (agent.to_vec(), outcome));
    }
}

#[cfg(unix)]
fn make_private_root_disk_writable(source: &Path, path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    let source_metadata = std::fs::metadata(source)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || (metadata.dev(), metadata.ino()) == (source_metadata.dev(), source_metadata.ino())
    {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private root disk must be an owned regular file with one link",
        )));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn make_private_root_disk_writable(_source: &Path, _path: &Path) -> Result<(), StorageError> {
    Err(StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "private writable root disks require Unix permissions",
    )))
}

/// Manages rootfs images and kernel files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Base directory for bulk, reflink-participating data (images, vms, volumes,
    /// suspend, kernels). Becomes a dedicated mount after `setup storage`.
    pub data_dir: PathBuf,
    /// Directory for the live state DB, runtime sockets, and the daemon lock.
    /// Defaults equal to `data_dir`; relocated by `setup storage`.
    pub state_dir: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        let data_dir = PathBuf::from("/var/lib/husker");
        Self {
            state_dir: data_dir.clone(),
            data_dir,
        }
    }
}

impl StorageConfig {
    pub fn images_dir(&self) -> PathBuf {
        self.data_dir.join("images")
    }

    pub fn kernels_dir(&self) -> PathBuf {
        self.data_dir.join("kernels")
    }

    pub fn vm_dir(&self, vm_name: &str) -> PathBuf {
        self.data_dir.join("vms").join(vm_name)
    }

    pub fn volumes_dir(&self) -> PathBuf {
        self.data_dir.join("volumes")
    }

    pub fn vms_dir(&self) -> PathBuf {
        self.data_dir.join("vms")
    }

    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join("husker.db")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.state_dir.join("run")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.state_dir.join("husker.lock")
    }

    pub fn sentinel_path(&self) -> PathBuf {
        self.data_dir.join(".husker-storage-volume")
    }
}

/// Create a copy-on-write clone of a rootfs for a VM.
///
/// Uses reflink (clonefile on macOS/APFS, FICLONE on Linux/btrfs/XFS) when the
/// filesystem supports it, falling back to a regular copy otherwise.
pub async fn clone_rootfs(source: &Path, dest: &Path) -> Result<(), StorageError> {
    let driver = LocalStorageDriver;
    driver.clone_rootfs(source, dest).await
}

/// Clone `source` to the new file `dest`. Returns `None` when the reflink
/// (copy-on-write) clone succeeded and `Some(bytes)` when it fell back to a
/// full byte copy because the filesystem lacks reflink support (e.g. ext4).
///
/// A failed copy can leave a partial `dest` that a later operation would
/// mistake for a valid rootfs, so it is removed here: the blocking copy keeps
/// running when the async caller is dropped, and nobody else would clean up. A
/// file that was there before is not ours to touch (`export_image` clones to
/// paths the user chose), whatever makes the clone fail.
fn clone_file(source: &Path, dest: &Path) -> std::io::Result<Option<u64>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    // Checked before anything opens the source: a device such as `/dev/zero` has
    // no end to copy to, opening a FIFO waits for a writer, and a reflink of a
    // directory copies the whole tree on macOS.
    let metadata = std::fs::metadata(source)?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", source.display()),
        ));
    }

    // Both ways create `dest` exclusively, so two clones to one path cannot
    // write to, or clean up, each other's file.
    match reflink_copy::reflink(source, dest) {
        Ok(()) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Err(error),
        Err(_) => {}
    }
    let mut from = std::fs::File::open(source)?;
    let permissions = metadata.permissions();
    // Created with the source's mode, so a private image is never readable to
    // others while it is being copied.
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(permissions.mode())
        .open(dest)?;
    std::io::copy(&mut from, &mut to)
        .and_then(|bytes| {
            to.set_permissions(permissions)?;
            Ok(Some(bytes))
        })
        .inspect_err(|_| {
            let _ = std::fs::remove_file(dest);
        })
}

async fn clone_rootfs_impl(source: &Path, dest: &Path) -> Result<(), StorageError> {
    if !source.exists() {
        return Err(StorageError::RootfsNotFound(source.to_owned()));
    }

    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let src = source.to_owned();
    let dst = dest.to_owned();
    let copied = tokio::task::spawn_blocking(move || clone_file(&src, &dst))
        .await
        .map_err(|error| StorageError::CommandFailed(format!("spawn_blocking join: {error}")))??;

    if should_warn_reflink_fallback(copied, &REFLINK_FALLBACK_WARNED) {
        warn!(
            dest = %dest.display(),
            bytes = copied.unwrap_or(0),
            "rootfs clone fell back to a full byte copy: the data directory's filesystem \
             does not support reflink (copy-on-write), so every microVM pays a full copy of \
             the rootfs image. Host the data directory on XFS or btrfs for instant clones."
        );
    }

    Ok(())
}

/// Static guard so the reflink-fallback warning is emitted at most once per
/// process rather than on every clone.
static REFLINK_FALLBACK_WARNED: AtomicBool = AtomicBool::new(false);

/// Decide whether to emit the reflink-fallback warning.
///
/// Returns `true` at most once for a given `warned` flag, and only when the
/// clone fell back to a full copy (`copied` is `Some`). A reflink success
/// (`None`) never warns.
fn should_warn_reflink_fallback(copied: Option<u64>, warned: &AtomicBool) -> bool {
    if copied.is_none() {
        return false;
    }
    // The first caller to flip false -> true wins the single warning.
    warned
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// Result of probing whether a data directory supports copy-on-write clones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReflinkStatus {
    /// The filesystem performed a copy-on-write reflink clone.
    Supported,
    /// The clone fell back to a full byte copy (e.g. ext4).
    FullCopy,
}

/// Counter for unique probe file names within a process.
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Probe whether cloning from `images_dir` to `vms_dir` reflinks or falls back
/// to a full copy, by performing a real `reflink_or_copy` between the two dirs.
///
/// Creates the dirs if missing and removes both temp files before returning.
/// This exercises the exact production clone mechanism, so the verdict cannot
/// diverge from real `clone_rootfs` behavior.
pub fn probe_reflink(images_dir: &Path, vms_dir: &Path) -> std::io::Result<ReflinkStatus> {
    std::fs::create_dir_all(images_dir)?;
    std::fs::create_dir_all(vms_dir)?;
    let seq = PROBE_SEQ.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let src = images_dir.join(format!(".husker-reflink-probe-{pid}-{seq}.src"));
    let dst = vms_dir.join(format!(".husker-reflink-probe-{pid}-{seq}.dst"));
    std::fs::write(&src, b"husker reflink probe")?;
    let result = reflink_copy::reflink_or_copy(&src, &dst);
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
    match result {
        // None => reflink succeeded; Some(bytes) => fell back to a full copy.
        Ok(None) => Ok(ReflinkStatus::Supported),
        Ok(Some(_)) => Ok(ReflinkStatus::FullCopy),
        Err(e) => Err(e),
    }
}

/// Grow a disk image to `new_size_bytes` using `qemu-img resize`.
///
/// Used for cloud-image VMs: clone the base qcow2 (via `clone_rootfs`) then grow it
/// so cloud-init's growpart/resizefs can expand the guest filesystem on first boot.
/// `qemu-img resize` only grows by default; pass a size >= the image's virtual size.
///
/// The format is named explicitly: left to probe, qemu-img would treat a raw
/// disk whose first bytes look like a qcow2 header as qcow2 and open whatever
/// backing file that header names.
pub async fn resize_disk(
    path: &Path,
    format: CloudDiskFormat,
    new_size_bytes: u64,
) -> Result<(), StorageError> {
    if matches!(format, CloudDiskFormat::Raw) {
        if !new_size_bytes.is_multiple_of(512) {
            return Err(StorageError::CommandFailed(format!(
                "resize raw disk {} failed: size {new_size_bytes} is not a multiple of 512 bytes",
                path.display()
            )));
        }
        let path = path.to_owned();
        return tokio::task::spawn_blocking(move || {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(|e| {
                    StorageError::CommandFailed(format!(
                        "resize raw disk {} failed: {e}",
                        path.display()
                    ))
                })?;
            let current = file.metadata()?.len();
            if new_size_bytes < current {
                return Err(StorageError::CommandFailed(format!(
                    "refusing to shrink raw disk {} from {current} to {new_size_bytes} bytes",
                    path.display()
                )));
            }
            file.set_len(new_size_bytes)?;
            Ok(())
        })
        .await
        .map_err(|e| StorageError::CommandFailed(format!("resize_disk join error: {e}")))?;
    }
    let output = tokio::process::Command::new("qemu-img")
        .args(["resize", "-f", format.qemu_name()])
        .arg(path)
        // qemu-img interprets a bare integer (no suffix) as a byte count.
        .arg(new_size_bytes.to_string())
        .output()
        .await
        .map_err(StorageError::Io)?;
    if !output.status.success() {
        return Err(StorageError::CommandFailed(format!(
            "qemu-img resize {} {new_size_bytes} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// The e2fsprogs tools husker invokes on the host: `e2fsck` and `resize2fs`
/// grow rootfs images and replay pending journals, `debugfs` refreshes the
/// guest agent inside a rootfs clone, and `mkfs.ext4` formats volumes and OCI
/// imports.
pub const E2FSPROGS_TOOLS: [&str; 4] = ["e2fsck", "resize2fs", "debugfs", "mkfs.ext4"];

/// Directories searched for e2fsprogs tools after `PATH`.
///
/// Homebrew installs e2fsprogs keg-only because its `fsck` would shadow the
/// system one, so on macOS the tools exist without ever being on a shell's
/// PATH, let alone a daemon's. Linux distributions keep them in sbin
/// directories that an unprivileged user's PATH often omits.
#[cfg(target_os = "macos")]
const E2FSPROGS_FALLBACK_DIRS: &[&str] = &[
    "/opt/homebrew/opt/e2fsprogs/sbin",
    "/usr/local/opt/e2fsprogs/sbin",
];
#[cfg(not(target_os = "macos"))]
const E2FSPROGS_FALLBACK_DIRS: &[&str] = &["/usr/local/sbin", "/usr/sbin", "/sbin"];

/// How to get e2fsprogs on this platform, appended to every "not runnable"
/// error so the operator does not have to look up the package name.
#[cfg(target_os = "macos")]
const E2FSPROGS_INSTALL_HINT: &str = "install it with `brew install e2fsprogs`";
#[cfg(not(target_os = "macos"))]
const E2FSPROGS_INSTALL_HINT: &str = "install the e2fsprogs package";

/// Find the executable `name` in the directories of `path` (a `PATH`-style
/// list), then in `fallback_dirs`, in that order. Only a regular file with an
/// execute bit counts, so a directory or a data file of the same name is
/// skipped rather than reported as the tool.
fn locate_tool(
    name: &str,
    path: Option<&std::ffi::OsStr>,
    fallback_dirs: &[&str],
) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let on_path = path.map(std::env::split_paths).into_iter().flatten();
    let fallbacks = fallback_dirs.iter().map(PathBuf::from);
    on_path
        .chain(fallbacks)
        .map(|dir| dir.join(name))
        .find(|candidate| {
            std::fs::metadata(candidate)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        })
}

/// Where the e2fsprogs tool `name` is installed on this host: the first match
/// on the process `PATH`, else in [`E2FSPROGS_FALLBACK_DIRS`].
pub fn find_e2fsprogs_tool(name: &str) -> Option<PathBuf> {
    locate_tool(
        name,
        std::env::var_os("PATH").as_deref(),
        E2FSPROGS_FALLBACK_DIRS,
    )
}

/// The program to spawn for the e2fsprogs tool `name`: its resolved path when
/// it is installed, else the bare name, so that spawning a missing tool fails
/// with the `NotFound` error the call sites turn into an install hint.
fn e2fsprogs_tool(name: &str) -> PathBuf {
    find_e2fsprogs_tool(name).unwrap_or_else(|| PathBuf::from(name))
}

/// The message for an e2fsprogs tool that could not be started: which tool,
/// why it was needed, the spawn error, and how to install it here.
fn e2fsprogs_not_runnable(tool: &str, purpose: &str, error: &std::io::Error) -> String {
    format!("{tool} not runnable ({error}); {purpose} needs e2fsprogs, {E2FSPROGS_INSTALL_HINT}")
}

/// Grow a raw ext4 rootfs image to `new_size_bytes` offline.
///
/// Used for plain-rootfs VMs (`--disk-size` with a catalog/OCI image), which
/// have no cloud-init to grow the filesystem on first boot: extend the file
/// (sparse, so the growth costs no host disk until written), then run
/// `e2fsck -fp` + `resize2fs` to grow the filesystem into it. Both tools ship
/// in e2fsprogs, the same package that provides the `mkfs.ext4` used at
/// import time. Shrinking is refused.
pub async fn grow_rootfs_ext4(path: &Path, new_size_bytes: u64) -> Result<(), StorageError> {
    let current = tokio::fs::metadata(path)
        .await
        .map_err(StorageError::Io)?
        .len();
    if new_size_bytes < current {
        return Err(StorageError::DiskTooSmall {
            requested: new_size_bytes,
            current,
        });
    }
    if new_size_bytes == current {
        return Ok(());
    }
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .await
        .map_err(StorageError::Io)?;
    file.set_len(new_size_bytes)
        .await
        .map_err(StorageError::Io)?;
    drop(file);

    // resize2fs refuses a filesystem that has not been checked since its last
    // mount; -f forces the check, -p auto-fixes. Exit code 1 means "errors
    // corrected", which is fine for a freshly cloned image.
    let fsck = tokio::process::Command::new(e2fsprogs_tool("e2fsck"))
        .arg("-fp")
        .arg(path)
        .output()
        .await
        .map_err(|e| {
            StorageError::CommandFailed(e2fsprogs_not_runnable(
                "e2fsck",
                "growing a rootfs image",
                &e,
            ))
        })?;
    if !matches!(fsck.status.code(), Some(0) | Some(1)) {
        return Err(StorageError::CommandFailed(format!(
            "e2fsck {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&fsck.stderr).trim()
        )));
    }
    let resize = tokio::process::Command::new(e2fsprogs_tool("resize2fs"))
        .arg(path)
        .output()
        .await
        .map_err(|e| {
            StorageError::CommandFailed(e2fsprogs_not_runnable(
                "resize2fs",
                "growing a rootfs image",
                &e,
            ))
        })?;
    if !resize.status.success() {
        return Err(StorageError::CommandFailed(format!(
            "resize2fs {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&resize.stderr).trim()
        )));
    }
    Ok(())
}

/// Outcome of [`replay_ext4_journal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalReplay {
    /// The filesystem had no pending journal; the image was not written.
    Clean,
    /// A pending journal was replayed into the filesystem.
    Replayed,
}

/// Whether the superblock of the ext4 image at `path` carries
/// `needs_recovery`, i.e. holds a journal the kernel would replay on mount.
///
/// Reads the primary ext4 superblock directly at offset 1024 (magic `0xEF53`
/// at `+0x38`, `EXT3_FEATURE_INCOMPAT_RECOVER = 0x0004` in `s_feature_incompat`
/// at `+0x60`) without spawning `dumpe2fs`. A filesystem whose superblock
/// cannot be validated is an error, never "clean".
async fn ext4_needs_recovery(path: &Path) -> Result<bool, StorageError> {
    const EXT4_SUPERBLOCK_OFFSET: u64 = 1024;
    const EXT4_SUPER_MAGIC: u16 = 0xEF53;
    const EXT4_MAGIC_OFFSET: usize = 0x38;
    const EXT4_FEATURE_INCOMPAT_OFFSET: usize = 0x60;
    const EXT3_FEATURE_INCOMPAT_RECOVER: u32 = 0x0004;

    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(&path).map_err(|e| {
            StorageError::CommandFailed(format!(
                "could not read the ext4 superblock of {}: {e}",
                path.display()
            ))
        })?;
        file.seek(SeekFrom::Start(EXT4_SUPERBLOCK_OFFSET))
            .map_err(|e| {
                StorageError::CommandFailed(format!(
                    "could not read the ext4 superblock of {}: {e}",
                    path.display()
                ))
            })?;
        let mut sb = [0u8; 128];
        file.read_exact(&mut sb).map_err(|e| {
            StorageError::CommandFailed(format!(
                "could not read the ext4 superblock of {}: {e}",
                path.display()
            ))
        })?;
        let magic = u16::from_le_bytes([sb[EXT4_MAGIC_OFFSET], sb[EXT4_MAGIC_OFFSET + 1]]);
        if magic != EXT4_SUPER_MAGIC {
            return Err(StorageError::CommandFailed(format!(
                "could not read the ext4 superblock of {}: invalid magic 0x{magic:04x} (expected 0x{EXT4_SUPER_MAGIC:04x})",
                path.display()
            )));
        }
        let incompat = u32::from_le_bytes([
            sb[EXT4_FEATURE_INCOMPAT_OFFSET],
            sb[EXT4_FEATURE_INCOMPAT_OFFSET + 1],
            sb[EXT4_FEATURE_INCOMPAT_OFFSET + 2],
            sb[EXT4_FEATURE_INCOMPAT_OFFSET + 3],
        ]);
        Ok((incompat & EXT3_FEATURE_INCOMPAT_RECOVER) != 0)
    })
    .await
    .map_err(|e| StorageError::CommandFailed(format!("ext4_needs_recovery join error: {e}")))?
}

/// Replay a pending ext4 journal into the image at `path`.
///
/// A guest that is stopped without unmounting its root filesystem leaves
/// committed transactions in the journal that were never written to their
/// home blocks. The kernel replays them at the next mount, so anything that
/// reads or edits the image offline before then (debugfs, a digest) sees a
/// filesystem the guest will never see: an offline edit can be silently
/// overwritten by the replay, and a digest names bytes that change on first
/// boot. Replaying here first is exactly what the next mount would do.
///
/// Only an image that carries `needs_recovery` is written; a clean one keeps
/// its bytes, so a digest taken before and after agrees.
pub async fn replay_ext4_journal(path: &Path) -> Result<JournalReplay, StorageError> {
    if !ext4_needs_recovery(path).await? {
        return Ok(JournalReplay::Clean);
    }
    let fsck = tokio::process::Command::new(e2fsprogs_tool("e2fsck"))
        .arg("-y")
        .arg("-E")
        .arg("journal_only")
        .arg(path)
        .output()
        .await
        .map_err(|e| {
            StorageError::CommandFailed(e2fsprogs_not_runnable(
                "e2fsck",
                "replaying an ext4 journal",
                &e,
            ))
        })?;
    // Exit code 1 means "errors corrected", which is what a replay reports.
    if !matches!(fsck.status.code(), Some(0) | Some(1)) {
        return Err(StorageError::CommandFailed(format!(
            "e2fsck could not replay the journal of {}: {}",
            path.display(),
            String::from_utf8_lossy(&fsck.stderr).trim()
        )));
    }
    if ext4_needs_recovery(path).await? {
        return Err(StorageError::CommandFailed(format!(
            "e2fsck left a pending journal in {}",
            path.display()
        )));
    }
    Ok(JournalReplay::Replayed)
}

/// Absolute path of the husker guest agent inside a rootfs image. `import-oci`
/// writes the agent here and points `/sbin/init` at it, and the baseline rootfs
/// ships it at the same path.
pub const GUEST_AGENT_PATH: &str = "/usr/local/bin/husker-agent";

/// Outcome of [`refresh_guest_agent`]. The non-error outcomes are deliberately
/// distinct: an image that never carried an agent, an image whose agent already
/// matches, and a refresh that could not be attempted are three different
/// facts, and collapsing them would report a skipped refresh as a successful one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentRefresh {
    /// The image already carries these exact agent bytes.
    UpToDate,
    /// The image carried a different build and now carries this one.
    Replaced,
    /// Nothing at [`GUEST_AGENT_PATH`], so husker did not put an agent in this
    /// image. Left untouched.
    Absent,
    /// The refresh could not be attempted and the agent was not written; the
    /// string says why.
    Skipped(String),
}

/// Build the `debugfs` command script that replaces the guest agent.
///
/// `write` allocates a fresh inode, so the old file is unlinked first and the
/// mode and ownership are restored explicitly afterwards: the new inode lands
/// at 0664 owned by the calling user, which leaves the guest unable to exec its
/// own init.
fn agent_replace_script(source: &Path) -> String {
    format!(
        "rm {path}\n\
         write {src} {path}\n\
         set_inode_field {path} mode 0100755\n\
         set_inode_field {path} uid 0\n\
         set_inode_field {path} gid 0\n",
        path = GUEST_AGENT_PATH,
        src = source.display(),
    )
}

/// Run a `debugfs` command script against `image`. `Err` means debugfs could
/// not be run at all; a successful return says nothing about whether the
/// commands inside the script worked, because debugfs exits 0 either way.
async fn run_debugfs(
    image: &Path,
    script_path: &Path,
    writable: bool,
) -> std::io::Result<std::process::Output> {
    let mut cmd = tokio::process::Command::new(e2fsprogs_tool("debugfs"));
    if writable {
        cmd.arg("-w");
    }
    cmd.arg("-f").arg(script_path).arg(image).output().await
}

/// Replace the husker guest agent inside an ext4 rootfs image with `agent`.
///
/// The agent is written into a rootfs once, at import time, so upgrading the
/// daemon leaves every already-imported image carrying the agent it was
/// imported with - and a VM booted from it speaks that older protocol. Running
/// this against the per-VM clone at create time heals those VMs without
/// mutating the catalog image they were cloned from.
///
/// Uses `debugfs` from e2fsprogs (the package that already provides the
/// `mkfs.ext4` used at import and the `resize2fs` used by [`grow_rootfs_ext4`])
/// rather than a loop mount, so it needs no mount namespace and never feeds
/// image-controlled metadata to the host kernel's ext4 parser.
///
/// `debugfs` exits 0 even when a command inside it fails - a `dump` of a
/// missing path and a successful one both return 0 - so every outcome here is
/// established by reading the file back and comparing bytes, never by exit
/// status.
pub async fn refresh_guest_agent(image: &Path, agent: &[u8]) -> Result<AgentRefresh, StorageError> {
    if agent.is_empty() {
        return Err(StorageError::CommandFailed(
            "refusing to write an empty guest agent into a rootfs image".into(),
        ));
    }

    // Work beside the image: same filesystem, and a path husker controls.
    let work = image.with_extension("agent-refresh");
    // debugfs splits its command scripts on whitespace and offers no quoting,
    // so a path with a space in it cannot be expressed in one.
    if work.to_string_lossy().chars().any(char::is_whitespace) {
        return Ok(AgentRefresh::Skipped(format!(
            "{} contains whitespace, which a debugfs command script cannot express",
            work.display()
        )));
    }
    // debugfs ignores the journal, so an agent written over a filesystem with
    // one pending passes the readback below and is then undone by the guest
    // kernel's replay at mount: the old inode comes back over the new bytes
    // and init is cut short. Replay first, or leave the agent alone.
    if let Err(e) = replay_ext4_journal(image).await {
        return Ok(AgentRefresh::Skipped(format!(
            "the rootfs carries a journal that could not be replayed before the refresh: {e}"
        )));
    }
    let _ = tokio::fs::remove_dir_all(&work).await;
    tokio::fs::create_dir_all(&work).await?;

    let result = refresh_in_work_dir(image, agent, &work).await;
    let _ = tokio::fs::remove_dir_all(&work).await;
    result
}

async fn refresh_in_work_dir(
    image: &Path,
    agent: &[u8],
    work: &Path,
) -> Result<AgentRefresh, StorageError> {
    let dump_script = work.join("dump.debugfs");
    let current = work.join("current");
    // One invocation reads both the content and the metadata: the agent is only
    // up to date if its bytes match *and* the inode is still one the guest can
    // exec as its init.
    tokio::fs::write(
        &dump_script,
        format!(
            "dump {GUEST_AGENT_PATH} {}\nstat {GUEST_AGENT_PATH}\n",
            current.display()
        ),
    )
    .await?;

    let dumped = match run_debugfs(image, &dump_script, false).await {
        Ok(out) => out,
        Err(e) => {
            return Ok(AgentRefresh::Skipped(e2fsprogs_not_runnable(
                "debugfs",
                "refreshing a rootfs image's guest agent",
                &e,
            )));
        }
    };

    let in_image = match tokio::fs::read(&current).await {
        Ok(bytes) => bytes,
        Err(_) => {
            // No dump file: either the path is absent from the image, or
            // debugfs could not read the image at all. Those demand opposite
            // responses, so confirm the image is readable before concluding
            // the agent is simply not there.
            let probe_script = work.join("probe.debugfs");
            tokio::fs::write(&probe_script, "show_super_stats -h\n").await?;
            let readable = run_debugfs(image, &probe_script, false)
                .await
                .map(|o| o.stdout.windows(6).any(|w| w == b"Inode "))
                .unwrap_or(false);
            if readable {
                return Ok(AgentRefresh::Absent);
            }
            return Ok(AgentRefresh::Skipped(format!(
                "debugfs could not read {}: {}",
                image.display(),
                String::from_utf8_lossy(&dumped.stderr).trim()
            )));
        }
    };

    // Matching bytes on an inode the guest cannot exec is not "up to date": a
    // rootfs built by hand can carry the current agent at 0644 or owned by a
    // non-root user, and reporting that as nothing-to-do would hand the VM an
    // agent it cannot start. Fall through to the replace path, which reinstates
    // the mode and ownership along with the bytes.
    let stat = String::from_utf8_lossy(&dumped.stdout);
    if in_image == agent && agent_inode_is_bootable(&stat).is_ok() {
        return Ok(AgentRefresh::UpToDate);
    }

    let source = work.join("husker-agent");
    tokio::fs::write(&source, agent).await?;
    let write_script = work.join("write.debugfs");
    tokio::fs::write(&write_script, agent_replace_script(&source)).await?;
    let written = run_debugfs(image, &write_script, true).await.map_err(|e| {
        StorageError::CommandFailed(e2fsprogs_not_runnable(
            "debugfs",
            "refreshing a rootfs image's guest agent",
            &e,
        ))
    })?;

    // The only trustworthy signals: the bytes read back out of the image, and
    // the inode's own metadata. Content alone is not enough - a `write` that
    // lands while `set_inode_field` does not leaves the right bytes at a
    // non-executable, non-root inode, which the guest cannot exec as its init.
    let verify_script = work.join("verify.debugfs");
    let readback = work.join("readback");
    tokio::fs::write(
        &verify_script,
        format!(
            "dump {GUEST_AGENT_PATH} {}\nstat {GUEST_AGENT_PATH}\n",
            readback.display()
        ),
    )
    .await?;
    let verified = run_debugfs(image, &verify_script, false)
        .await
        .map_err(|e| {
            StorageError::CommandFailed(format!("debugfs not runnable while verifying ({e})"))
        })?;
    let stderr = String::from_utf8_lossy(&written.stderr);
    let stderr = stderr.trim();

    match tokio::fs::read(&readback).await {
        Ok(bytes) if bytes == agent => {}
        Ok(bytes) => {
            return Err(StorageError::CommandFailed(format!(
                "guest-agent refresh of {} left {} bytes at {GUEST_AGENT_PATH}, expected {}: {stderr}",
                image.display(),
                bytes.len(),
                agent.len(),
            )));
        }
        Err(e) => {
            return Err(StorageError::CommandFailed(format!(
                "guest-agent refresh of {} left nothing readable at {GUEST_AGENT_PATH} ({e}): {stderr}",
                image.display(),
            )));
        }
    }

    let stat = String::from_utf8_lossy(&verified.stdout);
    if let Err(problem) = agent_inode_is_bootable(&stat) {
        return Err(StorageError::CommandFailed(format!(
            "guest-agent refresh of {} wrote the right bytes but {problem}, so the guest could \
             not exec {GUEST_AGENT_PATH}: {stderr}",
            image.display(),
        )));
    }
    Ok(AgentRefresh::Replaced)
}

/// Check a `debugfs stat` report for the mode and ownership the guest needs to
/// exec the agent as its init: 0755, root-owned.
///
/// Parses positionally rather than by substring, so a stat that does not carry
/// these fields at all is an error rather than a silent pass. `Err` describes
/// what is wrong, phrased to complete "... but {problem}".
fn agent_inode_is_bootable(stat: &str) -> Result<(), String> {
    // `Inode: 428   Type: regular    Mode:  0755   Flags: 0x80000`
    // `User:     0   Group:     0   Project:     0   Size: 1514352`
    let field = |name: &str| -> Option<String> {
        let mut tokens = stat.split_whitespace();
        while let Some(t) = tokens.next() {
            if t == name {
                return tokens.next().map(str::to_owned);
            }
        }
        None
    };

    match field("Mode:").as_deref() {
        Some("0755") => {}
        Some(other) => return Err(format!("left it at mode {other} rather than 0755")),
        None => return Err("debugfs reported no mode for it".to_string()),
    }
    for (name, owner) in [("User:", "uid"), ("Group:", "gid")] {
        match field(name).as_deref() {
            Some("0") => {}
            Some(other) => {
                return Err(format!("left it owned by {owner} {other} rather than root"));
            }
            None => return Err(format!("debugfs reported no {owner} for it")),
        }
    }
    Ok(())
}

/// Virtual size of a qcow2 image in bytes, read directly from the qcow2 header
/// (big-endian `u64` at byte offset 24) without spawning `qemu-img info`.
///
/// Returns the number of bytes the guest OS sees as the disk's capacity,
/// regardless of how much host space the qcow2 file actually occupies.
pub async fn qcow2_virtual_size(path: &Path) -> Result<u64, StorageError> {
    if !path.exists() {
        return Err(StorageError::InvalidCloudImage(format!(
            "cloud image not found: {}",
            path.display()
        )));
    }
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(&path)
            .map_err(|e| StorageError::QemuImg(format!("open qcow2 header: {e}")))?;
        let mut hdr = [0u8; 32];
        file.read_exact(&mut hdr)
            .map_err(|e| StorageError::QemuImg(format!("read qcow2 header: {e}")))?;
        if &hdr[0..4] != b"QFI\xfb" {
            return Err(StorageError::QemuImg(format!(
                "{} is not a qcow2 image (bad magic)",
                path.display()
            )));
        }
        let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if !matches!(version, 2 | 3) {
            return Err(StorageError::QemuImg(format!(
                "{} has unsupported qcow2 version {version}",
                path.display()
            )));
        }
        let size = u64::from_be_bytes([
            hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
        ]);
        // Reject signed-negative / absurd virtual sizes (matching qemu-img's i64 limit).
        if size == 0 || size > i64::MAX as u64 {
            return Err(StorageError::QemuImg(format!(
                "{} declares invalid qcow2 virtual size {size}",
                path.display()
            )));
        }
        Ok(size)
    })
    .await
    .map_err(|e| StorageError::QemuImg(format!("qcow2_virtual_size join error: {e}")))?
}

/// Convert a qcow2 image to a sparse raw file.
///
/// Apple Virtualization.framework attaches raw disk images only; this is the
/// clone step for macOS cloud-image VMs. A partial output file is removed on
/// failure so no corrupt image is left on disk.
pub fn convert_qcow2_to_raw(src: &Path, dest: &Path) -> Result<(), StorageError> {
    if !src.exists() {
        return Err(StorageError::InvalidCloudImage(format!(
            "cloud image not found: {}",
            src.display()
        )));
    }
    let out = std::process::Command::new("qemu-img")
        .args(["convert", "-f", "qcow2", "-O", "raw"])
        .arg(src)
        .arg(dest)
        .output()
        .map_err(|e| {
            StorageError::QemuImg(format!(
                "qemu-img spawn failed: {e} (install with: brew install qemu)"
            ))
        })?;
    if !out.status.success() {
        let _ = std::fs::remove_file(dest);
        return Err(StorageError::QemuImg(format!(
            "qemu-img convert failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Validate that a kernel file exists and looks reasonable.
///
/// On macOS (Apple Virtualization.framework), the kernel must be an
/// uncompressed ARM64 Image — compressed vmlinuz/bzImage kernels cause
/// an opaque "failed to start" error from VZ.
pub fn validate_kernel(path: &Path) -> Result<(), StorageError> {
    if !path.exists() {
        return Err(StorageError::KernelNotFound(path.to_owned()));
    }

    #[cfg(target_os = "macos")]
    validate_kernel_format(path)?;

    Ok(())
}

/// Check that a kernel is an uncompressed ARM64 Image, not a compressed
/// vmlinuz/bzImage which VZLinuxBootLoader cannot handle.
#[cfg(target_os = "macos")]
fn validate_kernel_format(path: &Path) -> Result<(), StorageError> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(StorageError::Io)?;
    let mut header = [0u8; 64];
    let n = file.read(&mut header).map_err(StorageError::Io)?;

    if n < 64 {
        return Err(StorageError::InvalidKernel(format!(
            "kernel too small ({n} bytes): {}",
            path.display()
        )));
    }

    // ARM64 Image magic: 0x644d5241 ("ARM\x64") at offset 56
    let magic = u32::from_le_bytes([header[56], header[57], header[58], header[59]]);
    if magic == 0x644d_5241 {
        return Ok(());
    }

    // PE32+ / EFI stub (compressed vmlinuz): starts with "MZ"
    if header[0] == b'M' && header[1] == b'Z' {
        return Err(StorageError::InvalidKernel(format!(
            "kernel is a compressed vmlinuz (PE32+/EFI stub): {}\n\
             Apple Virtualization.framework requires an uncompressed ARM64 Image.\n\
             Use the uncompressed 'Image' file instead of 'vmlinuz'.",
            path.display()
        )));
    }

    Err(StorageError::InvalidKernel(format!(
        "kernel does not appear to be an ARM64 Image (magic: {magic:#010x}): {}\n\
         Apple Virtualization.framework requires an uncompressed ARM64 kernel Image.",
        path.display()
    )))
}

/// Validate that a rootfs image exists.
pub fn validate_rootfs(path: &Path) -> Result<(), StorageError> {
    if !path.exists() {
        return Err(StorageError::RootfsNotFound(path.to_owned()));
    }
    Ok(())
}

/// Validate that a cloud image exists and is a self-contained qcow2 file.
///
/// The UEFI boot path attaches it with format=qcow2, so anything else fails
/// inside QEMU later with a much less useful error. A qcow2 image can also
/// name other files it reads from, a backing file or an external data file,
/// and QEMU and qemu-img open those paths as the daemon user. An image from
/// an untrusted source would then expose any host file the daemon can read
/// as guest disk content, so only images that carry all of their data
/// themselves are accepted.
pub fn validate_cloud_image(path: &Path) -> Result<(), StorageError> {
    if !path.exists() {
        return Err(StorageError::InvalidCloudImage(format!(
            "file not found: {}",
            path.display()
        )));
    }
    let file = std::fs::File::open(path).map_err(StorageError::Io)?;
    let references = Qcow2FileReferences::read(file).map_err(|reason| {
        StorageError::InvalidCloudImage(format!("{reason}: {}", path.display()))
    })?;
    if let Some(backing_file) = references.backing_file {
        return Err(StorageError::InvalidCloudImage(format!(
            "image is layered on a backing file ({backing_file}); only self-contained \
             images are accepted: {}",
            path.display()
        )));
    }
    if let Some(data_file) = references.external_data_file {
        return Err(StorageError::InvalidCloudImage(format!(
            "image stores its data in an external file ({data_file}); only \
             self-contained images are accepted: {}",
            path.display()
        )));
    }
    Ok(())
}

/// The other files a qcow2 image reads from, taken from its header.
///
/// Layout per QEMU's docs/interop/qcow2.rst, all fields big-endian: a
/// version 2 header is 72 bytes and the header extensions follow it directly;
/// a version 3 header carries feature bits at offset 72 and its own length at
/// offset 100. The header, its extensions and the backing file name all live
/// in the first cluster, so that is all this reads.
struct Qcow2FileReferences {
    backing_file: Option<String>,
    /// The external data file: named by its header extension, or merely
    /// declared by the incompatible-feature bit when the name is absent.
    external_data_file: Option<String>,
}

impl Qcow2FileReferences {
    const MAGIC: [u8; 4] = *b"QFI\xfb";
    const V2_HEADER_LEN: usize = 72;
    const V3_HEADER_LEN: usize = 104;
    const INCOMPATIBLE_DATA_FILE: u64 = 1 << 2;
    const EXTENSION_END: u32 = 0;
    const EXTENSION_DATA_FILE_NAME: u32 = 0x4441_5441;

    fn read(mut file: impl std::io::Read) -> Result<Self, String> {
        let mut head = [0u8; Self::V3_HEADER_LEN];
        let got = read_up_to(&mut file, &mut head)?;
        if got < 4 || head[..4] != Self::MAGIC {
            return Err("not a qcow2 image (bad magic)".into());
        }
        let version = be_u32(&head, 4);
        let header_len = match version {
            2 => Self::V2_HEADER_LEN,
            3 => Self::V3_HEADER_LEN,
            other => return Err(format!("unsupported qcow2 version {other}")),
        };
        if got < header_len {
            return Err("truncated qcow2 header".into());
        }
        let cluster_bits = be_u32(&head, 20);
        if !(9..=21).contains(&cluster_bits) {
            return Err(format!(
                "invalid qcow2 cluster size (2^{cluster_bits} bytes)"
            ));
        }
        let cluster_size = 1usize << cluster_bits;

        // Everything else of interest sits in the rest of the first cluster.
        let mut cluster = head[..got].to_vec();
        cluster.resize(cluster_size, 0);
        let filled = got + read_up_to(&mut file, &mut cluster[got..])?;
        let cluster = &cluster[..filled];

        let extensions_start = if version == 3 {
            let declared = be_u32(cluster, 100) as usize;
            if declared < Self::V3_HEADER_LEN || declared > cluster_size {
                return Err(format!("invalid qcow2 header length {declared}"));
            }
            declared
        } else {
            Self::V2_HEADER_LEN
        };
        let data_file_declared =
            version == 3 && be_u64(cluster, 72) & Self::INCOMPATIBLE_DATA_FILE != 0;

        let backing_offset = be_u64(cluster, 8) as usize;
        let backing_len = be_u32(cluster, 16) as usize;
        let backing_file = if backing_offset != 0 && backing_len != 0 {
            Some(String::from_utf8_lossy(slice(cluster, backing_offset, backing_len)?).into_owned())
        } else {
            None
        };

        let extensions_end = if backing_offset != 0 {
            backing_offset.min(cluster.len())
        } else {
            cluster.len()
        };
        let mut data_file_name = None;
        let mut at = extensions_start;
        while at + 8 <= extensions_end {
            let kind = be_u32(cluster, at);
            if kind == Self::EXTENSION_END {
                break;
            }
            let len = be_u32(cluster, at + 4) as usize;
            let data = slice(cluster, at + 8, len)?;
            if kind == Self::EXTENSION_DATA_FILE_NAME {
                data_file_name = Some(String::from_utf8_lossy(data).into_owned());
            }
            at += 8 + len.div_ceil(8) * 8;
        }

        Ok(Self {
            backing_file,
            external_data_file: match (data_file_name, data_file_declared) {
                (Some(name), _) => Some(name),
                (None, true) => Some("unnamed".into()),
                (None, false) => None,
            },
        })
    }
}

/// Fill `buf` as far as the reader goes; a short file is not an error here.
fn read_up_to(mut file: impl std::io::Read, buf: &mut [u8]) -> Result<usize, String> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read qcow2 header: {e}")),
        }
    }
    Ok(filled)
}

fn slice(buf: &[u8], at: usize, len: usize) -> Result<&[u8], String> {
    at.checked_add(len)
        .and_then(|end| buf.get(at..end))
        .ok_or_else(|| "qcow2 header points outside its first cluster".to_string())
}

fn be_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(buf[at..at + 4].try_into().expect("4 bytes"))
}

fn be_u64(buf: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(buf[at..at + 8].try_into().expect("8 bytes"))
}

/// Create a sparse file of `size_bytes` at `path`, failing if it already exists.
///
/// Uses `create_new` (O_EXCL) so two concurrent builders for the same path
/// cannot clobber each other: an existing path yields the friendly
/// `VolumeImage` "already exists" error rather than a raw I/O error, and the
/// loser of a race never truncates the winner's file.
fn create_sparse_file(path: &Path, size_bytes: u64) -> Result<(), StorageError> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                StorageError::VolumeImage(format!(
                    "volume image already exists: {}",
                    path.display()
                ))
            } else {
                StorageError::Io(e)
            }
        })?;
    file.set_len(size_bytes)?;
    Ok(())
}

/// Create a sparse ext4 volume image at `path` with the given size.
///
/// The file is first created as a sparse file (only metadata occupies disk
/// space until data is written) and then formatted with `mkfs.ext4 -F -q`.
/// If mkfs fails the partial file is removed to avoid leaving a half-made
/// volume on disk.
///
/// `path` must not already exist; returns `StorageError::VolumeImage` if it does.
pub async fn create_volume_image(path: &Path, size_bytes: u64) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    // Create a sparse file of the requested size (fails if it already exists).
    create_sparse_file(path, size_bytes)?;

    // Format with mkfs.ext4.
    let output = tokio::process::Command::new(e2fsprogs_tool("mkfs.ext4"))
        .arg("-F")
        .arg("-q")
        .arg(path)
        .output()
        .await;

    match output {
        Err(e) => {
            // mkfs not found or failed to spawn; clean up and propagate.
            let _ = std::fs::remove_file(path);
            Err(StorageError::VolumeImage(e2fsprogs_not_runnable(
                "mkfs.ext4",
                "creating a volume",
                &e,
            )))
        }
        Ok(out) if !out.status.success() => {
            let _ = std::fs::remove_file(path);
            Err(StorageError::VolumeImage(format!(
                "mkfs.ext4 {} failed: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
        Ok(_) => Ok(()),
    }
}

/// Build an ext4 image at `path` populated from the directory tree `src_dir`,
/// using `mkfs.ext4 -d`. `size_bytes` must be large enough to hold the tree
/// plus filesystem overhead. The partial image is removed on failure.
///
/// `path` must not already exist.
pub async fn build_ext4_from_dir(
    src_dir: &Path,
    path: &Path,
    size_bytes: u64,
) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    create_sparse_file(path, size_bytes)?;
    let output = tokio::process::Command::new(e2fsprogs_tool("mkfs.ext4"))
        .arg("-F")
        .arg("-q")
        .arg("-d")
        .arg(src_dir)
        .arg(path)
        .output()
        .await;
    match output {
        Err(e) => {
            let _ = std::fs::remove_file(path);
            Err(StorageError::VolumeImage(e2fsprogs_not_runnable(
                "mkfs.ext4",
                "building an ext4 image from a directory",
                &e,
            )))
        }
        Ok(out) if !out.status.success() => {
            let _ = std::fs::remove_file(path);
            Err(StorageError::VolumeImage(format!(
                "mkfs.ext4 -d {} failed: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
        Ok(_) => Ok(()),
    }
}

/// Total apparent size of all regular files under `dir`, for sizing an ext4
/// image built from it. Best-effort: unreadable entries are skipped.
pub fn dir_apparent_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(meta) = entry.metadata()
            {
                total += meta.len();
            }
        }
    }
    total
}

/// Validate that a volume image file exists at `path`.
///
/// Used at attach time to confirm the image has not been deleted outside husker.
pub fn validate_volume(path: &Path) -> Result<(), StorageError> {
    if !path.exists() {
        return Err(StorageError::VolumeImage(format!(
            "volume image not found: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reading a process's memory from address zero fails after the
    /// destination has been created, like a disk error halfway through.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_copy_removes_its_own_partial_file() {
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("export.ext4");
        clone_file(Path::new("/proc/self/mem"), &dest).unwrap_err();
        assert!(!dest.exists(), "partial copy left behind");
    }

    #[test]
    fn only_a_regular_file_is_cloned() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        for source in [Path::new("/dev/null"), &tree, &fifo] {
            let dest = dir.path().join("clone");
            // On a thread of its own: opening the FIFO would never return.
            let (send, receive) = std::sync::mpsc::channel();
            std::thread::spawn({
                let (source, dest) = (source.to_owned(), dest.clone());
                move || send.send(clone_file(&source, &dest))
            });
            let error = receive
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("cloning {} hangs", source.display()))
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!dest.exists());
        }
    }

    #[test]
    fn concurrent_clones_to_one_path_leave_one_whole_file() {
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("export.ext4");
        let images = [1u8, 2].map(|fill| {
            let path = temp.path().join(format!("source-{fill}"));
            std::fs::write(&path, vec![fill; 1 << 20]).unwrap();
            path
        });
        for round in 0..200 {
            let start = std::sync::Barrier::new(2);
            let results = std::thread::scope(|threads| {
                images
                    .each_ref()
                    .map(|source| {
                        threads.spawn(|| {
                            start.wait();
                            clone_file(source, &dest)
                        })
                    })
                    .map(|clone| clone.join().unwrap())
            });
            let winners: Vec<_> = (0..2).filter(|&i| results[i].is_ok()).collect();
            assert_eq!(winners.len(), 1, "round {round}: {results:?}");
            let expected = std::fs::read(&images[winners[0]]).unwrap();
            assert!(std::fs::read(&dest).unwrap() == expected, "round {round}");
            std::fs::remove_file(&dest).unwrap();
        }
    }

    #[tokio::test]
    async fn a_failed_clone_leaves_a_file_that_was_already_there() {
        let temp = tempfile::tempdir().unwrap();
        // Unless the test runs as root, opening the source fails before the
        // destination is looked at.
        let source = temp.path().join("unreadable.ext4");
        std::fs::write(&source, b"image").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let dest = temp.path().join("mine");
        std::fs::write(&dest, b"keep me").unwrap();

        clone_rootfs(&source, &dest).await.unwrap_err();
        assert_eq!(std::fs::read(&dest).unwrap(), b"keep me");
    }

    #[cfg(unix)]
    #[test]
    fn available_storage_observation_requires_an_existing_directory() {
        let temp = tempfile::tempdir().unwrap();
        assert!(available_directory_bytes(temp.path()).is_ok());
        let missing = temp.path().join("missing");
        assert!(available_directory_bytes(&missing).is_err());
        assert!(!missing.exists());
        let file = temp.path().join("file");
        std::fs::write(&file, b"unchanged").unwrap();
        assert!(available_directory_bytes(&file).is_err());
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(temp.path(), &link).unwrap();
        assert!(available_directory_bytes(&link).is_err());
        assert_eq!(std::fs::read(file).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn writable_disk_preparation_rejects_source_alias_hardlink_symlink_and_fifo() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("sealed");
        std::fs::write(&source, b"sealed").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(make_private_root_disk_writable(&source, &source).is_err());
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(make_private_root_disk_writable(&source, &link).is_err());
        let hardlink = temp.path().join("hardlink");
        std::fs::hard_link(&source, &hardlink).unwrap();
        assert!(make_private_root_disk_writable(&source, &hardlink).is_err());
        let fifo = temp.path().join("fifo");
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(make_private_root_disk_writable(&source, &fifo).is_err());
        assert_eq!(std::fs::metadata(&source).unwrap().mode() & 0o777, 0o400);
        assert_eq!(std::fs::read(&source).unwrap(), b"sealed");
    }

    #[test]
    fn validate_kernel_missing_file() {
        let result = validate_kernel(Path::new("/nonexistent/vmlinux"));
        assert!(matches!(result, Err(StorageError::KernelNotFound(_))));
    }

    /// Create `dir/name` with the given mode and return its path.
    fn place(dir: &Path, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn path_list(dirs: &[&Path]) -> std::ffi::OsString {
        std::env::join_paths(dirs).unwrap()
    }

    #[test]
    fn locate_tool_prefers_path_over_the_fallback_directories() {
        let on_path = tempfile::tempdir().unwrap();
        let fallback = tempfile::tempdir().unwrap();
        let expected = place(on_path.path(), "debugfs", 0o755);
        place(fallback.path(), "debugfs", 0o755);
        let fallbacks = [fallback.path().to_str().unwrap()];

        let found = locate_tool("debugfs", Some(&path_list(&[on_path.path()])), &fallbacks);

        assert_eq!(found, Some(expected));
    }

    #[test]
    fn locate_tool_falls_back_when_path_lacks_the_tool() {
        let on_path = tempfile::tempdir().unwrap();
        let fallback = tempfile::tempdir().unwrap();
        let expected = place(fallback.path(), "debugfs", 0o755);
        let fallbacks = [fallback.path().to_str().unwrap()];

        let found = locate_tool("debugfs", Some(&path_list(&[on_path.path()])), &fallbacks);

        assert_eq!(found, Some(expected));
    }

    /// A daemon started without any PATH at all (some service managers clear
    /// the environment) still finds the tools in the fallback directories.
    #[test]
    fn locate_tool_searches_the_fallbacks_without_a_path() {
        let fallback = tempfile::tempdir().unwrap();
        let expected = place(fallback.path(), "e2fsck", 0o755);
        let fallbacks = [fallback.path().to_str().unwrap()];

        assert_eq!(locate_tool("e2fsck", None, &fallbacks), Some(expected));
    }

    /// A non-executable file, or a directory, named like the tool is not the
    /// tool: spawning it would fail with a permission error that reads like a
    /// broken install, so the search skips it and keeps looking.
    #[test]
    fn locate_tool_skips_entries_that_cannot_be_executed() {
        let on_path = tempfile::tempdir().unwrap();
        let fallback = tempfile::tempdir().unwrap();
        place(on_path.path(), "resize2fs", 0o644);
        std::fs::create_dir(on_path.path().join("mkfs.ext4")).unwrap();
        let expected = place(fallback.path(), "resize2fs", 0o755);
        let fallbacks = [fallback.path().to_str().unwrap()];
        let path = path_list(&[on_path.path()]);

        assert_eq!(
            locate_tool("resize2fs", Some(&path), &fallbacks),
            Some(expected)
        );
        assert_eq!(locate_tool("mkfs.ext4", Some(&path), &fallbacks), None);
    }

    #[test]
    fn locate_tool_reports_a_missing_tool_as_none() {
        let empty = tempfile::tempdir().unwrap();
        let fallbacks = [empty.path().to_str().unwrap()];

        assert_eq!(
            locate_tool("dumpe2fs", Some(&path_list(&[empty.path()])), &fallbacks),
            None
        );
    }

    /// A tool that is installed nowhere is spawned by its bare name, so the
    /// spawn fails with `NotFound` and the error names the tool.
    #[test]
    fn a_missing_e2fsprogs_tool_is_spawned_by_name() {
        let name = "husker-no-such-e2fsprogs-tool";
        assert_eq!(e2fsprogs_tool(name), PathBuf::from(name));
    }

    #[test]
    fn not_runnable_message_names_the_tool_the_purpose_and_the_install_hint() {
        let error = std::io::Error::from(std::io::ErrorKind::NotFound);
        let message = e2fsprogs_not_runnable("debugfs", "refreshing the guest agent", &error);
        assert!(message.starts_with("debugfs not runnable ("), "{message}");
        assert!(
            message.contains("refreshing the guest agent needs e2fsprogs"),
            "{message}"
        );
        assert!(message.ends_with(E2FSPROGS_INSTALL_HINT), "{message}");
    }

    /// `write` allocates a new inode, so an agent replaced without restoring
    /// the mode is not executable and the guest cannot boot into it. The order
    /// matters too: the fields can only be set once the file exists.
    #[test]
    fn agent_replace_script_unlinks_then_restores_mode_and_ownership() {
        let script = agent_replace_script(Path::new("/var/lib/husker/vms/a/x/husker-agent"));
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(
            lines,
            vec![
                "rm /usr/local/bin/husker-agent",
                "write /var/lib/husker/vms/a/x/husker-agent /usr/local/bin/husker-agent",
                "set_inode_field /usr/local/bin/husker-agent mode 0100755",
                "set_inode_field /usr/local/bin/husker-agent uid 0",
                "set_inode_field /usr/local/bin/husker-agent gid 0",
            ]
        );
    }

    /// Verbatim `debugfs -R "stat /usr/local/bin/husker-agent"` output, taken
    /// from a real husker rootfs image (e2fsprogs 1.47.0). `mode` is the only
    /// substitution, so these tests read the format the tool actually emits
    /// rather than one assumed here.
    fn stat_fixture(mode: &str, uid: &str, gid: &str) -> String {
        format!(
            "Inode: 428   Type: regular    Mode:  {mode}   Flags: 0x80000\n\
             Generation: 0    Version: 0x00000000:00000000\n\
             User:     {uid}   Group:     {gid}   Project:     0   Size: 1514352\n\
             File ACL: 0\n\
             Links: 1   Blockcount: 2960\n"
        )
    }

    #[test]
    fn agent_inode_is_bootable_accepts_a_root_owned_executable() {
        assert_eq!(
            agent_inode_is_bootable(&stat_fixture("0755", "0", "0")),
            Ok(())
        );
    }

    /// The failure this guards is the quiet one: `write` succeeds, a
    /// `set_inode_field` does not, and the bytes read back match perfectly
    /// while the guest still cannot exec its own init. 0664 is what debugfs
    /// leaves behind when the mode is never restored.
    #[test]
    fn agent_inode_is_bootable_rejects_a_non_executable_mode() {
        let err = agent_inode_is_bootable(&stat_fixture("0664", "0", "0")).unwrap_err();
        assert!(err.contains("mode 0664"), "unexpected problem: {err}");
    }

    #[test]
    fn agent_inode_is_bootable_rejects_a_non_root_owner() {
        let err = agent_inode_is_bootable(&stat_fixture("0755", "1000", "0")).unwrap_err();
        assert!(err.contains("uid 1000"), "unexpected problem: {err}");
        let err = agent_inode_is_bootable(&stat_fixture("0755", "0", "1000")).unwrap_err();
        assert!(err.contains("gid 1000"), "unexpected problem: {err}");
    }

    /// A stat that carries no mode at all must not read as "mode is fine". A
    /// debugfs that failed to find the inode prints an error, not a stat, and
    /// absent metadata is not passing metadata.
    #[test]
    fn agent_inode_is_bootable_rejects_output_with_no_fields() {
        let err =
            agent_inode_is_bootable("/usr/local/bin/husker-agent: File not found by ext2_lookup\n")
                .unwrap_err();
        assert!(err.contains("no mode"), "unexpected problem: {err}");
    }

    /// An empty embedded agent means this build has no agent to install, not
    /// that the image should be given a zero-byte one: writing that would
    /// replace a working agent with an unbootable file.
    #[tokio::test]
    async fn refresh_guest_agent_refuses_an_empty_agent() {
        let err = refresh_guest_agent(Path::new("/nonexistent/rootfs.ext4"), b"")
            .await
            .expect_err("an empty agent must be refused");
        assert!(
            err.to_string().contains("empty guest agent"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn validate_rootfs_missing_file() {
        let result = validate_rootfs(Path::new("/nonexistent/rootfs.ext4"));
        assert!(matches!(result, Err(StorageError::RootfsNotFound(_))));
    }

    #[test]
    fn storage_config_default_data_dir_is_stable() {
        let cfg = StorageConfig::default();
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/husker"));
    }

    #[test]
    fn validate_rootfs_existing_file_ok() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        assert!(validate_rootfs(tmp.path()).is_ok());
    }

    #[test]
    fn reflink_fallback_warns_once_only_on_full_copy() {
        let warned = AtomicBool::new(false);

        // A reflink success (None) must never warn and must not consume the flag.
        assert!(!should_warn_reflink_fallback(None, &warned));
        assert!(!warned.load(Ordering::SeqCst));

        // The first full-copy fallback warns and latches the flag.
        assert!(should_warn_reflink_fallback(Some(8_589_934_592), &warned));
        assert!(warned.load(Ordering::SeqCst));

        // Subsequent fallbacks do not warn again (no log spam per clone).
        assert!(!should_warn_reflink_fallback(Some(1024), &warned));
        assert!(!should_warn_reflink_fallback(Some(0), &warned));

        // A later reflink success still never warns.
        assert!(!should_warn_reflink_fallback(None, &warned));
    }

    #[cfg(target_os = "macos")]
    mod macos_kernel_validation {
        use super::*;

        fn write_temp_file(content: &[u8]) -> (tempfile::NamedTempFile, PathBuf) {
            use std::io::Write;
            let mut f = tempfile::NamedTempFile::new().unwrap();
            f.write_all(content).unwrap();
            let path = f.path().to_path_buf();
            (f, path)
        }

        #[test]
        fn accepts_valid_arm64_image() {
            // Build a 64-byte header with ARM64 magic at offset 56
            let mut header = [0u8; 64];
            let magic = 0x644d_5241u32.to_le_bytes();
            header[56..60].copy_from_slice(&magic);
            let (_f, path) = write_temp_file(&header);
            assert!(validate_kernel(&path).is_ok());
        }

        #[test]
        fn rejects_compressed_vmlinuz() {
            // PE32+/EFI stub starts with "MZ"
            let mut header = [0u8; 64];
            header[0] = b'M';
            header[1] = b'Z';
            let (_f, path) = write_temp_file(&header);
            let err = validate_kernel(&path).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("compressed vmlinuz"),
                "expected vmlinuz error, got: {msg}"
            );
            assert!(msg.contains("uncompressed"));
        }

        #[test]
        fn rejects_unknown_kernel_format() {
            let header = [0xFFu8; 64];
            let (_f, path) = write_temp_file(&header);
            let err = validate_kernel(&path).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("does not appear to be an ARM64 Image"),
                "expected format error, got: {msg}"
            );
        }

        #[test]
        fn rejects_too_small_kernel() {
            let (_f, path) = write_temp_file(&[0u8; 32]);
            let err = validate_kernel(&path).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("too small"), "expected size error, got: {msg}");
        }
    }

    // These are fast, hermetic tests (tempdir + one qemu-img invocation), so they
    // run by default rather than being #[ignore]d like the VM-boot e2e tests: when
    // qemu-img is present (CI) they provide real coverage, and they skip cleanly on
    // dev hosts that lack it. CI sets HUSKER_REQUIRE_QEMU_IMG so a runner that
    // lost qemu-img fails the test instead of silently skipping the coverage.
    fn skip_without_qemu_img(test: &str) -> bool {
        let available = std::process::Command::new("qemu-img")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if available {
            return false;
        }
        assert!(
            std::env::var_os("HUSKER_REQUIRE_QEMU_IMG").is_none(),
            "{test}: qemu-img not installed but HUSKER_REQUIRE_QEMU_IMG is set"
        );
        eprintln!("skipping {test}: qemu-img not installed");
        true
    }

    #[tokio::test]
    async fn resize_disk_grows_a_raw_file() {
        if skip_without_qemu_img("resize_disk_grows_a_raw_file") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("d.raw");
        tokio::fs::write(&disk, vec![0u8; 1024 * 1024])
            .await
            .unwrap();
        resize_disk(&disk, CloudDiskFormat::Raw, 8 * 1024 * 1024)
            .await
            .unwrap();
        let len = tokio::fs::metadata(&disk).await.unwrap().len();
        assert_eq!(
            len,
            8 * 1024 * 1024,
            "raw disk should grow to the requested size"
        );
    }

    /// A raw disk's first bytes are guest data and may look like anything,
    /// including a qcow2 header naming a backing file. Resizing it as raw
    /// must not let qemu-img probe the format and chase that name.
    #[tokio::test]
    async fn resize_disk_treats_a_raw_disk_with_a_qcow2_header_as_raw() {
        if skip_without_qemu_img("resize_disk_treats_a_raw_disk_with_a_qcow2_header_as_raw") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("d.raw");
        let mut data = vec![0u8; 1024 * 1024];
        let header = Qcow2HeaderBuilder::v3()
            .backing_file("/no/such/backing")
            .build();
        data[..header.len()].copy_from_slice(&header);
        tokio::fs::write(&disk, data).await.unwrap();
        resize_disk(&disk, CloudDiskFormat::Raw, 2 * 1024 * 1024)
            .await
            .unwrap();
        let len = tokio::fs::metadata(&disk).await.unwrap().len();
        assert_eq!(len, 2 * 1024 * 1024);
    }

    #[tokio::test]
    async fn resize_disk_errors_on_missing_file() {
        if skip_without_qemu_img("resize_disk_errors_on_missing_file") {
            return;
        }
        let err = resize_disk(
            std::path::Path::new("/no/such/disk.qcow2"),
            CloudDiskFormat::Qcow2,
            1 << 30,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StorageError::CommandFailed(_)), "got {err:?}");
    }

    /// Builds the first cluster of a qcow2 image by hand, so the validator's
    /// reading of each header field is pinned independently of qemu-img.
    struct Qcow2HeaderBuilder {
        cluster: Vec<u8>,
        extensions_at: usize,
    }

    impl Qcow2HeaderBuilder {
        const CLUSTER_BITS: u32 = 9;

        fn with_version(version: u32, header_len: u32) -> Self {
            let mut cluster = vec![0u8; 1 << Self::CLUSTER_BITS];
            cluster[..4].copy_from_slice(b"QFI\xfb");
            cluster[4..8].copy_from_slice(&version.to_be_bytes());
            cluster[20..24].copy_from_slice(&Self::CLUSTER_BITS.to_be_bytes());
            if version == 3 {
                cluster[100..104].copy_from_slice(&header_len.to_be_bytes());
            }
            Self {
                cluster,
                extensions_at: header_len as usize,
            }
        }

        fn v2() -> Self {
            Self::with_version(2, 72)
        }

        fn v3() -> Self {
            Self::with_version(3, 112)
        }

        fn backing_file(mut self, name: &str) -> Self {
            let at = 400usize;
            self.cluster[8..16].copy_from_slice(&(at as u64).to_be_bytes());
            self.cluster[16..20].copy_from_slice(&(name.len() as u32).to_be_bytes());
            self.cluster[at..at + name.len()].copy_from_slice(name.as_bytes());
            self
        }

        fn incompatible_features(mut self, bits: u64) -> Self {
            self.cluster[72..80].copy_from_slice(&bits.to_be_bytes());
            self
        }

        fn extension(mut self, kind: u32, data: &[u8]) -> Self {
            let at = self.extensions_at;
            self.cluster[at..at + 4].copy_from_slice(&kind.to_be_bytes());
            self.cluster[at + 4..at + 8].copy_from_slice(&(data.len() as u32).to_be_bytes());
            self.cluster[at + 8..at + 8 + data.len()].copy_from_slice(data);
            self.extensions_at = at + 8 + data.len().div_ceil(8) * 8;
            self
        }

        fn build(self) -> Vec<u8> {
            self.cluster
        }

        fn write_to(self, dir: &Path, name: &str) -> PathBuf {
            let path = dir.join(name);
            std::fs::write(&path, self.build()).unwrap();
            path
        }
    }

    fn rejection(path: &Path) -> String {
        match validate_cloud_image(path) {
            Err(StorageError::InvalidCloudImage(reason)) => reason,
            other => panic!("expected InvalidCloudImage, got {other:?}"),
        }
    }

    #[test]
    fn validate_cloud_image_accepts_self_contained_headers() {
        let dir = tempfile::tempdir().unwrap();
        let v3 = Qcow2HeaderBuilder::v3()
            .extension(0x6803_f857, &[0u8; 48])
            .write_to(dir.path(), "v3.qcow2");
        validate_cloud_image(&v3).unwrap();
        let v2 = Qcow2HeaderBuilder::v2().write_to(dir.path(), "v2.qcow2");
        validate_cloud_image(&v2).unwrap();
    }

    #[test]
    fn validate_cloud_image_rejects_a_backing_file() {
        let dir = tempfile::tempdir().unwrap();
        for builder in [Qcow2HeaderBuilder::v2(), Qcow2HeaderBuilder::v3()] {
            let path = builder
                .backing_file("/etc/shadow")
                .write_to(dir.path(), "layered.qcow2");
            let reason = rejection(&path);
            assert!(
                reason.contains("backing file") && reason.contains("/etc/shadow"),
                "reason names the backing file: {reason}"
            );
        }
    }

    #[test]
    fn validate_cloud_image_rejects_an_external_data_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = Qcow2HeaderBuilder::v3()
            .incompatible_features(1 << 2)
            .extension(0x6803_f857, &[0u8; 48])
            .extension(0x4441_5441, b"/etc/shadow")
            .write_to(dir.path(), "external.qcow2");
        let reason = rejection(&path);
        assert!(
            reason.contains("external file") && reason.contains("/etc/shadow"),
            "reason names the data file: {reason}"
        );
    }

    #[test]
    fn validate_cloud_image_rejects_the_external_data_file_feature_without_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = Qcow2HeaderBuilder::v3()
            .incompatible_features(1 << 2)
            .write_to(dir.path(), "external.qcow2");
        let reason = rejection(&path);
        assert!(reason.contains("external file"), "{reason}");
    }

    #[test]
    fn validate_cloud_image_rejects_a_truncated_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("short.qcow2");
        std::fs::write(&path, &Qcow2HeaderBuilder::v3().build()[..64]).unwrap();
        assert!(rejection(&path).contains("truncated"));
    }

    #[test]
    fn validate_cloud_image_rejects_a_backing_file_name_outside_the_first_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let mut cluster = Qcow2HeaderBuilder::v3().build();
        cluster[8..16].copy_from_slice(&(1u64 << 20).to_be_bytes());
        cluster[16..20].copy_from_slice(&8u32.to_be_bytes());
        let path = dir.path().join("far.qcow2");
        std::fs::write(&path, cluster).unwrap();
        assert!(rejection(&path).contains("first cluster"));
    }

    #[test]
    fn validate_cloud_image_rejects_unknown_versions_and_cluster_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let path = Qcow2HeaderBuilder::with_version(4, 112).write_to(dir.path(), "v4.qcow2");
        assert!(rejection(&path).contains("version 4"));
        let mut cluster = Qcow2HeaderBuilder::v3().build();
        cluster[20..24].copy_from_slice(&40u32.to_be_bytes());
        let path = dir.path().join("huge-cluster.qcow2");
        std::fs::write(&path, cluster).unwrap();
        assert!(rejection(&path).contains("cluster size"));
    }

    #[test]
    fn validate_cloud_image_accepts_a_qemu_img_image() {
        if skip_without_qemu_img("validate_cloud_image_accepts_a_qemu_img_image") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("plain.qcow2");
        let status = std::process::Command::new("qemu-img")
            .args(["create", "-f", "qcow2", img.to_str().unwrap(), "1M"])
            .status()
            .unwrap();
        assert!(status.success());
        validate_cloud_image(&img).unwrap();
    }

    #[test]
    fn validate_cloud_image_rejects_qemu_img_images_that_reference_other_files() {
        if skip_without_qemu_img(
            "validate_cloud_image_rejects_qemu_img_images_that_reference_other_files",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, vec![b's'; 4096]).unwrap();
        let secret = secret.to_str().unwrap();

        let layered = dir.path().join("layered.qcow2");
        let status = std::process::Command::new("qemu-img")
            .args(["create", "-f", "qcow2", "-b", secret, "-F", "raw"])
            .arg(&layered)
            .status()
            .unwrap();
        assert!(status.success());
        let reason = rejection(&layered);
        assert!(reason.contains(secret), "{reason}");

        let external = dir.path().join("external.qcow2");
        let status = std::process::Command::new("qemu-img")
            .args(["create", "-f", "qcow2", "-o"])
            .arg(format!("data_file={secret}"))
            .arg(&external)
            .arg("1M")
            .status()
            .unwrap();
        assert!(status.success());
        let reason = rejection(&external);
        assert!(reason.contains(secret), "{reason}");
    }

    #[test]
    fn validate_cloud_image_rejects_non_qcow2() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("img.raw");
        std::fs::write(&path, vec![0u8; 512]).unwrap();
        assert!(matches!(
            validate_cloud_image(&path),
            Err(StorageError::InvalidCloudImage(_))
        ));
    }

    #[test]
    fn validate_cloud_image_rejects_missing_file() {
        assert!(validate_cloud_image(Path::new("/nonexistent/img.qcow2")).is_err());
    }

    // ── Volume image helpers ─────────────────────────────────────────

    fn mkfs_ext4_available() -> bool {
        std::process::Command::new("which")
            .arg("mkfs.ext4")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn create_volume_image_creates_sparse_file_and_formats() {
        if !mkfs_ext4_available() {
            eprintln!("skipping create_volume_image test: mkfs.ext4 not found (macOS dev host)");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.img");
        let size = 64 * 1024 * 1024; // 64 MiB

        create_volume_image(&path, size).await.unwrap();

        // The file must exist and report the correct apparent size.
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(
            meta.len(),
            size,
            "volume image should have the requested apparent size"
        );
    }

    #[tokio::test]
    async fn create_volume_image_refuses_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exists.img");
        std::fs::write(&path, b"preexisting").unwrap();

        let err = create_volume_image(&path, 64 * 1024 * 1024)
            .await
            .unwrap_err();
        assert!(
            matches!(err, StorageError::VolumeImage(_)),
            "expected VolumeImage error for existing path, got: {err:?}"
        );
    }

    #[test]
    fn validate_volume_accepts_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vol.img");
        std::fs::write(&path, b"data").unwrap();
        assert!(validate_volume(&path).is_ok());
    }

    #[test]
    fn validate_volume_rejects_missing_file() {
        let err = validate_volume(Path::new("/nonexistent/vol.img")).unwrap_err();
        assert!(
            matches!(err, StorageError::VolumeImage(_)),
            "expected VolumeImage error, got: {err:?}"
        );
    }

    // ── qemu-img helpers ─────────────────────────────────────────────

    #[tokio::test]
    async fn qcow2_virtual_size_reads_size() {
        if skip_without_qemu_img("qcow2_virtual_size_reads_size") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("t.qcow2");
        let status = std::process::Command::new("qemu-img")
            .args(["create", "-f", "qcow2", img.to_str().unwrap(), "64M"])
            .status()
            .unwrap();
        assert!(status.success());
        let size = qcow2_virtual_size(&img).await.unwrap();
        assert_eq!(size, 64 * 1024 * 1024);
    }

    #[test]
    fn convert_qcow2_to_raw_produces_raw() {
        if skip_without_qemu_img("convert_qcow2_to_raw_produces_raw") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s.qcow2");
        std::process::Command::new("qemu-img")
            .args(["create", "-f", "qcow2", src.to_str().unwrap(), "8M"])
            .status()
            .unwrap();
        let dest = dir.path().join("d.raw");
        convert_qcow2_to_raw(&src, &dest).unwrap();
        let meta = std::fs::metadata(&dest).unwrap();
        assert_eq!(meta.len(), 8 * 1024 * 1024, "raw file has virtual size");
    }

    #[test]
    fn convert_qcow2_to_raw_missing_source_errors() {
        let dir = tempfile::tempdir().unwrap();
        let err = convert_qcow2_to_raw(&dir.path().join("absent.qcow2"), &dir.path().join("d.raw"));
        assert!(err.is_err());
    }

    #[test]
    fn state_dir_derives_db_and_runtime_paths() {
        let cfg = StorageConfig {
            data_dir: PathBuf::from("/data"),
            state_dir: PathBuf::from("/state"),
        };
        assert_eq!(cfg.db_path(), PathBuf::from("/state/husker.db"));
        assert_eq!(cfg.runtime_dir(), PathBuf::from("/state/run"));
        assert_eq!(cfg.lock_path(), PathBuf::from("/state/husker.lock"));
        assert_eq!(cfg.vms_dir(), PathBuf::from("/data/vms"));
        assert_eq!(
            cfg.sentinel_path(),
            PathBuf::from("/data/.husker-storage-volume")
        );
        // Default keeps state_dir equal to data_dir (no behavior change).
        let def = StorageConfig::default();
        assert_eq!(def.state_dir, def.data_dir);
    }

    #[test]
    fn probe_reflink_returns_a_definite_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        let vms = dir.path().join("vms");
        // Must classify (Supported on CoW fs, FullCopy on ext4/tmpfs); never error.
        let status = probe_reflink(&images, &vms).expect("probe must not error");
        assert!(matches!(
            status,
            ReflinkStatus::Supported | ReflinkStatus::FullCopy
        ));
        // Probe must leave no temp files behind.
        let leftover_images: Vec<_> = std::fs::read_dir(&images).unwrap().collect();
        let leftover_vms: Vec<_> = std::fs::read_dir(&vms).unwrap().collect();
        assert!(leftover_images.is_empty(), "probe left files in images dir");
        assert!(leftover_vms.is_empty(), "probe left files in vms dir");
    }

    #[tokio::test]
    async fn ext4_needs_recovery_parses_superblock_directly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fs.ext4");
        let mut img = vec![0u8; 2048];
        // Invalid magic -> error preserving the superblock-read message contract.
        std::fs::write(&path, &img).unwrap();
        let err = ext4_needs_recovery(&path).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("could not read the ext4 superblock"),
            "unexpected error: {err}"
        );

        // Valid ext4 magic (0xEF53 at 1024 + 0x38), clean incompat flags -> false.
        img[1024 + 0x38..1024 + 0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
        std::fs::write(&path, &img).unwrap();
        assert!(!ext4_needs_recovery(&path).await.unwrap());

        // EXT3_FEATURE_INCOMPAT_RECOVER (0x0004 at 1024 + 0x60) -> true.
        img[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x0004u32.to_le_bytes());
        std::fs::write(&path, &img).unwrap();
        assert!(ext4_needs_recovery(&path).await.unwrap());
    }

    #[tokio::test]
    async fn resize_raw_rejects_unaligned_and_shrink_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.raw");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();

        assert!(
            resize_disk(&path, CloudDiskFormat::Raw, 4097)
                .await
                .is_err()
        );
        assert!(
            resize_disk(&path, CloudDiskFormat::Raw, 2048)
                .await
                .is_err()
        );
        resize_disk(&path, CloudDiskFormat::Raw, 8192)
            .await
            .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 8192);
    }

    #[tokio::test]
    async fn qcow2_virtual_size_parses_valid_and_rejects_bad_headers() {
        let dir = tempfile::tempdir().unwrap();

        // Truncated file (< 32 bytes).
        let truncated = dir.path().join("short.qcow2");
        std::fs::write(&truncated, b"QFI\xfb\x00\x00\x00\x03").unwrap();
        assert!(qcow2_virtual_size(&truncated).await.is_err());

        // Helper to build a 32-byte qcow2 header.
        let write_hdr = |name: &str, magic: &[u8; 4], version: u32, size: u64| {
            let p = dir.path().join(name);
            let mut hdr = [0u8; 32];
            hdr[0..4].copy_from_slice(magic);
            hdr[4..8].copy_from_slice(&version.to_be_bytes());
            hdr[24..32].copy_from_slice(&size.to_be_bytes());
            std::fs::write(&p, hdr).unwrap();
            p
        };

        // Bad magic.
        let bad_magic = write_hdr("bad-magic.qcow2", b"RAW\x00", 3, 4096);
        assert!(qcow2_virtual_size(&bad_magic).await.is_err());

        // Unsupported version (< 2).
        let v1 = write_hdr("v1.qcow2", b"QFI\xfb", 1, 4096);
        assert!(qcow2_virtual_size(&v1).await.is_err());

        // Zero virtual size.
        let zero = write_hdr("zero.qcow2", b"QFI\xfb", 3, 0);
        assert!(qcow2_virtual_size(&zero).await.is_err());

        // Size exceeding i64::MAX.
        let huge = write_hdr("huge.qcow2", b"QFI\xfb", 3, (i64::MAX as u64) + 1);
        assert!(qcow2_virtual_size(&huge).await.is_err());

        // Valid v2 and v3 headers.
        let v2 = write_hdr("v2.qcow2", b"QFI\xfb", 2, 16 * 1024 * 1024);
        assert_eq!(qcow2_virtual_size(&v2).await.unwrap(), 16 * 1024 * 1024);
        let v3 = write_hdr("v3.qcow2", b"QFI\xfb", 3, 64 * 1024 * 1024);
        assert_eq!(qcow2_virtual_size(&v3).await.unwrap(), 64 * 1024 * 1024);
    }

    #[test]
    fn agent_refresh_cache_keys_on_source_identity_and_agent_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("catalog.ext4");
        std::fs::write(&src, vec![0u8; 4096]).unwrap();
        let id = file_identity(&src).expect("file identity");

        let agent_v1 = b"agent-binary-v1";
        let agent_v2 = b"agent-binary-v2";
        assert_eq!(lookup_cached_agent_refresh(&id, agent_v1), None);

        store_cached_agent_refresh(id, agent_v1, AgentRefresh::UpToDate);
        assert_eq!(
            lookup_cached_agent_refresh(&id, agent_v1),
            Some(AgentRefresh::UpToDate)
        );
        // Different guest agent bytes must miss the cache.
        assert_eq!(lookup_cached_agent_refresh(&id, agent_v2), None);

        // Replacing the file changes its identity and misses the cache.
        let replacement = dir.path().join("catalog-new.ext4");
        std::fs::write(&replacement, vec![1u8; 8192]).unwrap();
        std::fs::rename(&replacement, &src).unwrap();
        let new_id = file_identity(&src).expect("new file identity");
        assert_ne!(id, new_id);
        assert_eq!(lookup_cached_agent_refresh(&new_id, agent_v1), None);
    }
}

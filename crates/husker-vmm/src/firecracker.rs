use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::guest_stop::{GUEST_SHUTDOWN_GRACE, GuestExit, wait_for_process_exit_or_kill};
use crate::{
    BackendKind, CreatedVm, RestoreTarget, SnapshotMeta, SnapshotPaths, VmConfig, VmInfo, VmState,
    VmmBackend, VmmError,
};

/// Tracks a running Firecracker VM instance.
struct FcInstance {
    info: VmInfo,
    socket_path: PathBuf,
    vsock_path: PathBuf,
    boot_log_path: PathBuf,
    serial_log_path: PathBuf,
    /// Finished once the process is confirmed exited, keeping its final output.
    serial_capture: Option<crate::serial_capture::SerialCapture>,
    process: tokio::process::Child,
    /// Whether the balloon device was installed at boot.
    balloon: bool,
    /// Per-VM cgroup resource limits (no-op when the supervisor is disabled).
    cgroup: crate::cgroup::VmCgroup,
    fork_source: Option<ForkSource>,
    /// Only a fresh, tracked boot can produce a standalone first Diff.
    first_diff: bool,
}

/// Source ownership follows the registered child, not its observation future.
struct ForkSource {
    _source_lock: Arc<tokio::sync::OwnedMutexGuard<()>>,
    alias: RootfsAlias,
}

/// Explicitly restored after load acknowledgment or confirmed child exit.
/// Drop deliberately leaves ambiguous disk ownership stranded for reconciliation.
struct RootfsAlias {
    source_rootfs: PathBuf,
    fork_rootfs: PathBuf,
    backup: PathBuf,
    original_identity: (u64, u64),
    stashed: bool,
    linked: bool,
}

/// Path of the backup that [`RootfsAlias`] stashes a source rootfs into while a
/// fork holds it aliased to the fork's clone during `/snapshot/load`.
fn fork_src_backup_path(source_rootfs: &Path) -> PathBuf {
    PathBuf::from(format!("{}.fork-src-bak", source_rootfs.display()))
}

impl RootfsAlias {
    fn prepare(source_rootfs: &Path, fork_rootfs: &Path) -> Result<Self, VmmError> {
        use std::os::unix::fs::MetadataExt;
        let source = std::fs::symlink_metadata(source_rootfs)?;
        let fork = std::fs::symlink_metadata(fork_rootfs)?;
        let backup = fork_src_backup_path(source_rootfs);
        if !source.is_file()
            || !fork.is_file()
            || source.nlink() != 1
            || fork.nlink() != 1
            || (source.dev(), source.ino()) == (fork.dev(), fork.ino())
        {
            return Err(VmmError::InvalidConfig(
                "fork disks must be distinct regular files with one link".into(),
            ));
        }
        match std::fs::symlink_metadata(&backup) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => {
                return Err(VmmError::ProcessError(
                    "fork source backup requires prior reconciliation".into(),
                ));
            }
        }
        Ok(Self {
            source_rootfs: source_rootfs.to_path_buf(),
            fork_rootfs: fork_rootfs.to_path_buf(),
            backup,
            original_identity: (source.dev(), source.ino()),
            stashed: false,
            linked: false,
        })
    }

    fn activate(&mut self) -> Result<(), VmmError> {
        use std::os::unix::fs::MetadataExt;
        let source = std::fs::symlink_metadata(&self.source_rootfs)?;
        if !source.is_file() || (source.dev(), source.ino()) != self.original_identity {
            return Err(VmmError::ProcessError(
                "fork source identity changed before alias".into(),
            ));
        }
        match std::fs::symlink_metadata(&self.backup) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => {
                return Err(VmmError::ProcessError(
                    "fork source backup unexpectedly occupied".into(),
                ));
            }
        }
        std::fs::rename(&self.source_rootfs, &self.backup)?;
        self.stashed = true;
        std::os::unix::fs::symlink(&self.fork_rootfs, &self.source_rootfs)?;
        self.linked = true;
        Ok(())
    }

    fn undo(&mut self) -> Result<(), VmmError> {
        use std::os::unix::fs::MetadataExt;
        if !self.stashed {
            return Ok(());
        }
        let backup = std::fs::symlink_metadata(&self.backup)?;
        if !backup.is_file() || (backup.dev(), backup.ino()) != self.original_identity {
            return Err(VmmError::ProcessError(
                "fork source backup identity changed".into(),
            ));
        }
        if self.linked {
            if std::fs::read_link(&self.source_rootfs)? != self.fork_rootfs {
                return Err(VmmError::ProcessError(
                    "fork source alias identity changed".into(),
                ));
            }
        } else {
            match std::fs::symlink_metadata(&self.source_rootfs) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
                Ok(_) => {
                    return Err(VmmError::ProcessError(
                        "fork source path unexpectedly occupied".into(),
                    ));
                }
            }
        }
        // Atomically replace the owned symlink, preserving ownership on error.
        std::fs::rename(&self.backup, &self.source_rootfs)?;
        self.stashed = false;
        self.linked = false;
        Ok(())
    }
}

impl Drop for RootfsAlias {
    fn drop(&mut self) {
        if self.stashed {
            tracing::warn!(source = %self.source_rootfs.display(), "fork source alias remains unreconciled; no destruction proof on drop");
        }
    }
}

/// Cached `firecracker --version` result keyed by binary `(dev, ino, size, mtime)`.
type CachedFcVersion = ((u64, u64, u64, std::time::SystemTime), (u32, u32, u32));

/// Firecracker VMM backend.
///
/// Communicates with each Firecracker process via its HTTP-over-Unix-socket API.
pub struct FirecrackerBackend {
    firecracker_bin: PathBuf,
    free_page_reporting: bool,
    /// Where a Firecracker may still be installed while this backend runs.
    fallback_bin: Option<PathBuf>,
    runtime_dir: PathBuf,
    creation_locks: crate::creation::CreationLocks,
    instances: Arc<Mutex<HashMap<Uuid, FcInstance>>>,
    /// Pre-allocation children survive cancelled observations until confirmed reap.
    version_probes: Mutex<HashMap<Uuid, tokio::process::Child>>,
    cached_version: std::sync::Mutex<Option<CachedFcVersion>>,
    cgroup: std::sync::Arc<crate::cgroup::CgroupSupervisor>,
}

/// Minimum Firecracker version `husker fork` needs: `network_overrides` (1.12.0,
/// PR #4731) to rebind the host TAP, plus `vsock_override` (1.16.0, PR #5323) to
/// give each fork its own vsock socket so concurrent forks of one snapshot do
/// not collide on the host UDS. The later of the two requirements wins.
const FORK_MIN_FIRECRACKER: (u32, u32, u32) = (1, 16, 0);
const VERSION_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const VERSION_OUTPUT_LIMIT: usize = 4096;

/// Record that `instance`'s Firecracker process has exited: the VM is stopped,
/// has no pid, and its cgroup is released.
async fn settle_stopped(instance: &mut FcInstance) {
    instance.info.state = VmState::Stopped;
    instance.info.pid = None;
    instance.cgroup.remove().await;
    crate::serial_capture::finish_child_capture(&mut instance.serial_capture).await;
}

/// Wait for a guest-triggered Firecracker exit and force termination when the
/// guest does not shut down within the bound. A successful `stop_vm` must mean
/// the process no longer owns its TAP/rootfs/vsock resources; merely accepting
/// `SendCtrlAltDel` is not sufficient for callers that immediately clean them.
async fn wait_for_exit_or_kill(
    instances: &Mutex<HashMap<Uuid, FcInstance>>,
    id: Uuid,
    grace: std::time::Duration,
) -> Result<GuestExit, VmmError> {
    wait_for_process_exit_or_kill(instances, id, grace, "firecracker", |instance| {
        Some(&mut instance.process)
    })
    .await
}

/// First Firecracker whose x86_64 snapshots carry the `IA32_XSS` register. The
/// guest kernel uses it to save CPU state it manages itself (CET); restored
/// without it, the kernel faults on its first context switch and panics.
const SAVES_IA32_XSS: (u32, u32, u32) = (1, 16, 1);

/// First Firecracker without CVE-2026-122192, and the oldest without a known
/// restore defect: before it, the root user of a restored guest that has a
/// balloon device can under some host memory conditions reach the memory of
/// the Firecracker process.
const RESTORE_SAFE_FIRECRACKER: (u32, u32, u32) = (1, 16, 2);

/// The version `firecracker --version` reports for the binary at `path`.
pub async fn installed_version(path: &Path) -> Result<(u32, u32, u32), VmmError> {
    let mut process = spawn_version_probe(path)?;
    let version = read_version_probe(&mut process).await;
    crate::termination::terminate_child(&mut process, "Firecracker version probe").await?;
    version
}

/// What an operator should know about restoring VMs with this Firecracker, or
/// `None` when nothing is known to be wrong with it.
pub fn restore_warning(version: (u32, u32, u32)) -> Option<String> {
    if version >= RESTORE_SAFE_FIRECRACKER {
        return None;
    }
    let crash = if cfg!(target_arch = "x86_64") && version < SAVES_IA32_XSS {
        "can crash a guest when it is resumed or forked from a suspended VM, on hosts with \
         Linux 6.18 or newer and a CPU with CET, and "
    } else {
        ""
    };
    let (major, minor, patch) = version;
    let (safe_major, safe_minor, safe_patch) = RESTORE_SAFE_FIRECRACKER;
    Some(format!(
        "Firecracker {major}.{minor}.{patch} {crash}lets the root user of a restored guest with \
         a balloon device attack the host process (CVE-2026-122192); \
         install Firecracker {safe_major}.{safe_minor}.{safe_patch}"
    ))
}

fn require_fork_support(version: (u32, u32, u32)) -> Result<(), VmmError> {
    if version >= FORK_MIN_FIRECRACKER {
        return Ok(());
    }
    let (mi, mj, mp) = FORK_MIN_FIRECRACKER;
    let (a, b, c) = version;
    Err(VmmError::Unsupported(format!(
        "husker fork requires Firecracker >= {mi}.{mj}.{mp} (it rebinds the host TAP and \
         the vsock socket on snapshot restore via `network_overrides` + `vsock_override`); \
         found {a}.{b}.{c}. Upgrade firecracker."
    )))
}

fn spawn_version_probe(path: &Path) -> Result<tokio::process::Child, VmmError> {
    tokio::process::Command::new(path)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| VmmError::ProcessError(format!("run `{} --version`: {e}", path.display())))
}

/// Read and parse a version probe's output, bounded in time and size. The
/// caller still owns the child and must terminate it.
async fn read_version_probe(
    process: &mut tokio::process::Child,
) -> Result<(u32, u32, u32), VmmError> {
    use tokio::io::AsyncReadExt;
    let stdout = process.stdout.take().expect("piped version stdout");
    let output = tokio::time::timeout(VERSION_PROBE_TIMEOUT, async {
        let mut output = Vec::new();
        stdout
            .take((VERSION_OUTPUT_LIMIT + 1) as u64)
            .read_to_end(&mut output)
            .await?;
        if output.len() > VERSION_OUTPUT_LIMIT {
            return Err(VmmError::ProcessError(
                "Firecracker version output exceeds 4 KiB".into(),
            ));
        }
        if !process.wait().await?.success() {
            return Err(VmmError::ProcessError(
                "Firecracker version command failed".into(),
            ));
        }
        Ok(output)
    })
    .await
    .unwrap_or_else(|_| {
        Err(VmmError::ProcessError(
            "Firecracker version probe exceeded 3s".into(),
        ))
    })?;
    let text = String::from_utf8_lossy(&output);
    parse_firecracker_version(&text).ok_or_else(|| {
        VmmError::ProcessError(format!(
            "could not parse Firecracker version from: {}",
            text.trim()
        ))
    })
}

/// Parse Firecracker's `--version` output into `(major, minor, patch)`. The
/// first line looks like `Firecracker v1.16.0`; the first whitespace token that
/// parses as `X.Y[.Z]` (optional leading `v`, trailing non-digits ignored) wins.
fn parse_firecracker_version(output: &str) -> Option<(u32, u32, u32)> {
    let line = output.lines().next()?;
    line.split_whitespace().find_map(|tok| {
        let t = tok.trim_start_matches('v');
        let mut it = t.split('.');
        let major = it.next()?.parse::<u32>().ok()?;
        let minor = it.next()?.parse::<u32>().ok()?;
        let patch = it
            .next()
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        Some((major, minor, patch))
    })
}

/// Reusable HTTP/1.1 keep-alive connection to a Firecracker API Unix socket.
///
/// Reuses one UDS connection and HTTP handshake across a sequence of config
/// calls (such as `spawn_and_configure`), transparently opening a fresh
/// connection if the server closes the previous one between calls.
struct FcKeepAlive<'a> {
    socket_path: &'a Path,
    pending_stream: Option<UnixStream>,
    conn: Option<(
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        tokio::task::JoinHandle<()>,
    )>,
}

impl<'a> FcKeepAlive<'a> {
    fn new(socket_path: &'a Path, initial_stream: Option<UnixStream>) -> Self {
        Self {
            socket_path,
            pending_stream: initial_stream,
            conn: None,
        }
    }

    async fn put(&mut self, path: &str, body: &serde_json::Value) -> Result<(), VmmError> {
        const MAX_RESPONSE_BYTES: usize = 64 * 1024;
        let budget = std::time::Duration::from_secs(10);
        let body_bytes =
            serde_json::to_vec(body).map_err(|e| VmmError::ApiError(format!("serialize: {e}")))?;

        tokio::time::timeout(budget, async {
            // Confirm any cached keep-alive connection is ready BEFORE writing
            // request bytes. If the server closed it between calls, reconnect
            // cleanly; once `send_request` is invoked we never blindly resend
            // (so non-idempotent actions like `InstanceStart` are sent at most once).
            if let Some((sender, _)) = self.conn.as_mut()
                && sender.ready().await.is_err()
                && let Some((_, old)) = self.conn.take()
            {
                old.abort();
            }

            let (sender, _) = match self.conn.as_mut() {
                Some(existing) => existing,
                None => {
                    let stream = match self.pending_stream.take() {
                        Some(s) => s,
                        None => UnixStream::connect(self.socket_path).await.map_err(|e| {
                            VmmError::ApiError(format!("connect Firecracker API: {e}"))
                        })?,
                    };
                    let (mut sender, connection) =
                        hyper::client::conn::http1::handshake(TokioIo::new(stream))
                            .await
                            .map_err(|e| {
                                VmmError::ApiError(format!("Firecracker HTTP handshake: {e}"))
                            })?;
                    let handle = tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    sender.ready().await.map_err(|e| {
                        handle.abort();
                        VmmError::ApiError(format!("Firecracker HTTP ready: {e}"))
                    })?;
                    self.conn = Some((sender, handle));
                    self.conn.as_mut().expect("inserted above")
                }
            };

            let req = Request::builder()
                .method("PUT")
                .uri(path)
                .header("Host", "localhost")
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| VmmError::ApiError(format!("build request: {e}")))?;

            let resp = match sender.send_request(req).await {
                Ok(resp) => resp,
                Err(e) => {
                    if let Some((_, old)) = self.conn.take() {
                        old.abort();
                    }
                    return Err(VmmError::ApiError(format!("PUT {path}: {e}")));
                }
            };

            let status = resp.status();
            let mut response = resp.into_body();
            let mut retained = Vec::new();
            while let Some(frame) = response.frame().await {
                let frame =
                    frame.map_err(|e| VmmError::ApiError(format!("read response body: {e}")))?;
                if let Ok(data) = frame.into_data() {
                    if data.len() > MAX_RESPONSE_BYTES - retained.len() {
                        return Err(VmmError::ApiError(format!(
                            "PUT {path} response exceeds 64 KiB"
                        )));
                    }
                    retained.extend_from_slice(&data);
                }
            }
            if !status.is_success() {
                let detail = String::from_utf8_lossy(&retained[..retained.len().min(4096)]);
                return Err(VmmError::ApiError(format!(
                    "PUT {path} returned {status}: {detail}{}",
                    if retained.len() > 4096 {
                        " [error body truncated]"
                    } else {
                        ""
                    }
                )));
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            VmmError::ApiError(format!("PUT {path} timed out after {}s", budget.as_secs()))
        })?
    }
}

impl Drop for FcKeepAlive<'_> {
    fn drop(&mut self) {
        if let Some((_, handle)) = self.conn.take() {
            handle.abort();
        }
    }
}

impl FirecrackerBackend {
    #[cfg(target_os = "linux")]
    async fn remove_recovered_runtime(&self, id: Uuid) -> Result<(), VmmError> {
        for suffix in ["sock", "vsock", "boot.log"] {
            crate::termination::remove_runtime_file(
                &self.runtime_dir.join(format!("{id}.{suffix}")),
            )
            .await?;
        }
        crate::serial_capture::remove_serial_log(&self.runtime_dir.join(self.serial_log_file(id)))
            .await?;
        Ok(())
    }

    pub fn new(
        firecracker_bin: impl Into<PathBuf>,
        runtime_dir: impl Into<PathBuf>,
        cgroup: std::sync::Arc<crate::cgroup::CgroupSupervisor>,
    ) -> Self {
        Self {
            firecracker_bin: firecracker_bin.into(),
            free_page_reporting: false,
            fallback_bin: None,
            runtime_dir: runtime_dir.into(),
            instances: Arc::new(Mutex::new(HashMap::new())),
            version_probes: Mutex::new(HashMap::new()),
            cached_version: std::sync::Mutex::new(None),
            creation_locks: crate::creation::CreationLocks::default(),
            cgroup,
        }
    }

    /// Attach a reporting balloon at boot, including on pool templates. The
    /// VM's manual resize permission remains a separate per-VM choice.
    pub fn with_free_page_reporting(mut self, enabled: bool) -> Self {
        self.free_page_reporting = enabled;
        self
    }

    fn balloon_config(&self, manual: bool) -> Option<serde_json::Value> {
        if !manual && !self.free_page_reporting {
            return None;
        }
        let mut device = serde_json::json!({
            "amount_mib": 0,
            "deflate_on_oom": true,
            "stats_polling_interval_s": 0,
        });
        if self.free_page_reporting {
            device["free_page_reporting"] = true.into();
        }
        Some(device)
    }

    /// Run the binary at `path` instead of the configured one from the moment
    /// this process may run it. For a host that has no Firecracker yet: a client
    /// can install one while the daemon runs.
    pub fn with_fallback_binary(mut self, path: PathBuf) -> Self {
        self.fallback_bin = Some(path);
        self
    }

    /// The Firecracker binary to start now.
    fn binary(&self) -> &Path {
        self.fallback_bin
            .as_deref()
            .filter(|path| crate::is_executable_file(path))
            .unwrap_or(&self.firecracker_bin)
    }

    fn binary_identity(&self) -> Option<(u64, u64, u64, std::time::SystemTime)> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(self.binary()).ok()?;
        let mtime = meta.modified().ok()?;
        Some((meta.dev(), meta.ino(), meta.len(), mtime))
    }

    /// Fail with a clear message when the installed Firecracker is too old to
    /// fork (it would otherwise reject the `network_overrides` / `vsock_override`
    /// fields with an opaque 400). Run `firecracker --version` and compare,
    /// caching the result by binary identity so concurrent forks never
    /// serialize on a subprocess spawn.
    async fn assert_firecracker_supports_fork(&self, id: Uuid) -> Result<(), VmmError> {
        let identity = self.binary_identity();
        if let Some(identity) = identity
            && let Some((cached_id, version)) = *self
                .cached_version
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            && cached_id == identity
        {
            return require_fork_support(version);
        }
        let mut probes = self.version_probes.lock().await;
        if probes.contains_key(&id) {
            return Err(VmmError::InvalidConfig(
                "version probe UUID is already allocated".into(),
            ));
        }
        let process = spawn_version_probe(self.binary())?;
        probes.insert(id, process);
        let process = probes.get_mut(&id).unwrap();
        let result = read_version_probe(process).await;
        // Keep ownership on cancellation or failed termination; the UUID cleanup
        // path can retry. Only a confirmed exit releases this pre-allocation child.
        crate::termination::terminate_child(process, "Firecracker version probe").await?;
        let version = result?;
        if let Some(identity) = identity {
            *self
                .cached_version
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((identity, version));
        }
        require_fork_support(version)?;
        probes.remove(&id);
        Ok(())
    }

    /// A bound Unix socket can refuse connections until Firecracker calls listen.
    async fn connect_starting_api(path: &Path) -> Result<UnixStream, VmmError> {
        use std::io::ErrorKind::{ConnectionRefused, NotFound};
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut backoff = Duration::from_millis(2);
            loop {
                match UnixStream::connect(path).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) if matches!(error.kind(), NotFound | ConnectionRefused) => {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_millis(25));
                    }
                    Err(error) => {
                        return Err(VmmError::ApiError(format!(
                            "connect Firecracker API: {error}"
                        )));
                    }
                }
            }
        })
        .await
        .map_err(|_| {
            VmmError::ProcessError(
                "Firecracker API socket did not accept a connection within 5s".into(),
            )
        })?
    }

    /// Send an HTTP request to the Firecracker API over its Unix socket.
    ///
    /// Returns the response body as bytes. On non-2xx status, reads the error
    /// body and includes it in the error message.
    async fn fc_request(
        connect: impl Future<Output = std::io::Result<UnixStream>>,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Bytes, VmmError> {
        let budget = if matches!(path, "/snapshot/create" | "/snapshot/load") {
            std::time::Duration::from_secs(120)
        } else {
            std::time::Duration::from_secs(10)
        };
        tokio::time::timeout(budget, async {
            let stream = connect
                .await
                .map_err(|e| VmmError::ApiError(format!("connect Firecracker API: {e}")))?;
            Self::fc_exchange(stream, method, path, body).await
        })
        .await
        .map_err(|_| {
            VmmError::ApiError(format!(
                "{method} {path} timed out after {}s",
                budget.as_secs()
            ))
        })?
    }

    async fn fc_exchange(
        stream: UnixStream,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Bytes, VmmError> {
        const MAX_RESPONSE_BYTES: usize = 64 * 1024;
        let body_bytes = match body {
            Some(v) => {
                serde_json::to_vec(v).map_err(|e| VmmError::ApiError(format!("serialize: {e}")))?
            }
            None => Vec::new(),
        };
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "localhost")
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| VmmError::ApiError(format!("build request: {e}")))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| VmmError::ApiError(format!("Firecracker HTTP handshake: {e}")))?;
        // The HTTP driver owns the socket. Always abort it on return, timeout or
        // caller cancellation instead of leaving a detached pooled connection.
        struct ConnectionTask(tokio::task::JoinHandle<()>);
        impl Drop for ConnectionTask {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _connection = ConnectionTask(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| VmmError::ApiError(format!("{method} {path}: {e}")))?;
        let status = resp.status();
        let mut response = resp.into_body();
        let mut retained = Vec::new();
        while let Some(frame) = response.frame().await {
            let frame =
                frame.map_err(|e| VmmError::ApiError(format!("read response body: {e}")))?;
            if let Ok(data) = frame.into_data() {
                if data.len() > MAX_RESPONSE_BYTES - retained.len() {
                    return Err(VmmError::ApiError(format!(
                        "{method} {path} response exceeds 64 KiB"
                    )));
                }
                retained.extend_from_slice(&data);
            }
        }
        if !status.is_success() {
            let detail = String::from_utf8_lossy(&retained[..retained.len().min(4096)]);
            return Err(VmmError::ApiError(format!(
                "{method} {path} returned {status}: {detail}{}",
                if retained.len() > 4096 {
                    " [error body truncated]"
                } else {
                    ""
                }
            )));
        }
        Ok(Bytes::from(retained))
    }

    /// Convenience wrapper for PUT requests (most Firecracker config endpoints).
    async fn fc_put(
        socket_path: &Path,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<(), VmmError> {
        Self::fc_request(UnixStream::connect(socket_path), "PUT", path, Some(body)).await?;
        Ok(())
    }

    /// Convenience wrapper for PATCH requests (runtime Firecracker updates).
    async fn fc_patch(
        socket_path: &Path,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<(), VmmError> {
        Self::fc_request(UnixStream::connect(socket_path), "PATCH", path, Some(body)).await?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_private_disk(pid: Option<u32>, rootfs: &Path) -> Result<(), VmmError> {
        use std::os::unix::fs::MetadataExt;
        let disk = std::fs::symlink_metadata(rootfs)?;
        let pid =
            pid.ok_or_else(|| VmmError::ProcessError("missing Firecracker process".into()))?;
        if disk.is_file() && disk.nlink() == 1 {
            for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
                if let Ok(file) = std::fs::metadata(entry?.path())
                    && file.dev() == disk.dev()
                    && file.ino() == disk.ino()
                {
                    return Ok(());
                }
            }
        }
        Err(VmmError::InvalidConfig(format!(
            "cannot verify the paused VM holds its private root disk {}; check the VM disk before retrying",
            rootfs.display()
        )))
    }

    #[cfg(not(target_os = "linux"))]
    fn verify_private_disk(_pid: Option<u32>, _rootfs: &Path) -> Result<(), VmmError> {
        Err(VmmError::Unsupported(
            "Firecracker fork disk verification requires Linux".into(),
        ))
    }

    async fn bind_private_disk(
        socket: &Path,
        pid: Option<u32>,
        rootfs: &Path,
    ) -> Result<(), VmmError> {
        Self::verify_private_disk(pid, rootfs)?;
        Self::fc_patch(
            socket,
            "/drives/rootfs",
            &serde_json::json!({
                "drive_id": "rootfs", "path_on_host": Self::path_to_str(rootfs, "private rootfs")?,
            }),
        )
        .await
    }

    /// Check the process serving this socket, including any binary installed
    /// after daemon startup. A snapshot can retain the reporting balloon.
    async fn check_reporting_support(&self, socket: &Path) -> Result<(), VmmError> {
        if self.free_page_reporting {
            let version = Self::fc_instance_version(socket).await?;
            if parse_firecracker_version(&version).is_none_or(|v| v < RESTORE_SAFE_FIRECRACKER) {
                return Err(VmmError::Unsupported(format!(
                    "free page reporting requires Firecracker 1.16.2 or newer, got {version:?}"
                )));
            }
        }
        Ok(())
    }

    /// Read the running Firecracker's reported version via `GET /`.
    async fn fc_instance_version(socket_path: &Path) -> Result<String, VmmError> {
        let bytes = Self::fc_request(UnixStream::connect(socket_path), "GET", "/", None).await?;
        let v: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| VmmError::ApiError(format!("parse instance info: {e}")))?;
        Ok(v.get("vmm_version")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string())
    }

    fn path_to_str<'a>(path: &'a Path, label: &str) -> Result<&'a str, VmmError> {
        path.to_str()
            .ok_or_else(|| VmmError::InvalidConfig(format!("{label} is not valid UTF-8")))
    }

    /// Default kernel command line used when the caller does not supply `kernel_args`.
    ///
    /// When booting without an initrd the kernel must mount the root filesystem
    /// itself, so `root=/dev/vda rw` is appended after `pci=off`. With an
    /// initrd present the initrd handles root mounting and the argument is omitted.
    ///
    /// husker-core always supplies `kernel_args` for direct-kernel boots, so this
    /// is a fallback for external callers; it carries
    /// [`crate::LEGACY_PROBE_SUPPRESSION`] so those callers get the same boot
    /// latency as the managed path.
    fn default_boot_args(has_initrd: bool) -> String {
        let base = "console=ttyS0 reboot=k panic=1 pci=off";
        let root = if has_initrd { "" } else { " root=/dev/vda rw" };
        format!(
            "{base} {probe}{root} ip=172.20.0.2::172.20.0.1:255.255.255.252::eth0:off",
            probe = crate::LEGACY_PROBE_SUPPRESSION,
        )
    }

    fn boot_source_payload(
        kernel_image_path: &str,
        boot_args: &str,
        initrd_path: Option<&str>,
    ) -> serde_json::Value {
        let mut payload = serde_json::json!({
            "kernel_image_path": kernel_image_path,
            "boot_args": boot_args,
        });
        if let Some(initrd_path) = initrd_path {
            payload["initrd_path"] = serde_json::json!(initrd_path);
        }
        payload
    }

    /// Spawn a Firecracker process, configure it, and start the VM.
    ///
    /// Separated from `create_vm` so the caller can clean up the serial log
    /// file on any failure (spawn, API config, or start).
    #[allow(clippy::too_many_arguments)]
    async fn spawn_and_configure(
        &self,
        id: Uuid,
        config: VmConfig,
        socket_path: &Path,
        boot_log_path: &Path,
        vsock_path: &Path,
        serial_log_path: &Path,
        serial: (std::process::Stdio, crate::serial_capture::SerialCapture),
        stderr_file: std::fs::File,
        vm_cgroup: crate::cgroup::VmCgroup,
    ) -> Result<VmInfo, VmmError> {
        let (serial_output, serial_capture) = serial;
        let first_diff = cfg!(all(target_os = "linux", feature = "pool-bench"))
            && std::env::var("HUSKER_BENCH_DIFF_TEMPLATE").as_deref() == Ok(&config.name);

        // Hold the registry across synchronous spawn and insertion: no await
        // may strand a live child before a retryable owner is published.
        let mut instances = self.instances.lock().await;
        // Spawn the Firecracker process
        let process = match tokio::process::Command::new(self.binary())
            .arg("--api-sock")
            .arg(socket_path)
            .arg("--log-path")
            .arg(boot_log_path)
            .arg("--level")
            .arg("Info")
            .stdout(serial_output)
            .stderr(stderr_file)
            .kill_on_drop(true)
            .spawn()
        {
            Ok(p) => p,
            Err(e) => {
                return Err(VmmError::ProcessError(format!("spawn firecracker: {e}")));
            }
        };

        let pid = process.id();
        instances.insert(
            id,
            FcInstance {
                info: VmInfo {
                    id,
                    name: config.name.clone(),
                    state: VmState::Creating,
                    pid,
                    vcpu_count: config.vcpu_count,
                    mem_size_mib: config.mem_size_mib,
                    vsock_cid: config.vsock_cid,
                },
                socket_path: socket_path.to_owned(),
                vsock_path: vsock_path.to_owned(),
                boot_log_path: boot_log_path.to_owned(),
                serial_log_path: serial_log_path.to_owned(),
                serial_capture: Some(serial_capture),
                process,
                fork_source: None,
                first_diff,
                balloon: config.balloon,
                cgroup: vm_cgroup,
            },
        );
        if let Some(p) = pid
            && let Err(e) = instances.get(&id).unwrap().cgroup.place(p)
        {
            return Err(VmmError::ProcessError(format!("place vmm in cgroup: {e}")));
        }
        #[cfg(target_os = "linux")]
        let recovery = if config.factory_recovery
            && config.network_disabled
            && config.tap_device.is_none()
            && let Some(cgroup) = self.cgroup.recovery_path(id)
        {
            Some(crate::recovery::Receipt::capture(
                &instances.get(&id).unwrap().info,
                &cgroup,
            )?)
        } else {
            None
        };
        drop(instances);
        #[cfg(target_os = "linux")]
        if let Some(receipt) = recovery {
            // Persist before API configuration acquires guest devices. A crash
            // before this receipt remains pending; never infer proof from absence.
            let runtime = self.runtime_dir.clone();
            tokio::task::spawn_blocking(move || receipt.persist(&runtime))
                .await
                .map_err(|error| {
                    VmmError::ProcessError(format!("persist recovery receipt: {error}"))
                })??;
        }

        let api = Self::connect_starting_api(socket_path).await?;
        self.check_reporting_support(socket_path).await?;

        // Configure the VM via the Firecracker API
        let kernel_args = config
            .kernel_args
            .clone()
            .unwrap_or_else(|| Self::default_boot_args(config.initrd_path.is_some()));

        let kernel_path_str = Self::path_to_str(&config.kernel_path, "kernel_path")?;
        let rootfs_path_str = Self::path_to_str(&config.rootfs_path, "rootfs_path")?;
        let vsock_path_str = Self::path_to_str(vsock_path, "vsock_path")?;
        let initrd_path_str = config
            .initrd_path
            .as_deref()
            .map(|path| Self::path_to_str(path, "initrd_path"))
            .transpose()?;

        // Keep a single HTTP/1.1 connection open across all configuration PUTs
        // (Firecracker's micro_http supports keep-alive), falling back to a fresh
        // UDS connect if the server closes the connection between calls.
        let mut fc_conn = FcKeepAlive::new(socket_path, Some(api));

        // Boot source
        let boot_source = Self::boot_source_payload(kernel_path_str, &kernel_args, initrd_path_str);
        fc_conn.put("/boot-source", &boot_source).await?;

        // Root drive
        fc_conn
            .put(
                "/drives/rootfs",
                &serde_json::json!({
                    "drive_id": "rootfs",
                    "path_on_host": rootfs_path_str,
                    "is_root_device": true,
                    "is_read_only": false,
                }),
            )
            .await?;

        // Volume drive (second virtio disk, /dev/vdb in the guest)
        if let Some(ref vol_path) = config.volume_path {
            let vol_path_str = Self::path_to_str(vol_path, "volume_path")?;
            fc_conn
                .put(
                    "/drives/volume",
                    &serde_json::json!({
                        "drive_id": "volume",
                        "path_on_host": vol_path_str,
                        "is_root_device": false,
                        "is_read_only": false,
                    }),
                )
                .await?;
        }

        let mut machine = serde_json::json!({
            "vcpu_count": config.vcpu_count,
            "mem_size_mib": config.mem_size_mib,
        });
        if first_diff {
            // Without tracking, mincore can miss swapped-out pages.
            machine["track_dirty_pages"] = true.into();
        }
        fc_conn.put("/machine-config", &machine).await?;

        // Network interface (optional)
        if let Some(ref tap) = config.tap_device {
            let mac = config
                .guest_mac
                .clone()
                .unwrap_or_else(|| "AA:FC:00:00:00:01".into());
            fc_conn
                .put(
                    "/network-interfaces/eth0",
                    &serde_json::json!({
                        "iface_id": "eth0",
                        "guest_mac": mac,
                        "host_dev_name": tap,
                    }),
                )
                .await?;
        }

        // Vsock
        fc_conn
            .put(
                "/vsock",
                &serde_json::json!({
                    "guest_cid": config.vsock_cid,
                    "uds_path": vsock_path_str,
                }),
            )
            .await?;

        // Balloon device (must be configured before InstanceStart)
        if let Some(device) = self.balloon_config(config.balloon) {
            fc_conn.put("/balloon", &device).await?;
        }

        // Start the VM
        fc_conn
            .put(
                "/actions",
                &serde_json::json!({
                    "action_type": "InstanceStart",
                }),
            )
            .await?;

        let info = VmInfo {
            id,
            name: config.name,
            state: VmState::Running,
            pid,
            vcpu_count: config.vcpu_count,
            mem_size_mib: config.mem_size_mib,
            vsock_cid: config.vsock_cid,
        };

        self.instances
            .lock()
            .await
            .get_mut(&id)
            .ok_or(VmmError::VmNotFound(id))?
            .info = info.clone();

        Ok(info)
    }
}

impl VmmBackend for FirecrackerBackend {
    type VsockStream = tokio::net::UnixStream;

    fn backend_kind(&self) -> &'static str {
        "firecracker"
    }

    async fn create_vm(
        &self,
        selection: crate::BackendSelection,
        config: VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        selection.validate_for_backend(&config, BackendKind::Firecracker)?;
        if !config.host_shares.is_empty() {
            return Err(VmmError::Unsupported(
                "host bind-mounts (--mount) are not supported on Firecracker; use --vmm qemu"
                    .into(),
            ));
        }
        if !matches!(config.boot, crate::BootMode::DirectKernel) {
            return Err(VmmError::InvalidConfig(
                "Firecracker only supports BootMode::DirectKernel".into(),
            ));
        }
        // Check for duplicate names
        {
            let instances = self.instances.lock().await;
            if instances.values().any(|i| i.info.name == config.name) {
                return Err(VmmError::VmAlreadyExists(config.name));
            }
        }

        if config.factory_recovery
            && (!config.network_disabled
                || config.tap_device.is_some()
                || config
                    .name
                    .strip_prefix("job-")
                    .and_then(|job| Uuid::parse_str(job).ok())
                    .is_none())
        {
            return Err(VmmError::InvalidConfig(
                "factory recovery requires an offline job generation".into(),
            ));
        }
        let id = crate::creation_id(&config)?;
        let _creation = self.creation_locks.lock(id).await;
        if self.instances.lock().await.contains_key(&id)
            || self.version_probes.lock().await.contains_key(&id)
        {
            return Err(VmmError::InvalidConfig(
                "requested VM UUID is already allocated".into(),
            ));
        }
        let vm_cgroup = self.cgroup.create_for_boot(id, &config)?;
        let socket_path = self.runtime_dir.join(format!("{id}.sock"));
        let boot_log_path = self.runtime_dir.join(format!("{id}.boot.log"));
        let vsock_path = self.runtime_dir.join(format!("{id}.vsock"));
        let serial_log_path = self.runtime_dir.join(self.serial_log_file(id));

        tokio::fs::create_dir_all(&self.runtime_dir).await?;

        // Firecracker requires the log file to exist before startup
        tokio::fs::write(&boot_log_path, b"").await?;

        // Firecracker writes guest serial console (ttyS0) to stdout.
        // Capture it to a file so `husker logs` can read it.
        let serial = crate::serial_capture::SerialCapture::for_child(&serial_log_path)?;

        // FC process stderr goes to the FC log file (separate from guest serial).
        let stderr_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&boot_log_path)
            .map_err(|e| VmmError::ProcessError(format!("open FC log for stderr: {e}")))?;

        // Spawn, configure, and start. Once spawned, a failed or cancelled boot
        // retains its child, cgroup and runtime files until confirmed destroy.
        match self
            .spawn_and_configure(
                id,
                config,
                &socket_path,
                &boot_log_path,
                &vsock_path,
                &serial_log_path,
                serial,
                stderr_file,
                vm_cgroup,
            )
            .await
        {
            Ok(info) => Ok(CreatedVm::new(info, selection)),
            Err(e) => {
                // Capture diagnostics while retaining any spawned owner.
                let serial_tail = crate::tail_lines(&serial_log_path, 20);
                let boot_tail = crate::tail_lines(&boot_log_path, 20);
                let mut instances = self.instances.lock().await;
                if let Some(instance) = instances.get_mut(&id) {
                    instance.info.state = VmState::Failed;
                } else {
                    // No child was spawned; these files have no live owner.
                    let _ = std::fs::remove_file(crate::serial_log::compaction_staging_path(
                        &serial_log_path,
                    ));
                    let _ = std::fs::remove_file(&serial_log_path);
                    let _ = std::fs::remove_file(&boot_log_path);
                    let _ = std::fs::remove_file(&socket_path);
                    let _ = std::fs::remove_file(&vsock_path);
                }
                let mut msg = format!("{e}");
                crate::append_log_tails(&mut msg, serial_tail, boot_tail, "firecracker boot log");
                Err(VmmError::ProcessError(msg))
            }
        }
    }

    async fn stop_vm(&self, id: Uuid) -> Result<(), VmmError> {
        // Extract what we need, then drop the lock before making the API call.
        // A guest that has already ended itself (the agent rebooted it on the
        // host's request) has no API to call and nothing to wait for.
        let socket_path = {
            let mut instances = self.instances.lock().await;
            let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
            if matches!(instance.process.try_wait(), Ok(Some(_))) {
                settle_stopped(instance).await;
                return Ok(());
            }
            instance.socket_path.clone()
        };

        let graceful_request = Self::fc_put(
            &socket_path,
            "/actions",
            &serde_json::json!({ "action_type": "SendCtrlAltDel" }),
        )
        .await;

        // Do not return while Firecracker can still hold the TAP open: shutdown
        // cleanup runs immediately after this call.
        let grace = match graceful_request {
            Ok(()) => GUEST_SHUTDOWN_GRACE,
            Err(error) => {
                tracing::warn!(%id, %error, "guest shutdown request failed; force-stopping firecracker");
                std::time::Duration::ZERO
            }
        };
        match wait_for_exit_or_kill(&self.instances, id, grace).await? {
            GuestExit::Clean => {}
            GuestExit::Forced => {
                tracing::warn!(%id, "guest did not exit cleanly; force-killed firecracker");
            }
            GuestExit::Gone => return Ok(()),
        }

        let mut instances = self.instances.lock().await;
        if let Some(instance) = instances.get_mut(&id) {
            settle_stopped(instance).await;
        }
        Ok(())
    }

    async fn abort_create(&self, id: Uuid) -> Result<(), VmmError> {
        crate::abort_registered_create(self.destroy_vm(id).await)
    }

    #[cfg(target_os = "linux")]
    async fn recover_restored_fork(
        &self,
        id: Uuid,
        name: &str,
        cid: u32,
        vm_dir: &Path,
    ) -> Result<bool, VmmError> {
        let _creation = self.creation_locks.lock(id).await;
        if self.instances.lock().await.contains_key(&id)
            || self.version_probes.lock().await.contains_key(&id)
        {
            return Ok(false);
        }
        let receipt = match crate::recovery::Receipt::load(vm_dir, id) {
            Ok(receipt) => receipt,
            Err(VmmError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        receipt
            .confirm_fork(
                id,
                name,
                cid,
                &self.runtime_dir,
                self.cgroup.recovery_path(id).as_deref(),
            )
            .await?;
        self.remove_recovered_runtime(id).await?;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    async fn recover_factory_allocation(
        &self,
        id: Uuid,
        name: &str,
        cid: u32,
    ) -> Result<(), VmmError> {
        let _creation = self.creation_locks.lock(id).await;
        if self.instances.lock().await.contains_key(&id)
            || self.version_probes.lock().await.contains_key(&id)
        {
            return Err(VmmError::InvalidConfig(
                "factory generation still has a backend owner".into(),
            ));
        }
        let cgroup = self.cgroup.recovery_path(id).ok_or_else(|| {
            VmmError::Unsupported("factory recovery requires cgroup supervision".into())
        })?;
        let receipt = crate::recovery::Receipt::load(&self.runtime_dir, id)?;
        receipt
            .confirm(id, name, cid, &self.runtime_dir, &cgroup)
            .await?;
        self.remove_recovered_runtime(id).await?;
        // Retain the receipt until core durably journals destruction. Retries
        // after a journal failure can repeat the same exact-generation proof.
        Ok(())
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let _creation = self.creation_locks.lock(id).await;
        let probe_removed = {
            let mut probes = self.version_probes.lock().await;
            if let Some(probe) = probes.get_mut(&id) {
                crate::termination::terminate_child(probe, "Firecracker version probe").await?;
                probes.remove(&id);
                true
            } else {
                false
            }
        };
        let mut instances = self.instances.lock().await;
        if probe_removed && !instances.contains_key(&id) {
            return Ok(());
        }
        let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
        tracing::debug!(%id, "destroying firecracker VM");
        crate::termination::terminate_child(&mut instance.process, "firecracker").await?;
        crate::serial_capture::finish_child_capture(&mut instance.serial_capture).await;
        if let Some(source) = instance.fork_source.as_mut() {
            source.alias.undo()?;
        }
        instance.fork_source = None;
        for path in [
            &instance.socket_path,
            &instance.vsock_path,
            &instance.boot_log_path,
        ] {
            crate::termination::remove_runtime_file(path).await?;
        }
        crate::serial_capture::remove_serial_log(&instance.serial_log_path).await?;
        instance.cgroup.remove_confirmed().await.map_err(|error| {
            VmmError::ProcessError(format!("confirm VMM cgroup cleanup: {error}"))
        })?;
        instances.remove(&id);
        Ok(())
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        let mut instances = self.instances.lock().await;
        let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;

        // Check if the process is still alive
        if instance.info.state == VmState::Running || instance.info.state == VmState::Paused {
            match instance.process.try_wait() {
                Ok(Some(_)) => {
                    // Process exited: mark as stopped and reap the now-empty cgroup.
                    instance.info.state = VmState::Stopped;
                    instance.info.pid = None;
                    instance.cgroup.remove().await;
                }
                Ok(None) => {} // Still running
                Err(_) => {
                    // try_wait() failed: the process state is ambiguous (it may
                    // still be alive), so do NOT reap the cgroup here. remove()
                    // SIGKILLs any pids in the cgroup, which could kill a live
                    // VMM. destroy_vm and the startup orphan sweep reclaim it.
                    // The answer is not stored, so the next call asks again.
                    let mut unsure = instance.info.clone();
                    unsure.state = VmState::Failed;
                    unsure.pid = None;
                    return Ok(unsure);
                }
            }
        }

        Ok(instance.info.clone())
    }

    async fn pause_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let socket_path = {
            let instances = self.instances.lock().await;
            let instance = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
            instance.socket_path.clone()
        };

        Self::fc_patch(
            &socket_path,
            "/vm",
            &serde_json::json!({ "state": "Paused" }),
        )
        .await?;

        let mut instances = self.instances.lock().await;
        if let Some(instance) = instances.get_mut(&id) {
            instance.info.state = VmState::Paused;
        }
        Ok(())
    }

    async fn resume_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let socket_path = {
            let instances = self.instances.lock().await;
            let instance = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
            instance.socket_path.clone()
        };

        Self::fc_patch(
            &socket_path,
            "/vm",
            &serde_json::json!({ "state": "Resumed" }),
        )
        .await?;

        let mut instances = self.instances.lock().await;
        if let Some(instance) = instances.get_mut(&id) {
            instance.info.state = VmState::Running;
        }
        Ok(())
    }

    async fn bind_fork_rootfs(&self, id: Uuid, rootfs: &Path) -> Result<(), VmmError> {
        let (socket, pid) = {
            let instances = self.instances.lock().await;
            let instance = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
            if instance.info.state != VmState::Paused {
                return Err(VmmError::InvalidConfig(
                    "fork disk binding requires a paused VM".into(),
                ));
            }
            (instance.socket_path.clone(), instance.process.id())
        };
        Self::bind_private_disk(&socket, pid, rootfs).await
    }

    async fn snapshot_vm(&self, id: Uuid, dst: &SnapshotPaths) -> Result<SnapshotMeta, VmmError> {
        let (socket_path, first_diff, pid) = {
            let mut instances = self.instances.lock().await;
            let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
            if instance.info.state != VmState::Paused {
                return Err(VmmError::InvalidConfig(
                    "snapshot_vm requires the VM to be paused first".into(),
                ));
            }
            // Consume eligibility before any I/O. A retry after an ambiguous
            // failure must never depend on the previous dirty bitmap.
            (
                instance.socket_path.clone(),
                std::mem::take(&mut instance.first_diff),
                instance.info.pid,
            )
        };

        prepare_snapshot_dir(&dst.dir).await?;
        let vmstate = Self::path_to_str(&dst.vmstate, "vmstate")?;
        let memory = Self::path_to_str(&dst.memory, "memory")?;
        let kind = if first_diff {
            // Firecracker overlays a Diff onto any existing same-size file.
            // Reserve a new, empty file inside the private slot.
            tokio::fs::File::create_new(&dst.memory).await?;
            "Diff"
        } else {
            "Full"
        };
        let written_before = write_bytes(pid);
        let started = std::time::Instant::now();
        let capture_to = |kind: &str, state: &str, mem: &str| {
            serde_json::json!({
                "snapshot_type": kind,
                "snapshot_path": state,
                "mem_file_path": mem,
            })
        };
        Self::fc_put(
            &socket_path,
            "/snapshot/create",
            &capture_to(kind, vmstate, memory),
        )
        .await?;
        let capture = started.elapsed();
        let written = write_bytes(pid)
            .zip(written_before)
            .and_then(|(end, start)| end.checked_sub(start));
        restrict_snapshot_files(dst).await?;
        let scan = std::time::Instant::now();
        #[cfg(target_os = "linux")]
        if !first_diff {
            release_zero_pages(&dst.memory).await;
        }
        tracing::info!(
            %id, kind, capture_us = capture.as_micros() as u64,
            scan_us = if first_diff { 0 } else { scan.elapsed().as_micros() as u64 },
            write_bytes = written,
            "snapshot phases"
        );

        // A second Full controls for guest memory that changes between
        // successive captures even while the vCPUs remain paused.
        #[cfg(all(target_os = "linux", feature = "pool-bench"))]
        if first_diff && std::env::var_os("HUSKER_BENCH_COMPARE").is_some() {
            for name in ["reference", "control"] {
                let reference = SnapshotPaths::in_dir(dst.dir.join(name));
                prepare_snapshot_dir(&reference.dir).await?;
                let body = capture_to(
                    "Full",
                    Self::path_to_str(&reference.vmstate, "vmstate")?,
                    Self::path_to_str(&reference.memory, "memory")?,
                );
                Self::fc_put(&socket_path, "/snapshot/create", &body).await?;
                restrict_snapshot_files(&reference).await?;
            }
        }

        let vmm_version = Self::fc_instance_version(&socket_path)
            .await
            .unwrap_or_default();

        Ok(SnapshotMeta {
            backend: "firecracker".into(),
            vmm_version,
        })
    }

    async fn restore_vm(
        &self,
        src: &SnapshotPaths,
        target: RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        // A fork loads paused through the source alias, rebinds its disk, then resumes.
        // Common identity plus per-target specifics. Each restore binds its OWN
        // vsock UDS path (`<runtime>/<id>.vsock`) and overrides the snapshot's
        // embedded path via `vsock_override` (below), so concurrent forks of one
        // snapshot never collide on the host socket. `Fork` additionally rebinds
        // the NIC to a fresh TAP and aliases the embedded source rootfs to the
        // fork's clone during load.
        #[cfg(target_os = "linux")]
        let new_allocation = matches!(
            &target,
            RestoreTarget::Fork {
                new_allocation: true,
                ..
            }
        );
        let (id, name, vcpu_count, mem_size_mib, vsock_cid, private_rootfs, fork) = match target {
            RestoreTarget::Resume {
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                private_rootfs,
            } => (
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                private_rootfs,
                None,
            ),
            RestoreTarget::Fork {
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                tap_device,
                source_rootfs,
                fork_rootfs,
                source_lock,
                ..
            } => (
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                None,
                Some((tap_device, source_rootfs, fork_rootfs, source_lock)),
            ),
        };
        let _creation = self.creation_locks.lock(id).await;
        if self.instances.lock().await.contains_key(&id)
            || self.version_probes.lock().await.contains_key(&id)
        {
            return Err(VmmError::InvalidConfig(
                "restore VM UUID is already allocated".into(),
            ));
        }
        let vm_cgroup = self.cgroup.create_vm_cgroup(id, vcpu_count, mem_size_mib)?;
        let vsock_path = self.runtime_dir.join(format!("{id}.vsock"));

        // A fork rebinds the guest NIC to a fresh host TAP via the
        // `network_overrides` field on `/snapshot/load`, which Firecracker only
        // understands from 1.12.0 on. Check up front so an old binary fails with
        // a clear, actionable message instead of an opaque deserialization 400.
        if fork.is_some() {
            self.assert_firecracker_supports_fork(id).await?;
        }

        let fork_source = match &fork {
            Some((_, source, clone, lock)) => Some(ForkSource {
                _source_lock: lock.clone(),
                alias: RootfsAlias::prepare(source, clone)?,
            }),
            None => None,
        };

        // Convert the snapshot/memory/vsock paths to &str up front, before
        // creating any runtime files, so a (rare) non-UTF-8 path returns without
        // leaking the socket and log files created below.
        let snapshot = Self::path_to_str(&src.vmstate, "vmstate")?;
        let mem = Self::path_to_str(&src.memory, "memory")?;
        let vsock_path_str = Self::path_to_str(&vsock_path, "vsock_path")?;

        let socket_path = self.runtime_dir.join(format!("{id}.sock"));
        let boot_log_path = self.runtime_dir.join(format!("{id}.boot.log"));
        let serial_log_path = self.runtime_dir.join(self.serial_log_file(id));

        tokio::fs::create_dir_all(&self.runtime_dir).await?;
        // Clear any stale socket so Firecracker can bind a fresh one.
        let _ = tokio::fs::remove_file(&socket_path).await;
        tokio::fs::write(&boot_log_path, b"").await?;

        let (serial_output, serial_capture) =
            crate::serial_capture::SerialCapture::for_child(&serial_log_path)?;
        let stderr_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&boot_log_path)
            .map_err(|e| VmmError::ProcessError(format!("open FC log for stderr: {e}")))?;

        // Publish the child before any readiness or API await. Destruction
        // serializes with this restore and confirms exit before deleting files.
        let mut instances = self.instances.lock().await;
        let process = match tokio::process::Command::new(self.binary())
            .arg("--api-sock")
            .arg(&socket_path)
            .arg("--log-path")
            .arg(&boot_log_path)
            .arg("--level")
            .arg("Info")
            .stdout(serial_output)
            .stderr(stderr_file)
            .kill_on_drop(true)
            .spawn()
        {
            Ok(p) => p,
            Err(e) => {
                return Err(VmmError::ProcessError(format!("spawn firecracker: {e}")));
            }
        };
        let pid = process.id();
        instances.insert(
            id,
            FcInstance {
                info: VmInfo {
                    id,
                    name,
                    state: VmState::Creating,
                    pid,
                    vcpu_count,
                    mem_size_mib,
                    vsock_cid,
                },
                socket_path: socket_path.clone(),
                vsock_path: vsock_path.clone(),
                boot_log_path: boot_log_path.clone(),
                serial_log_path: serial_log_path.clone(),
                serial_capture: Some(serial_capture),
                process,
                fork_source,
                first_diff: false,
                balloon: false,
                cgroup: vm_cgroup,
            },
        );
        if let Some(p) = pid
            && let Err(e) = instances.get(&id).unwrap().cgroup.place(p)
        {
            instances.get_mut(&id).unwrap().info.state = VmState::Failed;
            return Err(VmmError::ProcessError(format!("place vmm in cgroup: {e}")));
        }
        drop(instances);

        let result = async {
            let api = Self::connect_starting_api(&socket_path).await?;
            self.check_reporting_support(&socket_path).await?;

            // `vsock_override` rebinds the vsock to this VM's own socket path: a resumed
            // VM rebinds its own, a fork gets a fresh one (so concurrent forks of one
            // snapshot do not collide). Resume keeps the snapshot's NIC; fork rebinds
            // the NIC to its own fresh TAP and aliases the embedded source rootfs to
            // the fork's clone for the duration of the load.
            let mut load_body = serde_json::json!({
                "snapshot_path": snapshot,
                "mem_file_path": mem,
                "resume_vm": fork.is_none() && private_rootfs.is_none(),
                "vsock_override": { "uds_path": vsock_path_str },
            });
            if let Some((tap, _, _, _)) = &fork {
                load_body["network_overrides"] = serde_json::json!([{
                    "iface_id": "eth0",
                    "host_dev_name": tap,
                }]);
                let mut instances = self.instances.lock().await;
                instances
                    .get_mut(&id)
                    .ok_or(VmmError::VmNotFound(id))?
                    .fork_source
                    .as_mut()
                    .expect("registered fork source")
                    .alias
                    .activate()?;
            }

            if let Err(e) = Self::fc_request(
                std::future::ready(Ok(api)),
                "PUT",
                "/snapshot/load",
                Some(&load_body),
            )
            .await
            {
                // Capture diagnostics while retaining process and file ownership.
                // Source alias and lock remain owned until confirmed destruction.
                let serial_tail = crate::tail_lines(&serial_log_path, 20);
                let boot_tail = crate::tail_lines(&boot_log_path, 20);
                let mut msg = format!("{e}");
                crate::append_log_tails(&mut msg, serial_tail, boot_tail, "firecracker boot log");
                return Err(VmmError::ProcessError(msg));
            }
            if let Some((_, _, clone, _)) = &fork {
                // Load opens the clone via the temporary alias. Updating the device
                // makes subsequent snapshots name the clone even after source deletion.
                Self::bind_private_disk(&socket_path, pid, clone).await?;
            } else if let Some(rootfs) = &private_rootfs {
                Self::verify_private_disk(pid, rootfs)?;
            }
            // Firecracker now holds the fork's rootfs fd open; undo the alias so the
            // source keeps its own disk for a later resume.
            let mut instances = self.instances.lock().await;
            let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
            if let Some(source) = instance.fork_source.as_mut() {
                source.alias.undo()?;
            }
            instance.fork_source = None;
            // The clone directory is lease-owned. Recovery can retire this fork
            // only after the load succeeds and the source disk alias is undone.
            #[cfg(target_os = "linux")]
            if new_allocation && let Some((_, _, clone, _)) = &fork {
                let dir = clone
                    .parent()
                    .ok_or_else(|| VmmError::InvalidConfig("fork clone has no parent".into()))?;
                crate::recovery::Receipt::capture_fork(
                    &instance.info,
                    self.cgroup.recovery_path(id).as_deref(),
                )?
                .persist(dir)?;
            }
            drop(instances);
            // The alias is restored and recovery owns the private disk. Release
            // the remaining source guard before waiting for the child's vCPUs.
            let resume = fork.is_some() || private_rootfs.is_some();
            drop(fork);
            if resume {
                Self::fc_patch(
                    &socket_path,
                    "/vm",
                    &serde_json::json!({"state": "Resumed"}),
                )
                .await?;
            }
            Ok(())
        }
        .await;
        let mut instances = self.instances.lock().await;
        let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
        instance.info.state = if result.is_ok() {
            VmState::Running
        } else {
            VmState::Failed
        };
        result?;
        Ok(instance.info.clone())
    }

    async fn vsock_connect(&self, id: Uuid, port: u32) -> Result<Self::VsockStream, VmmError> {
        let vsock_path = {
            let instances = self.instances.lock().await;
            let inst = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
            inst.vsock_path.clone()
        };

        crate::vsock::connect_firecracker_vsock(&vsock_path, port)
            .await
            .map_err(|e| VmmError::ProcessError(format!("{e}")))
    }

    async fn set_balloon(&self, id: Uuid, amount_mib: u32) -> Result<(), VmmError> {
        let (socket_path, balloon) = {
            let instances = self.instances.lock().await;
            let inst = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
            (inst.socket_path.clone(), inst.balloon)
        };
        if !balloon {
            return Err(VmmError::InvalidConfig(
                "VM was created without a balloon device; rebuild with VmConfig.balloon = true"
                    .into(),
            ));
        }
        Self::fc_patch(
            &socket_path,
            "/balloon",
            &serde_json::json!({ "amount_mib": amount_mib }),
        )
        .await
    }
}

/// Create the snapshot directory readable by its owner only. The guest-memory
/// file holds everything that was in RAM, secrets included, and Firecracker
/// creates it with the daemon's umask; a private directory keeps it unreadable
/// from the moment it exists.
async fn prepare_snapshot_dir(dir: &Path) -> Result<(), VmmError> {
    tokio::fs::create_dir_all(dir).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await?;
    }
    Ok(())
}

/// Make the memory and device-state files readable by their owner only.
async fn restrict_snapshot_files(dst: &SnapshotPaths) -> Result<(), VmmError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&dst.memory, &dst.vmstate] {
            tokio::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).await?;
        }
    }
    #[cfg(not(unix))]
    let _ = dst;
    Ok(())
}

/// Kernel-accounted writes by the VMM, including the state file and logs.
fn write_bytes(pid: Option<u32>) -> Option<u64> {
    if !cfg!(all(target_os = "linux", feature = "pool-bench")) {
        return None;
    }
    let io = std::fs::read_to_string(format!("/proc/{}/io", pid?)).ok()?;
    io.lines()
        .find_map(|line| line.strip_prefix("write_bytes: ")?.parse().ok())
}

/// Give the all-zero pages of a Firecracker memory file back to the filesystem.
///
/// Firecracker writes the whole configured guest RAM, so every suspended or
/// snapshotted 1 GiB guest held 1 GiB of disk even when idle. Most of that is
/// zeros: on husker01 an idle 1 GiB guest dropped to 65 MiB, at about 0.5 s per
/// GiB. A punched hole reads back as zeros and Firecracker maps the file
/// privately on restore, so contents and file size stay the same and only disk
/// use changes. A failure leaves a valid, fully allocated file, so it is logged
/// instead of failing the snapshot.
#[cfg(target_os = "linux")]
async fn release_zero_pages(memory: &Path) {
    let path = memory.to_path_buf();
    match tokio::task::spawn_blocking(move || punch_zero_pages(&path)).await {
        Ok(Ok(bytes)) => tracing::debug!(
            path = %memory.display(),
            released_mib = bytes >> 20,
            "released zero pages of snapshot memory file"
        ),
        Ok(Err(error)) => tracing::warn!(
            path = %memory.display(),
            %error,
            "snapshot memory file stays fully allocated: releasing zero pages failed"
        ),
        Err(error) => tracing::warn!(
            path = %memory.display(),
            %error,
            "snapshot memory file stays fully allocated: zero-page task failed"
        ),
    }
}

/// Punch a hole over every run of all-zero 4 KiB pages in `path`, keeping the
/// file size. Returns the number of bytes covered by holes.
#[cfg(target_os = "linux")]
fn punch_zero_pages(path: &Path) -> std::io::Result<u64> {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    const PAGE: usize = 4096;
    static ZERO_PAGE: [u8; PAGE] = [0; PAGE];

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let punch = |start: u64, end: u64| -> std::io::Result<u64> {
        let (Ok(offset), Ok(len)) = (
            libc::off_t::try_from(start),
            libc::off_t::try_from(end - start),
        ) else {
            return Err(std::io::Error::other("memory file offset exceeds off_t"));
        };
        // SAFETY: fallocate only reads its integer arguments; the descriptor is
        // owned by `file`, which outlives this call.
        let result = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset,
                len,
            )
        };
        if result == 0 {
            Ok(end - start)
        } else {
            Err(std::io::Error::last_os_error())
        }
    };

    let mut buf = vec![0u8; 1 << 20];
    let mut offset = 0u64;
    let mut zero_run: Option<u64> = None;
    let mut released = 0u64;
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            match (&file).read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        if filled == 0 {
            break;
        }
        for page in buf[..filled].chunks(PAGE) {
            let zero = page == &ZERO_PAGE[..page.len()];
            match (zero, zero_run) {
                (true, None) => zero_run = Some(offset),
                (false, Some(start)) => {
                    released += punch(start, offset)?;
                    zero_run = None;
                }
                _ => {}
            }
            offset += page.len() as u64;
        }
    }
    if let Some(start) = zero_run {
        released += punch(start, offset)?;
    }
    Ok(released)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_artifacts_are_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let paths = SnapshotPaths::in_dir(tmp.path().join("suspend").join("vm"));
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::set_permissions(&paths.dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        prepare_snapshot_dir(&paths.dir).await.unwrap();
        // Stand in for Firecracker writing both files with a permissive umask.
        for file in [&paths.memory, &paths.vmstate] {
            std::fs::write(file, b"guest ram").unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        restrict_snapshot_files(&paths).await.unwrap();

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&paths.dir), 0o700);
        assert_eq!(mode(&paths.memory), 0o600);
        assert_eq!(mode(&paths.vmstate), 0o600);
    }

    /// Zero runs at the start, in the middle, across the 1 MiB read boundary
    /// and at the end become holes; data pages, including one holding a single
    /// non-zero byte, stay allocated and byte-identical.
    #[cfg(target_os = "linux")]
    #[test]
    fn zero_pages_of_a_memory_file_become_holes_without_changing_its_contents() {
        use std::os::unix::fs::MetadataExt;
        const PAGE: usize = 4096;
        let page_count = 300; // spans more than one 1 MiB read
        let mut image = vec![0u8; page_count * PAGE];
        let data_pages = [3usize, 4, 100, 255, 257, 290];
        for &page in &data_pages {
            image[page * PAGE..(page + 1) * PAGE].fill(0xa5);
        }
        // A page with one non-zero byte at its very end is data, not zeros.
        image[200 * PAGE + PAGE - 1] = 1;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("memory");
        std::fs::write(&path, &image).unwrap();
        let allocated = |path: &Path| std::fs::metadata(path).unwrap().blocks() * 512;
        assert_eq!(
            allocated(&path),
            image.len() as u64,
            "test file must start fully allocated"
        );

        let released = punch_zero_pages(&path).unwrap();

        let data_bytes = ((data_pages.len() + 1) * PAGE) as u64;
        assert_eq!(released, image.len() as u64 - data_bytes);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            image,
            "contents must not change"
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), image.len() as u64);
        assert_eq!(
            allocated(&path),
            data_bytes,
            "only data pages stay allocated"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn starting_api_waits_at_most_five_seconds_for_a_missing_socket() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let started = tokio::time::Instant::now();
        let error = FirecrackerBackend::connect_starting_api(&dir.path().join("missing.sock"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("within 5s"), "{error}");
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(5));
    }

    #[tokio::test]
    async fn stalled_api_headers_or_body_time_out_and_close_the_owned_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for mode in ["headers", "body", "cancel"] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("api.sock");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let request = tokio::spawn(async move {
                FirecrackerBackend::fc_request(UnixStream::connect(&path), "GET", "/", None).await
            });
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut incoming = [0; 1024];
            assert!(peer.read(&mut incoming).await.unwrap() > 0);
            if mode == "body" {
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx")
                    .await
                    .unwrap();
            }
            if mode == "cancel" {
                request.abort();
                assert!(request.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(10)).await;
                let error = request.await.unwrap().unwrap_err();
                assert!(error.to_string().contains("timed out after 10s"));
                // Kernel socket closure is asynchronous; use the real clock
                // instead of auto-advancing past its pending readiness event.
                tokio::time::resume();
            }
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut incoming))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
    }

    #[tokio::test]
    async fn oversized_api_response_is_rejected_before_unbounded_collection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut incoming = [0; 1024];
            assert!(stream.read(&mut incoming).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n")
                .await
                .unwrap();
            let _ = stream.write_all(&vec![b'x'; 65537]).await;
        });
        let error = FirecrackerBackend::fc_request(UnixStream::connect(&path), "GET", "/", None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("response exceeds 64 KiB"));
        peer.await.unwrap();
    }

    fn noop_cgroup() -> crate::cgroup::VmCgroup {
        crate::cgroup::CgroupSupervisor::disabled()
            .create_vm_cgroup(uuid::Uuid::nil(), 1, 128)
            .unwrap()
    }

    fn test_backend(
        bin: impl Into<std::path::PathBuf>,
        dir: impl Into<std::path::PathBuf>,
    ) -> FirecrackerBackend {
        FirecrackerBackend::new(
            bin,
            dir,
            std::sync::Arc::new(crate::cgroup::CgroupSupervisor::disabled()),
        )
    }

    #[test]
    fn reporting_is_opt_in_and_shares_the_manual_balloon() {
        let backend = test_backend("firecracker", "/tmp");
        assert_eq!(backend.balloon_config(false), None);
        let mut manual = serde_json::json!({
            "amount_mib": 0, "deflate_on_oom": true, "stats_polling_interval_s": 0,
        });
        assert_eq!(backend.balloon_config(true).unwrap(), manual);
        let backend = backend.with_free_page_reporting(true);
        manual["free_page_reporting"] = true.into();
        assert_eq!(backend.balloon_config(false).unwrap(), manual);
        assert_eq!(backend.balloon_config(true).unwrap(), manual);
    }

    #[tokio::test]
    async fn reporting_requires_a_known_compatible_running_version() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("api.sock");
        let backend = test_backend("firecracker", dir.path());
        backend.check_reporting_support(&path).await.unwrap();
        let backend = backend.with_free_page_reporting(true);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        for (version, allowed) in [("1.16.1", false), ("unknown", false), ("1.16.2", true)] {
            let reply = async {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut request = [0; 1024];
                let n = peer.read(&mut request).await.unwrap();
                assert!(request[..n].starts_with(b"GET / HTTP/1.1"));
                let body = serde_json::json!({"vmm_version": version}).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                peer.write_all(response.as_bytes()).await.unwrap();
            };
            let (result, ()) = tokio::join!(backend.check_reporting_support(&path), reply);
            assert_eq!(result.is_ok(), allowed, "{version}: {result:?}");
        }
    }

    /// A daemon running one backend answers every selection with that backend
    /// and refuses a request for another one instead of substituting its own.
    #[test]
    fn a_single_backend_grants_only_a_request_for_itself() {
        use crate::{BackendKind, BackendRequirements, BootKind, VmmBackend, VmmKind};

        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend(dir.path().join("firecracker"), dir.path());
        let requirements = |requested| BackendRequirements {
            requested,
            boot: BootKind::DirectKernel,
            has_host_shares: false,
        };

        let unrequested = backend.select_backend(requirements(None)).unwrap();
        assert_eq!(unrequested.backend(), BackendKind::Firecracker);
        let own = backend
            .select_backend(requirements(Some(VmmKind::Firecracker)))
            .unwrap();
        assert_eq!(own.backend(), BackendKind::Firecracker);
        assert_eq!(own.requirements().requested, Some(VmmKind::Firecracker));

        let error = backend
            .select_backend(requirements(Some(VmmKind::Qemu)))
            .unwrap_err();
        let VmmError::InvalidConfig(message) = error else {
            panic!("expected InvalidConfig, got {error:?}");
        };
        assert!(
            message.contains("\"qemu\"") && message.contains("firecracker only"),
            "message must name the request and the running backend: {message}"
        );
    }

    #[test]
    fn restore_warning_names_what_each_version_gets_wrong() {
        for (affected, crashes) in [((1, 15, 1), true), ((1, 16, 0), true), ((1, 16, 1), false)] {
            let warning = restore_warning(affected).expect("affected version");
            assert!(warning.contains("CVE-2026-122192"), "{warning}");
            assert!(warning.contains("install Firecracker 1.16.2"), "{warning}");
            assert_eq!(
                warning.contains("can crash a guest"),
                crashes && cfg!(target_arch = "x86_64"),
                "{warning}"
            );
        }
        for safe in [(1, 16, 2), (1, 19, 0), (2, 0, 0)] {
            assert_eq!(restore_warning(safe), None);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installed_version_reports_the_binary_and_refuses_a_failing_one() {
        let good = tempfile::tempdir().unwrap();
        let script = version_fixture(good.path(), "echo 'Firecracker v1.15.1'");
        assert_eq!(installed_version(&script).await.unwrap(), (1, 15, 1));

        let failing = tempfile::tempdir().unwrap();
        let script = version_fixture(failing.path(), "echo 'Firecracker v1.15.1'; exit 1");
        assert!(installed_version(&script).await.is_err());
        assert!(
            installed_version(&good.path().join("absent"))
                .await
                .is_err()
        );
    }

    /// A client can install Firecracker after the daemon started without one.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_binary_installed_while_the_backend_runs_is_used() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("firecracker");
        let backend = FirecrackerBackend::new(
            "firecracker-husker-test-absent",
            dir.path(),
            std::sync::Arc::new(crate::cgroup::CgroupSupervisor::disabled()),
        )
        .with_fallback_binary(installed.clone());
        backend
            .assert_firecracker_supports_fork(Uuid::new_v4())
            .await
            .expect_err("no Firecracker is installed yet");

        let script = version_fixture(dir.path(), "echo 'Firecracker v1.16.2'");
        std::fs::rename(script, &installed).unwrap();

        backend
            .assert_firecracker_supports_fork(Uuid::new_v4())
            .await
            .unwrap();
        assert_eq!(backend.binary(), installed);
    }

    /// A copy that cannot run, such as one on a `noexec` filesystem, must not
    /// hide a working Firecracker on PATH.
    #[cfg(unix)]
    #[test]
    fn an_installed_binary_that_cannot_run_is_not_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("firecracker");
        std::fs::write(&installed, "").unwrap();
        let backend = FirecrackerBackend::new(
            "firecracker",
            dir.path(),
            std::sync::Arc::new(crate::cgroup::CgroupSupervisor::disabled()),
        )
        .with_fallback_binary(installed.clone());

        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(backend.binary(), Path::new("firecracker"));

        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(backend.binary(), installed);
    }

    #[test]
    fn parse_firecracker_version_extracts_semver() {
        assert_eq!(
            parse_firecracker_version("Firecracker v1.16.0\nSupported ..."),
            Some((1, 16, 0))
        );
        // No leading 'v', extra patch text, and minimal "X.Y" all parse.
        assert_eq!(
            parse_firecracker_version("Firecracker 1.12.3"),
            Some((1, 12, 3))
        );
        assert_eq!(
            parse_firecracker_version("Firecracker v2.0.0-rc1"),
            Some((2, 0, 0))
        );
        assert_eq!(
            parse_firecracker_version("Firecracker v1.10"),
            Some((1, 10, 0))
        );
        // Junk lines yield nothing.
        assert_eq!(parse_firecracker_version("no version here"), None);
        assert_eq!(parse_firecracker_version(""), None);
    }

    #[cfg(unix)]
    fn version_fixture(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("version-fixture");
        // A child process writes the script, because a program that is open for
        // writing cannot run ("Text file busy"). A writable descriptor in this
        // process would leak into any child another test forks at that moment,
        // and keep the script open until that child has started its program.
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", r#"printf '%s' "$2" >"$1" && chmod 700 "$1""#, "sh"])
            .arg(&path)
            .arg(format!("#!/bin/sh\n{body}\n"))
            .status()
            .unwrap();
        assert!(status.success(), "could not write {}", path.display());
        path
    }

    /// Other tests start processes all the time; a fixture must run regardless.
    #[cfg(unix)]
    #[test]
    fn version_fixture_can_run_while_other_threads_start_processes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let done = AtomicBool::new(false);
        let failures = std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        // A pre_exec hook makes std fork, as tokio's and the
                        // daemon's own process setup do.
                        let mut child = std::process::Command::new("/bin/sh");
                        unsafe {
                            std::os::unix::process::CommandExt::pre_exec(&mut child, || Ok(()))
                        };
                        let _ = child.args(["-c", ":"]).status();
                    }
                });
            }
            let failures: Vec<_> = (0..100)
                .filter_map(|_| {
                    let script = version_fixture(dir.path(), "exit 0");
                    let error = std::process::Command::new(&script).status().err();
                    std::fs::remove_file(&script).unwrap();
                    error
                })
                .collect();
            done.store(true, Ordering::Relaxed);
            failures
        });
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn version_probe_bounds_output_checks_exit_and_retains_failed_receipts() {
        for (body, expected) in [
            ("printf 'Firecracker v1.16.0\\n'", None),
            (
                "printf 'Firecracker v1.16.0\\n'; exit 1",
                Some("version command failed"),
            ),
            (
                "printf 'Firecracker v1.10.0\\n'",
                Some("requires Firecracker"),
            ),
            ("printf 'invalid\\n'", Some("could not parse")),
            (
                "i=0; while [ \"$i\" -lt 5000 ]; do printf x; i=$((i+1)); done",
                Some("output exceeds 4 KiB"),
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let backend = test_backend(version_fixture(temp.path(), body), temp.path());
            let id = Uuid::new_v4();
            let result = backend.assert_firecracker_supports_fork(id).await;
            if let Some(expected) = expected {
                assert!(result.unwrap_err().to_string().contains(expected));
                let mut probes = backend.version_probes.lock().await;
                assert!(probes.get_mut(&id).unwrap().try_wait().unwrap().is_some());
                drop(probes);
                // Failed pre-allocation is still an owned UUID until cleanup.
                assert!(backend.assert_firecracker_supports_fork(id).await.is_err());
                backend.destroy_vm(id).await.unwrap();
            } else {
                result.unwrap();
            }
            assert!(backend.version_probes.lock().await.is_empty());
            assert!(backend.instances.lock().await.is_empty());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn version_probe_timeout_reaps_and_cancellation_retains_child_for_destroy() {
        let temp = tempfile::tempdir().unwrap();
        let backend = Arc::new(test_backend(
            version_fixture(temp.path(), "exec /bin/sleep 30"),
            temp.path(),
        ));
        let timed_out = Uuid::new_v4();
        let error = backend
            .assert_firecracker_supports_fork(timed_out)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceeded 3s"));
        assert!(
            backend
                .version_probes
                .lock()
                .await
                .get_mut(&timed_out)
                .unwrap()
                .try_wait()
                .unwrap()
                .is_some()
        );
        backend.destroy_vm(timed_out).await.unwrap();

        // A sentinel emitted before exec proves the probe is running before abort.
        let sentinel = temp.path().join("started");
        version_fixture(
            temp.path(),
            &format!(
                "printf started > '{}'; exec /bin/sleep 30",
                sentinel.display()
            ),
        );
        let id = Uuid::new_v4();
        let cloned = backend.clone();
        let snapshot = SnapshotPaths::in_dir(temp.path().join("snapshot"));
        let source_rootfs = temp.path().join("source.ext4");
        let fork_rootfs = temp.path().join("fork.ext4");
        let task = tokio::spawn(async move {
            cloned
                .restore_vm(
                    &snapshot,
                    RestoreTarget::Fork {
                        new_allocation: true,
                        id,
                        name: "probe-cancellation".into(),
                        vcpu_count: 1,
                        mem_size_mib: 128,
                        vsock_cid: 3,
                        tap_device: "unused".into(),
                        source_rootfs,
                        fork_rootfs,
                        source_lock: Arc::new(Arc::new(Mutex::new(())).lock_owned().await),
                    },
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !sentinel.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            backend
                .version_probes
                .lock()
                .await
                .get_mut(&id)
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
        );
        let duplicate = backend
            .restore_vm(
                &SnapshotPaths::in_dir(temp.path()),
                RestoreTarget::Resume {
                    id,
                    name: "duplicate".into(),
                    private_rootfs: None,
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(duplicate, VmmError::InvalidConfig(_)));
        assert!(!temp.path().join(format!("{id}.serial.log")).exists());
        backend.destroy_vm(id).await.unwrap();
        assert!(backend.version_probes.lock().await.is_empty());
        assert!(backend.instances.lock().await.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_disk_verification_requires_an_open_single_link_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("rootfs.ext4");
        let handle = std::fs::File::create(&disk).unwrap();
        let pid = Some(std::process::id());
        FirecrackerBackend::verify_private_disk(pid, &disk).unwrap();
        let link = dir.path().join("copy");
        std::fs::hard_link(&disk, &link).unwrap();
        assert!(FirecrackerBackend::verify_private_disk(pid, &disk).is_err());
        std::fs::remove_file(link).unwrap();
        drop(handle);
        assert!(FirecrackerBackend::verify_private_disk(pid, &disk).is_err());
    }

    #[tokio::test]
    async fn fork_alias_and_source_lock_survive_ambiguous_load_until_confirmed_cleanup() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let outcomes: &[&str] = if cfg!(target_os = "linux") {
            &[
                "cancel",
                "reject",
                "reject-drive",
                "reject-resume",
                "legacy",
                "success",
            ]
        } else {
            &["cancel", "reject"]
        };
        for &outcome in outcomes {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("source.ext4");
            let fork = temp.path().join("fork.ext4");
            std::fs::write(&source, b"original source").unwrap();
            std::fs::write(&fork, b"private fork").unwrap();
            let binary = version_fixture(
                temp.path(),
                &format!(
                    "if [ \"$1\" = --version ]; then echo 'Firecracker v1.16.0'; exit 0; fi; exec 9< '{}' ; exec /bin/sleep 30",
                    fork.display()
                ),
            );
            let backend = Arc::new(test_backend(binary, temp.path()));
            let id = Uuid::new_v4();
            let source_lock = Arc::new(Mutex::new(()));
            let guard = Arc::new(source_lock.clone().lock_owned().await);
            let receipt = temp.path().join(format!("{id}.recovery.json"));
            if outcome == "legacy" {
                std::fs::write(&receipt, b"existing allocation receipt").unwrap();
            }
            let target = RestoreTarget::Fork {
                new_allocation: outcome != "legacy",
                id,
                name: "alias-test".into(),
                vcpu_count: 1,
                mem_size_mib: 128,
                vsock_cid: 3,
                tap_device: "unused".into(),
                source_rootfs: source.clone(),
                fork_rootfs: fork.clone(),
                source_lock: guard,
            };
            let cloned = backend.clone();
            let snapshot = SnapshotPaths::in_dir(temp.path().join("snapshot"));
            let task = tokio::spawn(async move { cloned.restore_vm(&snapshot, target).await });
            let serial = temp.path().join(format!("{id}.serial.log"));
            // This is fixture readiness, not the behavior under test. Coverage
            // instrumentation and shared runners can delay process/fs setup;
            // avoid a busy poll and leave room for the 3s version probe.
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !serial.exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("restore did not reach serial setup within 10s");
            // Serial creation follows stale-socket removal, so this bind cannot
            // be erased by the restore's setup path.
            let listener =
                tokio::net::UnixListener::bind(temp.path().join(format!("{id}.sock"))).unwrap();
            let (mut peer, _) =
                tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
                    .await
                    .expect("restore did not connect to the fixture API within 10s")
                    .unwrap();
            let mut request = vec![0; 4096];
            let n = peer.read(&mut request).await.unwrap();
            let load = String::from_utf8_lossy(&request[..n]);
            assert!(load.contains("/snapshot/load"));
            assert!(
                load.contains(r#""resume_vm":false"#),
                "fork must load paused"
            );
            assert_eq!(std::fs::read_link(&source).unwrap(), fork);
            assert!(source_lock.try_lock().is_err());
            match outcome {
                "cancel" => {
                    task.abort();
                    assert!(task.await.unwrap_err().is_cancelled());
                }
                "reject" => {
                    peer.write_all(b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                    assert!(task.await.unwrap().is_err());
                }
                "reject-drive" | "reject-resume" | "legacy" | "success" => {
                    peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                    let (mut drive, _) =
                        tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
                            .await
                            .expect("missing private root disk binding request")
                            .unwrap();
                    let n = drive.read(&mut request).await.unwrap();
                    let binding = String::from_utf8_lossy(&request[..n]);
                    assert!(binding.starts_with("PATCH /drives/rootfs "));
                    assert!(binding.contains(&format!(r#""path_on_host":"{}""#, fork.display())));
                    if outcome == "reject-drive" {
                        drive
                            .write_all(b"HTTP/1.1 400 Error\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                        assert!(task.await.unwrap().is_err());
                        assert!(source_lock.try_lock().is_err());
                        backend.destroy_vm(id).await.unwrap();
                        assert_eq!(std::fs::read(&source).unwrap(), b"original source");
                        assert!(source_lock.try_lock().is_ok());
                        continue;
                    }
                    drive
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                    let (mut resume, _) =
                        tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
                            .await
                            .expect("missing vCPU resume request")
                            .unwrap();
                    let n = resume.read(&mut request).await.unwrap();
                    let resume_request = String::from_utf8_lossy(&request[..n]);
                    assert!(resume_request.starts_with("PATCH /vm "));
                    assert!(resume_request.contains(r#""state":"Resumed""#));
                    assert!(
                        source_lock.try_lock().is_ok(),
                        "the fork's resume no longer needs the restored source"
                    );
                    assert_eq!(std::fs::read(&source).unwrap(), b"original source");
                    if outcome == "reject-resume" {
                        resume
                            .write_all(b"HTTP/1.1 400 Error\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                        assert!(task.await.unwrap().is_err());
                        assert_eq!(backend.vm_info(id).await.unwrap().state, VmState::Failed);
                        backend.destroy_vm(id).await.unwrap();
                        continue;
                    }
                    resume
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                    assert_eq!(task.await.unwrap().unwrap().state, VmState::Running);
                    assert_eq!(std::fs::read(&source).unwrap(), b"original source");
                    assert!(source_lock.try_lock().is_ok());
                    if outcome == "legacy" {
                        assert_eq!(
                            std::fs::read(receipt).unwrap(),
                            b"existing allocation receipt"
                        );
                    }
                }
                _ => unreachable!(),
            }
            if !matches!(outcome, "success" | "legacy") {
                assert!(
                    backend
                        .instances
                        .lock()
                        .await
                        .get_mut(&id)
                        .unwrap()
                        .process
                        .try_wait()
                        .unwrap()
                        .is_none()
                );
                assert_eq!(std::fs::read_link(&source).unwrap(), fork);
                assert!(source_lock.try_lock().is_err());
                // Restoration cannot overwrite an obstructing replacement path.
                std::fs::remove_file(&source).unwrap();
                std::fs::create_dir(&source).unwrap();
                assert!(backend.destroy_vm(id).await.is_err());
                assert!(
                    backend
                        .instances
                        .lock()
                        .await
                        .get_mut(&id)
                        .unwrap()
                        .process
                        .try_wait()
                        .unwrap()
                        .is_some()
                );
                assert!(source.is_dir());
                assert!(source_lock.try_lock().is_err());
                assert_eq!(
                    std::fs::read(fork_src_backup_path(&source)).unwrap(),
                    b"original source"
                );
                std::fs::remove_dir(&source).unwrap();
                std::os::unix::fs::symlink(&fork, &source).unwrap();
            }
            backend.destroy_vm(id).await.unwrap();
            assert_eq!(std::fs::read(&source).unwrap(), b"original source");
            assert_eq!(std::fs::read(&fork).unwrap(), b"private fork");
            assert!(!fork_src_backup_path(&source).exists());
            assert!(source_lock.try_lock().is_ok());
            assert!(backend.instances.lock().await.is_empty());
        }
    }

    #[test]
    fn fork_min_version_ordering() {
        // Tuple ordering is the comparison the preflight uses.
        assert!(
            (1, 10, 1) < FORK_MIN_FIRECRACKER,
            "v1.10.1 is too old to fork"
        );
        assert!(
            (1, 11, 0) < FORK_MIN_FIRECRACKER,
            "v1.11.0 is too old to fork"
        );
        assert!(
            (1, 15, 0) < FORK_MIN_FIRECRACKER,
            "v1.15.0 lacks vsock_override"
        );
        assert!((1, 16, 0) >= FORK_MIN_FIRECRACKER, "v1.16.0 is the floor");
    }

    #[test]
    fn vm_state_display() {
        assert_eq!(VmState::Creating.to_string(), "creating");
        assert_eq!(VmState::Running.to_string(), "running");
        assert_eq!(VmState::Paused.to_string(), "paused");
        assert_eq!(VmState::Stopped.to_string(), "stopped");
        assert_eq!(VmState::Failed.to_string(), "failed");
    }

    #[test]
    fn vm_state_json_roundtrip() {
        for state in [
            VmState::Creating,
            VmState::Running,
            VmState::Paused,
            VmState::Stopped,
            VmState::Failed,
        ] {
            let json = serde_json::to_string(&state).unwrap();
            let parsed: VmState = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, state);
        }
    }

    #[test]
    fn vm_config_serialization() {
        let config = VmConfig {
            requested_id: None,
            name: "test".into(),
            vcpu_count: 2,
            mem_size_mib: 256,
            kernel_path: "/var/lib/husker/kernels/vmlinux".into(),
            rootfs_path: "/var/lib/husker/images/ubuntu.ext4".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 3,
            tap_device: Some("husker3".into()),
            guest_mac: Some("AA:FC:00:00:00:03".into()),
            vmm: None,
            boot: crate::BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        };
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["name"], "test");
        assert_eq!(json["vcpu_count"], 2);
        assert_eq!(json["mem_size_mib"], 256);
        assert!(json["kernel_args"].is_null());
        assert_eq!(json["tap_device"], "husker3");
    }

    #[test]
    fn vm_info_serialization() {
        let id = Uuid::new_v4();
        let info = VmInfo {
            id,
            name: "myvm".into(),
            state: VmState::Running,
            pid: Some(1234),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 5,
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["name"], "myvm");
        assert_eq!(json["state"], "running");
        assert_eq!(json["pid"], 1234);
        assert_eq!(json["vsock_cid"], 5);

        let parsed: VmInfo = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.id, id);
        assert_eq!(parsed.state, VmState::Running);
    }

    #[test]
    fn path_to_str_valid() {
        let path = Path::new("/tmp/test.sock");
        assert_eq!(
            FirecrackerBackend::path_to_str(path, "test").unwrap(),
            "/tmp/test.sock"
        );
    }

    #[test]
    fn boot_source_payload_omits_initrd_when_not_set() {
        let payload =
            FirecrackerBackend::boot_source_payload("/tmp/vmlinux", "console=ttyS0", None);
        assert_eq!(payload["kernel_image_path"], "/tmp/vmlinux");
        assert_eq!(payload["boot_args"], "console=ttyS0");
        assert!(
            payload.get("initrd_path").is_none(),
            "initrd_path should be omitted when not configured"
        );
    }

    #[test]
    fn boot_source_payload_includes_initrd_when_set() {
        let payload = FirecrackerBackend::boot_source_payload(
            "/tmp/vmlinux",
            "console=ttyS0",
            Some("/tmp/initrd.img"),
        );
        assert_eq!(payload["kernel_image_path"], "/tmp/vmlinux");
        assert_eq!(payload["boot_args"], "console=ttyS0");
        assert_eq!(payload["initrd_path"], "/tmp/initrd.img");
    }

    #[test]
    fn default_boot_args_add_root_when_no_initrd() {
        let args = FirecrackerBackend::default_boot_args(false);
        assert!(
            args.contains("root=/dev/vda rw"),
            "expected root=/dev/vda rw when no initrd: {args}"
        );
        assert!(
            args.contains("console=ttyS0"),
            "console arg missing: {args}"
        );
        assert!(args.contains("pci=off"), "pci=off missing: {args}");
    }

    #[test]
    fn default_boot_args_omit_root_when_initrd_set() {
        let args = FirecrackerBackend::default_boot_args(true);
        assert!(
            !args.contains("root=/dev/vda"),
            "root= must be absent when initrd is set: {args}"
        );
        assert!(
            args.contains("console=ttyS0"),
            "console arg missing: {args}"
        );
        assert!(args.contains("pci=off"), "pci=off missing: {args}");
    }

    /// Callers that supply no `kernel_args` must not silently get a slower boot
    /// than the husker-core managed path. See [`crate::LEGACY_PROBE_SUPPRESSION`].
    #[test]
    fn default_boot_args_suppress_legacy_hardware_probes() {
        for has_initrd in [true, false] {
            let args = FirecrackerBackend::default_boot_args(has_initrd);
            for token in crate::LEGACY_PROBE_SUPPRESSION.split_whitespace() {
                assert!(
                    args.split_whitespace().any(|t| t == token),
                    "missing {token} (has_initrd={has_initrd}): {args}"
                );
            }
        }
    }

    fn fake_instance(dir: &Path, id: Uuid) -> FcInstance {
        FcInstance {
            info: VmInfo {
                id,
                name: "existing".into(),
                state: VmState::Running,
                pid: Some(999),
                vcpu_count: 1,
                mem_size_mib: 128,
                vsock_cid: 3,
            },
            socket_path: dir.join("fake.sock"),
            vsock_path: dir.join("fake.vsock"),
            boot_log_path: dir.join("fake.boot.log"),
            serial_log_path: dir.join("fake.serial.log"),
            serial_capture: None,
            process: tokio::process::Command::new("true").spawn().unwrap(),
            fork_source: None,
            first_diff: false,
            balloon: false,
            cgroup: noop_cgroup(),
        }
    }

    #[tokio::test]
    async fn first_diff_never_overlays_stale_memory_or_retries_a_delta() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let id = Uuid::new_v4();
        let mut instance = fake_instance(dir.path(), id);
        instance.info.state = VmState::Paused;
        instance.first_diff = true;
        let listener = tokio::net::UnixListener::bind(&instance.socket_path).unwrap();
        backend.instances.lock().await.insert(id, instance);

        let dst = SnapshotPaths::in_dir(dir.path().join("slot"));
        std::fs::create_dir(&dst.dir).unwrap();
        std::fs::write(&dst.memory, b"stale").unwrap();
        assert!(matches!(
            backend.snapshot_vm(id, &dst).await,
            Err(VmmError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists
        ));
        assert_eq!(std::fs::read(&dst.memory).unwrap(), b"stale");

        // A fresh output path on retry must still receive a complete Full.
        let retry = SnapshotPaths::in_dir(dir.path().join("retry"));
        let peer = async {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async {
                assert_eq!(req.uri().path(), "/snapshot/create");
                let bytes = req.into_body().collect().await?.to_bytes();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(body["snapshot_type"], "Full");
                Ok::<_, hyper::Error>(
                    hyper::Response::builder()
                        .status(400)
                        .body(Full::new(Bytes::from_static(b"simulated refusal")))
                        .unwrap(),
                )
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(backend.snapshot_vm(id, &retry), peer)
        })
        .await
        .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("simulated refusal")
        );
    }

    #[tokio::test]
    async fn duplicate_name_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let id = Uuid::new_v4();
        let instance = fake_instance(dir.path(), id);
        backend.instances.lock().await.insert(id, instance);

        let config = VmConfig {
            requested_id: None,
            name: "existing".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: "/tmp/vmlinux".into(),
            rootfs_path: "/tmp/rootfs.ext4".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 4,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: crate::BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        };

        let err = backend
            .create_vm(backend.select_backend_for_config(&config).unwrap(), config)
            .await
            .unwrap_err();
        assert!(
            matches!(err, VmmError::VmAlreadyExists(ref name) if name == "existing"),
            "expected VmAlreadyExists, got: {err}"
        );
    }

    #[tokio::test]
    async fn create_vm_cleans_up_runtime_files_on_spawn_failure() {
        let dir = tempfile::tempdir().unwrap();
        // Point at a binary that does not exist so spawn() fails immediately.
        let backend = test_backend(dir.path().join("does-not-exist-firecracker"), dir.path());

        let config = VmConfig {
            requested_id: None,
            name: "cleanup-on-fail".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: "/tmp/vmlinux".into(),
            rootfs_path: "/tmp/rootfs.ext4".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 4,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: crate::BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        };

        let err = backend
            .create_vm(backend.select_backend_for_config(&config).unwrap(), config)
            .await
            .unwrap_err();
        assert!(
            matches!(err, VmmError::ProcessError(_)),
            "expected ProcessError, got: {err}"
        );

        // After a create failure the runtime dir must not leak the pre-created
        // log / serial-log files, nor any partial socket / vsock artifacts.
        let leaked: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            leaked.is_empty(),
            "runtime dir should be empty after failed create_vm, found: {leaked:?}"
        );
    }

    #[tokio::test]
    async fn vm_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let id = Uuid::new_v4();

        assert!(matches!(
            backend.vm_info(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.stop_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.destroy_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.pause_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.resume_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
    }

    #[tokio::test]
    async fn destroy_cleans_up_files() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());

        let id = Uuid::new_v4();
        let socket_path = dir.path().join("test.sock");
        let vsock_path = dir.path().join("test.vsock");
        let boot_log_path = dir.path().join("test.boot.log");
        let serial_log_path = dir.path().join("test.serial.log");
        // Left by a compaction a crash interrupted.
        let serial_staging = crate::serial_log::compaction_staging_path(&serial_log_path);

        // Create the files
        tokio::fs::write(&socket_path, b"").await.unwrap();
        tokio::fs::write(&vsock_path, b"").await.unwrap();
        tokio::fs::write(&boot_log_path, b"").await.unwrap();
        tokio::fs::write(&serial_log_path, b"").await.unwrap();
        tokio::fs::write(&serial_staging, b"").await.unwrap();

        let instance = FcInstance {
            info: VmInfo {
                id,
                name: "cleanup-test".into(),
                state: VmState::Running,
                pid: Some(999),
                vcpu_count: 1,
                mem_size_mib: 128,
                vsock_cid: 3,
            },
            socket_path: socket_path.clone(),
            vsock_path: vsock_path.clone(),
            boot_log_path: boot_log_path.clone(),
            serial_log_path: serial_log_path.clone(),
            serial_capture: None,
            process: tokio::process::Command::new("true").spawn().unwrap(),
            fork_source: None,
            first_diff: false,
            balloon: false,
            cgroup: noop_cgroup(),
        };
        backend.instances.lock().await.insert(id, instance);

        tokio::fs::remove_file(&socket_path).await.unwrap();
        tokio::fs::create_dir(&socket_path).await.unwrap();
        assert!(backend.destroy_vm(id).await.is_err());
        {
            let mut instances = backend.instances.lock().await;
            let owned = instances
                .get_mut(&id)
                .expect("failed cleanup must retain instance");
            assert!(owned.process.try_wait().unwrap().is_some());
        }
        tokio::fs::remove_dir(&socket_path).await.unwrap();
        backend.destroy_vm(id).await.unwrap();
        assert!(!backend.instances.lock().await.contains_key(&id));

        assert!(!socket_path.exists());
        assert!(!vsock_path.exists());
        assert!(!boot_log_path.exists());
        assert!(!serial_log_path.exists());
        assert!(!serial_staging.exists());
    }

    #[tokio::test]
    async fn vm_info_detects_dead_process() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());

        let id = Uuid::new_v4();
        // Spawn a process that exits immediately
        let process = tokio::process::Command::new("true").spawn().unwrap();

        let instance = FcInstance {
            info: VmInfo {
                id,
                name: "dead-test".into(),
                state: VmState::Running,
                pid: process.id(),
                vcpu_count: 1,
                mem_size_mib: 128,
                vsock_cid: 3,
            },
            socket_path: dir.path().join("test.sock"),
            vsock_path: dir.path().join("test.vsock"),
            boot_log_path: dir.path().join("test.boot.log"),
            serial_log_path: dir.path().join("test.serial.log"),
            serial_capture: None,
            process,
            fork_source: None,
            first_diff: false,
            balloon: false,
            cgroup: noop_cgroup(),
        };
        backend.instances.lock().await.insert(id, instance);

        // Give the process time to exit
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let info = backend.vm_info(id).await.unwrap();
        assert_eq!(info.state, VmState::Stopped);
        assert!(info.pid.is_none());
    }

    /// A running instance wrapping `process`, registered in `backend`'s map.
    async fn register_running_process(
        backend: &FirecrackerBackend,
        dir: &Path,
        process: tokio::process::Child,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let instance = FcInstance {
            info: VmInfo {
                id,
                name: format!("stop-wait-{id}"),
                state: VmState::Running,
                pid: process.id(),
                vcpu_count: 1,
                mem_size_mib: 128,
                vsock_cid: 3,
            },
            socket_path: dir.join(format!("{id}.sock")),
            vsock_path: dir.join(format!("{id}.vsock")),
            boot_log_path: dir.join(format!("{id}.boot.log")),
            serial_log_path: dir.join(format!("{id}.serial.log")),
            serial_capture: None,
            process,
            fork_source: None,
            first_diff: false,
            balloon: false,
            cgroup: noop_cgroup(),
        };
        backend.instances.lock().await.insert(id, instance);
        id
    }

    /// A child whose exit status another reader took, so asking for it fails.
    fn exited_and_reaped_elsewhere() -> tokio::process::Child {
        let process = tokio::process::Command::new("true").spawn().unwrap();
        let pid = process.id().unwrap() as libc::pid_t;
        // SAFETY: `pid` is a child of this process that nothing has reaped, and
        // a null status pointer asks for no status.
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
        process
    }

    /// A failed look at the process is reported but not remembered: the next
    /// call may well get an answer.
    #[tokio::test]
    async fn a_process_that_cannot_be_checked_is_not_remembered_as_failed() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let process = exited_and_reaped_elsewhere();
        let id = register_running_process(&backend, dir.path(), process).await;

        assert_eq!(backend.vm_info(id).await.unwrap().state, VmState::Failed);
        assert_eq!(
            backend.instances.lock().await[&id].info.state,
            VmState::Running
        );
    }

    async fn process_has_exited(backend: &FirecrackerBackend, id: Uuid) -> bool {
        let mut instances = backend.instances.lock().await;
        instances
            .get_mut(&id)
            .expect("instance stays registered")
            .process
            .try_wait()
            .unwrap()
            .is_some()
    }

    /// A guest that already ended itself gets no shutdown request: the API
    /// socket sees no connection, and the stop settles the instance at once.
    #[tokio::test]
    async fn stop_of_an_exited_guest_sends_no_shutdown_request() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let mut process = tokio::process::Command::new("true").spawn().unwrap();
        process.wait().await.unwrap();
        let id = register_running_process(&backend, dir.path(), process).await;
        let api_socket =
            tokio::net::UnixListener::bind(dir.path().join(format!("{id}.sock"))).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(1), backend.stop_vm(id))
            .await
            .expect("an exited guest needs no grace period")
            .unwrap();

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), api_socket.accept())
                .await
                .is_err(),
            "stop_vm connected to the API socket of an exited guest"
        );
        let info = backend.vm_info(id).await.unwrap();
        assert_eq!(info.state, VmState::Stopped);
        assert!(info.pid.is_none());
    }

    #[tokio::test]
    async fn stop_wait_contract_observes_a_clean_process_exit() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let process = tokio::process::Command::new("true").spawn().unwrap();
        let id = register_running_process(&backend, dir.path(), process).await;

        let exit = wait_for_exit_or_kill(&backend.instances, id, std::time::Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(exit, GuestExit::Clean);
        assert!(process_has_exited(&backend, id).await);
    }

    #[tokio::test]
    async fn stop_wait_contract_kills_a_process_after_the_grace_period() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let process = tokio::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = register_running_process(&backend, dir.path(), process).await;

        let exit =
            wait_for_exit_or_kill(&backend.instances, id, std::time::Duration::from_millis(10))
                .await
                .unwrap();

        assert_eq!(exit, GuestExit::Forced);
        assert!(process_has_exited(&backend, id).await);
    }

    #[tokio::test]
    async fn stop_wait_contract_reports_an_instance_removed_during_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let process = tokio::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = register_running_process(&backend, dir.path(), process).await;

        let instances = Arc::clone(&backend.instances);
        let wait = tokio::spawn(async move {
            wait_for_exit_or_kill(&instances, id, std::time::Duration::from_secs(5)).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut removed = backend.instances.lock().await.remove(&id).unwrap();
        removed.process.kill().await.unwrap();

        let exit = tokio::time::timeout(std::time::Duration::from_secs(1), wait)
            .await
            .expect("the wait notices the removal within one poll")
            .unwrap()
            .unwrap();
        assert_eq!(exit, GuestExit::Gone);
    }

    /// The regression guard for the stop that stalled every other VM: the
    /// instance map must be free while a guest uses its shutdown grace.
    #[tokio::test]
    async fn stop_wait_releases_the_instance_map_during_the_grace_period() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let process = tokio::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = register_running_process(&backend, dir.path(), process).await;

        let grace = std::time::Duration::from_millis(800);
        let started = std::time::Instant::now();
        let instances = Arc::clone(&backend.instances);
        let wait = tokio::spawn(async move { wait_for_exit_or_kill(&instances, id, grace).await });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !wait.is_finished(),
            "the wait must still be inside the grace period when the map is probed"
        );
        let probe = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            backend.instances.lock(),
        )
        .await;
        assert!(
            probe.is_ok(),
            "another VM's operation could not take the instance map while a guest shuts down"
        );
        drop(probe);

        assert_eq!(wait.await.unwrap().unwrap(), GuestExit::Forced);
        assert!(
            started.elapsed() >= grace,
            "the kill must not precede the grace period"
        );
        assert!(process_has_exited(&backend, id).await);
    }

    /// `set_balloon` on an unknown id returns VmNotFound.
    #[tokio::test]
    async fn set_balloon_unknown_id_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let id = Uuid::new_v4();
        assert!(matches!(
            backend.set_balloon(id, 64).await,
            Err(VmmError::VmNotFound(_))
        ));
    }

    /// `set_balloon` on an instance created without a balloon device returns a
    /// clear InvalidConfig error before touching the Firecracker API.
    #[tokio::test]
    async fn set_balloon_without_device_is_invalid_config() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());
        let id = Uuid::new_v4();
        let instance = FcInstance {
            info: VmInfo {
                id,
                name: "no-balloon".into(),
                state: VmState::Running,
                pid: Some(999),
                vcpu_count: 1,
                mem_size_mib: 256,
                vsock_cid: 5,
            },
            socket_path: dir.path().join("nb.sock"),
            vsock_path: dir.path().join("nb.vsock"),
            boot_log_path: dir.path().join("nb.boot.log"),
            serial_log_path: dir.path().join("nb.serial.log"),
            serial_capture: None,
            process: tokio::process::Command::new("true").spawn().unwrap(),
            fork_source: None,
            first_diff: false,
            balloon: false,
            cgroup: noop_cgroup(),
        };
        backend.instances.lock().await.insert(id, instance);

        let err = backend.set_balloon(id, 64).await.unwrap_err();
        assert!(
            matches!(err, VmmError::InvalidConfig(ref msg) if msg.contains("balloon")),
            "expected InvalidConfig mentioning balloon, got: {err}"
        );
    }

    #[test]
    fn backend_accepts_a_disabled_supervisor() {
        use std::sync::Arc;
        let _be = FirecrackerBackend::new(
            "firecracker",
            "/tmp",
            Arc::new(crate::cgroup::CgroupSupervisor::disabled()),
        );
    }

    #[tokio::test]
    async fn firecracker_rejects_host_shares() {
        let dir = tempfile::tempdir().unwrap();
        let backend = test_backend("firecracker", dir.path());

        let mut config = VmConfig {
            requested_id: None,
            name: "test-shares".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: "/tmp/vmlinux".into(),
            rootfs_path: "/tmp/rootfs.ext4".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 4,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: crate::BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        };
        config.host_shares = vec![crate::HostShare {
            host: "/srv/work".into(),
            guest: "/work".into(),
            read_only: false,
            tag: "fs0".into(),
        }];

        let err = backend
            .create_vm(backend.select_backend_for_config(&config).unwrap(), config)
            .await
            .unwrap_err();
        assert!(
            matches!(err, VmmError::Unsupported(_)),
            "expected Unsupported, got {err:?}"
        );
    }

    #[tokio::test]
    async fn fc_keep_alive_reuses_connection_reconnects_on_close_and_never_resends() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("fc-keepalive.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let requests_srv = Arc::clone(&requests);

        let server = tokio::spawn(async move {
            // Connection 1: serve two keep-alive requests, then close cleanly.
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let n = s1.read(&mut buf).await.unwrap();
                assert!(n > 0);
                requests_srv.fetch_add(1, Ordering::SeqCst);
                s1.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            drop(s1);

            // Connection 2: server closes mid-request (after reading the PUT)
            // without sending a response. FcKeepAlive must return Err and MUST
            // NOT open a 3rd connection to resend the request.
            let (mut s2, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let n = s2.read(&mut buf).await.unwrap();
            assert!(n > 0);
            requests_srv.fetch_add(1, Ordering::SeqCst);
            drop(s2);
        });

        let mut fc = FcKeepAlive::new(&sock_path, None);
        fc.put("/boot-source", &serde_json::json!({"a": 1}))
            .await
            .unwrap();
        fc.put("/drives/rootfs", &serde_json::json!({"b": 2}))
            .await
            .unwrap();
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "first two PUTs must share one UDS connection"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        // Give the server's close on connection 1 a moment to propagate so
        // `sender.ready().await` observes EOF before sending request 3.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let err = fc
            .put(
                "/actions",
                &serde_json::json!({"action_type": "InstanceStart"}),
            )
            .await
            .expect_err("mid-request EOF must fail without resending");
        assert!(
            matches!(err, VmmError::ApiError(_)),
            "expected ApiError, got {err:?}"
        );

        server.await.unwrap();
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "must reconnect once after idle close, never resend after send_request"
        );
        assert_eq!(
            requests.load(Ordering::SeqCst),
            3,
            "InstanceStart must be sent at most once"
        );
    }
}

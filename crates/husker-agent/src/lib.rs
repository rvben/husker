//! Guest-side agent handlers for exec, file transfer, and interactive shell services.

pub mod job_process;
pub mod job_runner;
mod pty;
mod sessions;
pub mod transport;
pub use sessions::SessionStore;
mod power;
pub use power::{NoPowerControl, PowerControl};
mod restore;
pub mod serve;

/// Minimal `NETLINK_ROUTE` message encoding for `iproute2`-free static network
/// setup in the guest supervisor (a distroless rootfs has no `ip`/`busybox`).
#[cfg(target_os = "linux")]
mod netlink;

/// Guest init/supervisor duties (mounts, device nodes, networking, child
/// supervision) for booting arbitrary OCI rootfs images as PID 1.
#[cfg(target_os = "linux")]
pub mod supervisor;

use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::Result;
use husker_agent_proto::{
    AgentErrorCode, AgentRequest, AgentResponse, ErrorResponse, ExecRequest, ExecResponse,
    ExecStreamData, ExecStreamExit, GuestInfoResponse, GuestPowerAction, MAX_EXEC_STREAM_BYTES,
    OCI_CONFIG_PATH, OciRuntimeConfig, ProtocolError, ReadFileResponse, ReconfigureNetworkRequest,
    ReconfigureNetworkResponse, ShellDataResponse, ShellExitResponse, ShellStartRequest,
    WriteFileResponse, base64_decode, base64_encode, read_message, write_message,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tracing::warn;

/// The per-request ceilings the agent enforces: how long an exec may run when
/// the request names no timeout, and how many bytes one `ReadFile` response
/// may carry. The serving process reads them from the environment once at
/// startup ([`AgentLimits::from_env`]) and hands the same value to every
/// connection, so a limit is a property of the agent that was started, never
/// of whichever request happens to run next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentLimits {
    /// Ceiling on a single exec whose request carries no `timeout_secs`.
    pub exec_timeout: std::time::Duration,
    /// Ceiling on bytes returned by a single `ReadFile` response. Keeps the
    /// agent's peak memory bounded even when the host asks for a large file.
    pub max_read_bytes: u64,
}

impl Default for AgentLimits {
    fn default() -> Self {
        Self {
            exec_timeout: std::time::Duration::from_secs(DEFAULT_EXEC_TIMEOUT_SECS),
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
        }
    }
}

impl AgentLimits {
    /// The limits for this process: the defaults, with
    /// `HUSKER_AGENT_EXEC_TIMEOUT_SECS` and `HUSKER_AGENT_MAX_READ_BYTES`
    /// overriding where set to a number.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let number = |key: &str| lookup(key).and_then(|value| value.parse::<u64>().ok());
        let defaults = Self::default();
        Self {
            exec_timeout: number("HUSKER_AGENT_EXEC_TIMEOUT_SECS")
                .map(std::time::Duration::from_secs)
                .unwrap_or(defaults.exec_timeout),
            max_read_bytes: number("HUSKER_AGENT_MAX_READ_BYTES")
                .unwrap_or(defaults.max_read_bytes),
        }
    }
}

/// How long the agent waits, after acknowledging a `Shutdown` it will act on,
/// for the host to close the connection before it ends the guest anyway.
const HOST_RELEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Handle a single connection with the process-wide session store, the
/// default limits and no power control, processing requests until the stream
/// closes. The entry point for embedders and tests that need a plain guest
/// agent; the serving process uses [`handle_connection_with`] so every
/// connection shares the limits it was started with, and only its vsock
/// listeners hand out the kernel's power control.
///
/// Generic over the stream type so it works with both Unix sockets (dev/test)
/// and vsock streams (production in-VM).
pub async fn handle_connection<S>(stream: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    handle_connection_with(
        stream,
        sessions::store().clone(),
        AgentLimits::default(),
        std::sync::Arc::new(NoPowerControl),
    )
    .await
}

/// Serve a connection using an explicitly owned session store, explicit
/// limits and an explicit power control. All connections for one guest must
/// share the store; an isolated integration test gives each guest its own
/// store, its own limits and a power control that cannot touch the host.
pub async fn handle_connection_with<S>(
    mut stream: S,
    sessions: std::sync::Arc<SessionStore>,
    limits: AgentLimits,
    power: std::sync::Arc<dyn PowerControl>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        let request: AgentRequest = match read_message(&mut stream).await {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            // The frame decoded as JSON but not as a request this agent
            // implements: a newer host asking for something this build lacks,
            // or a shape this protocol version does not know. The payload was
            // read in full, so the stream sits at a frame boundary and the
            // connection keeps serving; the host gets a classified refusal it
            // can act on instead of a closed socket. A frame that is not JSON
            // at all is a corrupt transport, not a capability gap, and still
            // closes the connection.
            Err(ProtocolError::Json(error))
                if error.classify() == serde_json::error::Category::Data =>
            {
                write_message(
                    &mut stream,
                    &AgentResponse::Error(ErrorResponse {
                        message: format!("unsupported request: {error}"),
                        code: Some(AgentErrorCode::UnsupportedRequest),
                    }),
                )
                .await?;
                continue;
            }
            Err(error) => return Err(error.into()),
        };

        match request {
            AgentRequest::Tunnel { port } => {
                if port == 0 {
                    write_message(
                        &mut stream,
                        &AgentResponse::Error(ErrorResponse::new("tunnel port must be nonzero")),
                    )
                    .await?;
                    return Ok(());
                }
                match tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await {
                    Ok(mut guest) => {
                        write_message(&mut stream, &AgentResponse::TunnelReady).await?;
                        tokio::io::copy_bidirectional(&mut stream, &mut guest).await?;
                    }
                    Err(error) => {
                        write_message(
                            &mut stream,
                            &AgentResponse::Error(ErrorResponse {
                                message: format!("guest-loopback connection failed: {error}"),
                                code: Some(AgentErrorCode::TunnelConnectFailed),
                            }),
                        )
                        .await?
                    }
                }
                return Ok(());
            }
            AgentRequest::ExecStream(req) => {
                // Streaming exec owns the connection until the command exits.
                return handle_exec_stream(&mut stream, req, limits, false).await;
            }
            AgentRequest::ExecStreamWithStdin(req) => {
                return handle_exec_stream(&mut stream, req, limits, true).await;
            }
            AgentRequest::ShellStart(req) => {
                // Shell takes over the connection — no more request/response loop
                return handle_shell(&mut stream, req).await;
            }
            AgentRequest::Shutdown { power: requested } => {
                let planned = power.prepare(requested);
                write_message(&mut stream, &AgentResponse::ShuttingDown { power: planned }).await?;
                if planned == GuestPowerAction::Flush {
                    continue;
                }
                // The acknowledgement has only certainly left the guest once
                // the host has read it, and the host signals that by closing
                // the connection. Ending the guest earlier could lose the ack
                // inside a transport the VM takes down with it, so wait for
                // the host's EOF, bounded for a host that never closes.
                await_host_release(&mut stream).await;
                power.apply(planned);
                return Ok(());
            }
            other => {
                let response = handle_request_with_sessions(other, &sessions, limits).await;
                write_message(&mut stream, &response).await?;
            }
        }
    }
}

/// Wait until the host closes the connection or the stream errors, bounded by
/// [`HOST_RELEASE_TIMEOUT`]. Anything the host still sends is discarded: the
/// guest is about to end and no request can be served any more.
async fn await_host_release<S>(stream: &mut S)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let released = async {
        let mut sink = [0u8; 256];
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    if tokio::time::timeout(HOST_RELEASE_TIMEOUT, released)
        .await
        .is_err()
    {
        warn!(
            "host kept the shutdown connection open for {}s; ending the guest without its release",
            HOST_RELEASE_TIMEOUT.as_secs()
        );
    }
}

/// Run a non-interactive command while forwarding stdout and stderr as bounded,
/// binary-safe frames. Each write is awaited, so a slow host naturally applies
/// backpressure without unbounded guest memory growth.
async fn handle_exec_stream<S>(
    stream: &mut S,
    req: ExecRequest,
    limits: AgentLimits,
    stdin: bool,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut cmd, timeout) = match build_exec_command(&req, limits.exec_timeout) {
        Ok(value) => value,
        Err(error) => {
            write_message(stream, &AgentResponse::Error(error)).await?;
            return Ok(());
        }
    };
    cmd.stdin(if stdin {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    })
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            write_message(
                stream,
                &AgentResponse::Error(ErrorResponse::new(format!(
                    "exec failed to start {}: {e}",
                    program_name(&cmd)
                ))),
            )
            .await?;
            return Ok(());
        }
    };
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    write_message(stream, &AgentResponse::ExecStarted).await?;

    let (reader, mut writer) = tokio::io::split(stream);
    let stdin_ready = tokio::sync::Notify::new();
    let input = forward_exec_stdin(reader, child.stdin.take(), &stdin_ready);
    tokio::pin!(input);
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut exit_code = None;
    let mut drain_deadline = None;
    let timeout_sleep = tokio::time::sleep(timeout);
    tokio::pin!(timeout_sleep);
    let mut stdout_buf = [0u8; 8192];
    let mut stderr_buf = [0u8; 8192];

    loop {
        if exit_code.is_some() && !stdout_open && !stderr_open {
            break;
        }
        tokio::select! {
            result = &mut input, if stdin => return result,
            _ = stdin_ready.notified(), if stdin => {
                write_message(&mut writer, &AgentResponse::ExecStdinReady).await?;
            }
            read = stdout.read(&mut stdout_buf), if stdout_open => {
                match read {
                    Ok(0) | Err(_) => stdout_open = false,
                    Ok(n) => {
                        write_message(&mut writer, &AgentResponse::ExecStdout(ExecStreamData {
                            data: base64_encode(&stdout_buf[..n]),
                        })).await?;
                    }
                }
            }
            read = stderr.read(&mut stderr_buf), if stderr_open => {
                match read {
                    Ok(0) | Err(_) => stderr_open = false,
                    Ok(n) => {
                        write_message(&mut writer, &AgentResponse::ExecStderr(ExecStreamData {
                            data: base64_encode(&stderr_buf[..n]),
                        })).await?;
                    }
                }
            }
            status = child.wait(), if exit_code.is_none() => {
                exit_code = Some(status.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1));
                drain_deadline = Some(tokio::time::Instant::now() + EXEC_DRAIN_GRACE);
            }
            _ = &mut timeout_sleep, if exit_code.is_none() => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                exit_code = Some(124);
                let note = format!(
                    "[husker: exec timed out after {}s; output above is partial]",
                    timeout.as_secs()
                );
                write_message(&mut writer, &AgentResponse::ExecStderr(ExecStreamData {
                    data: base64_encode(note.as_bytes()),
                })).await?;
                drain_deadline = Some(tokio::time::Instant::now() + EXEC_DRAIN_GRACE);
            }
            _ = async {
                match drain_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            }, if exit_code.is_some() => break,
        }
    }

    write_message(
        &mut writer,
        &AgentResponse::ExecExit(ExecStreamExit {
            exit_code: exit_code.unwrap_or(-1),
        }),
    )
    .await?;
    Ok(())
}

/// Keep observing disconnects after EOF. A command may close its pipe
/// before it exits, so drain any excess input while delivering its output.
async fn forward_exec_stdin(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    mut child: Option<tokio::process::ChildStdin>,
    ready: &tokio::sync::Notify,
) -> Result<()> {
    let mut buf = [0; husker_agent_proto::EXEC_STDIN_CHUNK_BYTES];
    let mut eof = false;
    loop {
        let len = reader.read_u32().await? as usize;
        anyhow::ensure!(!eof && len <= buf.len(), "invalid exec stdin frame");
        if len == 0 {
            child.take();
            eof = true;
            continue;
        }
        reader.read_exact(&mut buf[..len]).await?;
        if let Some(pipe) = &mut child {
            // The sender waits for permission between chunks. Any read here
            // is a disconnect or an invalid frame, even if the pipe is full.
            let written = tokio::select! {
                result = pipe.write_all(&buf[..len]) => result,
                result = reader.read_u8() => {
                    result?;
                    anyhow::bail!("unexpected exec stdin before acknowledgement");
                }
            };
            if let Err(error) = written {
                if error.kind() != std::io::ErrorKind::BrokenPipe {
                    return Err(error.into());
                }
                child.take();
            }
        }
        ready.notify_one();
    }
}

async fn handle_shell<S>(stream: &mut S, req: ShellStartRequest) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let command = req.command.as_deref().unwrap_or("/bin/sh");
    // Apply the imported image's environment (PATH etc.) and working directory,
    // so an interactive shell into an OCI image behaves like exec (a bare
    // `python3` resolves). No-op on a non-OCI rootfs.
    let oci = oci_runtime_config();
    let (program, env, clear_env) = resolve_command_env(command, &req.env, oci);

    let (mut master, slave) = match pty::Pty::open(req.cols, req.rows) {
        Ok(pair) => pair,
        Err(e) => {
            let resp = AgentResponse::Error(ErrorResponse::new(format!("failed to open PTY: {e}")));
            write_message(stream, &resp).await?;
            return Ok(());
        }
    };

    let slave_raw = slave.as_raw_fd();
    let master_raw = master.as_raw_fd();

    let mut cmd = tokio::process::Command::new(&program);
    // Kill the shell on any drop of `child` (e.g. a write_message error when the
    // client disconnects mid-session), so it is never orphaned in the guest;
    // matches the exec path. Without this, tokio's Child::drop neither kills nor
    // reaps the process.
    cmd.kill_on_drop(true);
    if clear_env {
        cmd.env_clear();
    }
    cmd.envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    if let Some(wd) = oci.and_then(|c| c.working_dir.as_deref()) {
        cmd.current_dir(wd);
    }
    cmd.stdin(std::process::Stdio::from(slave.try_clone()?));
    cmd.stdout(std::process::Stdio::from(slave.try_clone()?));
    cmd.stderr(std::process::Stdio::from(slave));

    // Safety: pre_exec runs after fork() but before exec() in the child.
    // escape_agent_cgroup() moves the child to the root cgroup so it does
    // not inherit the agent's memory.high throttle.
    // setsid() creates a new session, TIOCSCTTY makes the PTY slave the
    // controlling terminal. slave_raw is valid because fds are inherited
    // across fork. We close master_raw so it doesn't leak into the child
    // (openpty doesn't set FD_CLOEXEC).
    unsafe {
        cmd.pre_exec(move || {
            escape_agent_cgroup();
            libc::close(master_raw);
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let resp = AgentResponse::Error(ErrorResponse::new(format!(
                "failed to start shell {program}: {e}"
            )));
            write_message(stream, &resp).await?;
            return Ok(());
        }
    };

    write_message(stream, &AgentResponse::ShellStarted).await?;

    let mut pty_buf = vec![0u8; 4096];

    loop {
        tokio::select! {
            result = master.read(&mut pty_buf) => {
                match result {
                    Ok(0) => break,
                    Ok(n) => {
                        let data = base64_encode(&pty_buf[..n]);
                        write_message(stream, &AgentResponse::ShellData(ShellDataResponse { data })).await?;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                        // EIO on PTY master means the slave side closed (child exited)
                        break;
                    }
                    Err(e) => {
                        warn!("PTY read error: {e}");
                        break;
                    }
                }
            }
            msg = read_message::<AgentRequest, _>(stream) => {
                match msg {
                    Ok(Some(AgentRequest::ShellData(req))) => {
                        if let Ok(data) = base64_decode(&req.data) {
                            let _ = master.write_all(&data).await;
                        }
                    }
                    Ok(Some(AgentRequest::ShellResize(req))) => {
                        if let Err(e) = master.resize(req.cols, req.rows) {
                            warn!("PTY resize failed: {e}");
                        }
                    }
                    Ok(None) | Err(_) => {
                        let _ = child.kill().await;
                        return Ok(());
                    }
                    Ok(Some(_)) => {}
                }
            }
            status = child.wait() => {
                let exit_code = status.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
                // Drain remaining PTY output with a timeout to avoid blocking
                // if the master side has no pending data.
                let mut remaining = Vec::new();
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    master.read_to_end(&mut remaining),
                ).await;
                if !remaining.is_empty() {
                    let data = base64_encode(&remaining);
                    write_message(stream, &AgentResponse::ShellData(ShellDataResponse { data })).await?;
                }
                write_message(stream, &AgentResponse::ShellExit(ShellExitResponse { exit_code })).await?;
                return Ok(());
            }
        }
    }

    // PTY EOF — wait for the child to exit
    let exit_code = child
        .wait()
        .await
        .map(|s| s.code().unwrap_or(-1))
        .unwrap_or(-1);
    write_message(
        stream,
        &AgentResponse::ShellExit(ShellExitResponse { exit_code }),
    )
    .await?;
    Ok(())
}

/// Default ceiling on how long a single `Exec` command may run before the
/// agent kills the child and returns a timeout error.
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 600;

/// Default ceiling on bytes returned by a single `ReadFile` response.
const DEFAULT_MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Memory ceiling written to the agent's own cgroup leaf. `memory.high`
/// throttles and reclaims above this threshold without OOM-killing, so a
/// runaway exec buffer degrades gracefully instead of taking the agent down.
pub const AGENT_MEMORY_HIGH_BYTES: u64 = 128 * 1024 * 1024;

/// Whether this process should run as the guest init/supervisor. It must be
/// PID 1 *and* the kernel cmdline must carry the explicit `husker.init=1`
/// marker, so the agent never assumes init duties merely because it happens to
/// be PID 1 (e.g. in a container, PID namespace, or test harness).
pub fn is_supervisor_mode(is_pid1: bool, kernel_cmdline: &str) -> bool {
    is_pid1
        && kernel_cmdline
            .split_whitespace()
            .any(|t| t == "husker.init=1")
}

/// Places the calling process in a dedicated cgroup v2 leaf with a memory
/// throttle, so the agent can never starve the workload of guest memory.
/// `cgroup_root` is the mounted cgroup2 filesystem (normally /sys/fs/cgroup).
/// On hosts where the process already lives in a non-root cgroup managed by
/// another controller (for example systemd service cgroups), the cgroup.procs
/// write fails and the caller should treat the limit as best-effort.
///
/// cgroup v2 requires the `memory` controller to be listed in the parent's
/// `cgroup.subtree_control` before a child cgroup exposes `memory.high`.
/// We enable it on the root cgroup first (idempotent: writing `+memory` when
/// it is already enabled is a no-op).
pub fn configure_self_cgroup(cgroup_root: &Path, memory_high_bytes: u64) -> std::io::Result<()> {
    std::fs::write(cgroup_root.join("cgroup.subtree_control"), "+memory")?;
    let leaf = cgroup_root.join("husker-agent");
    std::fs::create_dir_all(&leaf)?;
    std::fs::write(leaf.join("memory.high"), memory_high_bytes.to_string())?;
    std::fs::write(leaf.join("cgroup.procs"), std::process::id().to_string())?;
    Ok(())
}

/// Moves the calling process out of the agent's throttled cgroup leaf and
/// back to the root cgroup, so workload children never inherit the agent's
/// memory limit. Writing "0" to cgroup.procs moves the current process.
fn escape_agent_cgroup() {
    // /sys/fs/cgroup is the production guest mount point; the path is intentionally
    // hardcoded. This function is best-effort and is not unit-tested through an injected root.
    let _ = std::fs::write("/sys/fs/cgroup/cgroup.procs", "0");
}

/// Hard ceiling on a single exec, even when a caller requests longer (a guard
/// against an unbounded run from a buggy or hostile client). 24 hours.
const AGENT_EXEC_HARD_MAX_SECS: u64 = 24 * 60 * 60;

/// The run timeout for an exec: the request's value (clamped to a sane range) or
/// `default_timeout` (the agent's [`AgentLimits::exec_timeout`]) when the
/// request specifies none.
fn resolve_exec_timeout(
    requested: Option<u64>,
    default_timeout: std::time::Duration,
) -> std::time::Duration {
    match requested {
        Some(secs) => std::time::Duration::from_secs(secs.clamp(1, AGENT_EXEC_HARD_MAX_SECS)),
        None => default_timeout,
    }
}

/// Grace given to the stdout/stderr drain tasks to flush after the foreground
/// child has finished (exited or been killed). Bounds the case where a
/// backgrounded grandchild inherited the pipes and never closes them, so a
/// one-shot exec returns the foreground result promptly instead of blocking on
/// an orphan. The buffered output of the foreground process drains in
/// microseconds, so this only ever delays the orphan edge case.
const EXEC_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Flush whatever the drain tasks have buffered, bounded by [`EXEC_DRAIN_GRACE`].
/// Detached tasks left running (an orphan still holding a pipe) are harmless: the
/// buffer is captured by the caller after this returns.
async fn join_drains_with_grace(
    out_task: tokio::task::JoinHandle<()>,
    err_task: tokio::task::JoinHandle<()>,
) {
    let _ = tokio::time::timeout(EXEC_DRAIN_GRACE, async {
        let _ = out_task.await;
        let _ = err_task.await;
    })
    .await;
}

/// Drain an async reader into a shared buffer until EOF, so a child's output is
/// captured incrementally and a timeout can still return what was produced.
///
/// Appending stops at [`MAX_EXEC_STREAM_BYTES`] (setting `truncated`), but the
/// reader is still drained to EOF so a command that keeps writing does not block
/// on a full pipe and hang until the exec timeout.
fn spawn_drain<R>(
    mut reader: R,
    buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    truncated: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    use std::sync::atomic::Ordering;
    tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut b = buf.lock().expect("exec buffer mutex");
                    if b.len() >= MAX_EXEC_STREAM_BYTES {
                        truncated.store(true, Ordering::Relaxed);
                        continue;
                    }
                    let room = MAX_EXEC_STREAM_BYTES - b.len();
                    let take = n.min(room);
                    b.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    })
}

/// Spawn `cmd`, capture stdout/stderr incrementally, and enforce `timeout`. On
/// a clean exit, returns the exit code and full output. On timeout, kills the
/// child and returns the *partial* output with exit code 124 (the conventional
/// timeout code) plus a note - it never discards what the command produced.
async fn run_exec_with_capture(
    mut cmd: tokio::process::Command,
    timeout: std::time::Duration,
) -> AgentResponse {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return AgentResponse::Error(ErrorResponse::new(format!(
                "exec failed to start {}: {e}",
                program_name(&cmd)
            )));
        }
    };
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let out_trunc = Arc::new(AtomicBool::new(false));
    let err_trunc = Arc::new(AtomicBool::new(false));
    let out_task = spawn_drain(stdout, out_buf.clone(), out_trunc.clone());
    let err_task = spawn_drain(stderr, err_buf.clone(), err_trunc.clone());

    // Build the captured string, appending a truncation marker when the stream
    // hit the per-stream cap so the caller can tell partial output apart from
    // complete output.
    let finalize = |buf: &Arc<Mutex<Vec<u8>>>, truncated: &Arc<AtomicBool>| {
        let mut s = String::from_utf8_lossy(&buf.lock().expect("exec mutex")).into_owned();
        if truncated.load(std::sync::atomic::Ordering::Relaxed) {
            if !s.is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
            s.push_str(&format!(
                "[husker: output truncated at {} MiB]",
                MAX_EXEC_STREAM_BYTES / (1024 * 1024)
            ));
        }
        s
    };

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            join_drains_with_grace(out_task, err_task).await;
            AgentResponse::Exec(ExecResponse {
                exit_code: status.code().unwrap_or(-1),
                stdout: finalize(&out_buf, &out_trunc),
                stderr: finalize(&err_buf, &err_trunc),
            })
        }
        Ok(Err(e)) => AgentResponse::Error(ErrorResponse::new(format!("exec failed: {e}"))),
        Err(_) => {
            let _ = child.start_kill();
            // Flush whatever buffered before the kill closes the pipes, then
            // collect the partial output.
            join_drains_with_grace(out_task, err_task).await;
            let mut stderr = finalize(&err_buf, &err_trunc);
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(&format!(
                "[husker: exec timed out after {}s; output above is partial]",
                timeout.as_secs()
            ));
            AgentResponse::Exec(ExecResponse {
                exit_code: 124,
                stdout: finalize(&out_buf, &out_trunc),
                stderr,
            })
        }
    }
}

/// Fallback `PATH` for imported images whose OCI config declares none, matching
/// common container-runtime behaviour so bare command names still resolve.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Guest workloads currently run as root. Supply the conventional home even
/// when the init/supervisor starts the agent with a sparse environment.
const DEFAULT_HOME: &str = "/root";

/// The imported OCI runtime config, loaded once from [`OCI_CONFIG_PATH`].
/// `None` when the rootfs is not an imported OCI image (e.g. the baseline
/// alpine rootfs), in which case exec keeps its inherited-environment behaviour.
fn oci_runtime_config() -> Option<&'static OciRuntimeConfig> {
    static CONFIG: OnceLock<Option<OciRuntimeConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let bytes = std::fs::read(OCI_CONFIG_PATH).ok()?;
            serde_json::from_slice(&bytes).ok()
        })
        .as_ref()
}

/// Insert or overwrite `key`'s value, preserving first-seen order.
fn upsert_env(env: &mut Vec<(String, String)>, key: &str, val: &str) {
    if let Some(slot) = env.iter_mut().find(|(k, _)| k == key) {
        slot.1 = val.to_string();
    } else {
        env.push((key.to_string(), val.to_string()));
    }
}

/// Add the conventional root home unless the image or request chose one.
fn ensure_default_home(env: &mut Vec<(String, String)>) {
    if !env.iter().any(|(key, _)| key == "HOME") {
        env.push(("HOME".to_string(), DEFAULT_HOME.to_string()));
    }
}

/// Merge the image's `Env` (`KEY=VALUE` strings) with per-request `env`
/// overrides. Request entries win per key; image order is preserved and new
/// request keys are appended. A `PATH` is always present (falling back to
/// [`DEFAULT_PATH`]) so program resolution has something to search.
fn merge_exec_env(image_env: &[String], req_env: &[(String, String)]) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = Vec::new();
    for entry in image_env {
        if let Some((k, v)) = entry.split_once('=') {
            upsert_env(&mut merged, k, v);
        }
    }
    for (k, v) in req_env {
        upsert_env(&mut merged, k, v);
    }
    if !merged.iter().any(|(k, _)| k == "PATH") {
        merged.push(("PATH".to_string(), DEFAULT_PATH.to_string()));
    }
    ensure_default_home(&mut merged);
    merged
}

/// The working directory for an exec: the request's, else the image's, else `/`.
fn resolve_working_dir(req_wd: Option<&str>, image_wd: Option<&str>) -> String {
    req_wd
        .filter(|s| !s.is_empty())
        .or_else(|| image_wd.filter(|s| !s.is_empty()))
        .unwrap_or("/")
        .to_string()
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Resolve a bare command name against `path` to an absolute executable path, so
/// `python3` runs without the agent relying on its own process `PATH`. Commands
/// containing `/` are returned unchanged; an unresolved name is returned as-is
/// (and then fails as "not found", matching normal exec semantics).
fn resolve_program(command: &str, path: Option<&str>) -> String {
    if command.contains('/') {
        return command.to_string();
    }
    if let Some(path) = path {
        for dir in path.split(':').filter(|d| !d.is_empty()) {
            let candidate = Path::new(dir).join(command);
            if is_executable_file(&candidate) {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    command.to_string()
}

/// The resolved program, arguments, environment, and working directory for an
/// exec.
#[derive(Debug)]
struct ExecPlan {
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    /// Whether to clear the inherited environment before applying `env`.
    /// True for OCI images (container semantics); false otherwise (legacy).
    clear_env: bool,
    current_dir: String,
}

/// Decide how to run an exec request. For an imported OCI image the command runs
/// with the image's environment + working directory (request env overriding,
/// bare programs resolved via the image `PATH`); otherwise the agent's inherited
/// environment is kept and only the request env is overlaid.
///
/// An empty `req.command` means "run the image's default" (Entrypoint + Cmd),
/// like `docker run <image>` with no command; the request args are appended to
/// it. Returns `Err` with a user-facing message when there is no command and the
/// rootfs is not an OCI image (or the image declares no default argv).
fn plan_exec(req: &ExecRequest, oci: Option<&OciRuntimeConfig>) -> Result<ExecPlan, String> {
    let (command, mut args) = if req.command.is_empty() {
        let argv = oci.map(|c| c.argv()).unwrap_or_default();
        let (first, rest) = argv.split_first().ok_or_else(|| {
            "no command given and the image declares no default entrypoint or cmd; \
             pass a command after `--`"
                .to_string()
        })?;
        (first.clone(), rest.to_vec())
    } else {
        (req.command.clone(), Vec::new())
    };
    args.extend(req.args.iter().cloned());

    let (program, env, clear_env) = resolve_command_env(&command, &req.env, oci);
    let current_dir = resolve_working_dir(
        req.working_dir.as_deref(),
        oci.and_then(|c| c.working_dir.as_deref()),
    );
    Ok(ExecPlan {
        program,
        args,
        env,
        clear_env,
        current_dir,
    })
}

/// Resolve the program path, environment, and whether to clear inherited env for
/// running `command` with `req_env`. For an imported OCI image the command runs
/// with the image's environment (request env overriding, bare programs resolved
/// via the image `PATH`, inherited env cleared for container semantics);
/// otherwise the agent's inherited environment is kept and `req_env` overlaid.
/// Shared by `Exec` and `ShellStart`.
fn resolve_command_env(
    command: &str,
    req_env: &[(String, String)],
    oci: Option<&OciRuntimeConfig>,
) -> (String, Vec<(String, String)>, bool) {
    match oci {
        Some(cfg) => {
            let env = merge_exec_env(&cfg.env, req_env);
            let path = env
                .iter()
                .find(|(k, _)| k == "PATH")
                .map(|(_, v)| v.as_str());
            (resolve_program(command, path), env, true)
        }
        None => {
            let mut env = req_env.to_vec();
            ensure_default_home(&mut env);
            (command.to_string(), env, false)
        }
    }
}

/// Build the child process shared by buffered and streaming exec paths, with
/// the timeout it runs under: the request's own, or `default_timeout`.
/// The program a command would run, so an error can name what failed to start
/// rather than leave the operator to guess which path the OS could not find.
fn program_name(cmd: &tokio::process::Command) -> String {
    cmd.as_std().get_program().to_string_lossy().into_owned()
}

fn build_exec_command(
    req: &ExecRequest,
    default_timeout: std::time::Duration,
) -> Result<(tokio::process::Command, std::time::Duration), ErrorResponse> {
    let timeout = resolve_exec_timeout(req.timeout_secs, default_timeout);
    let plan = plan_exec(req, oci_runtime_config()).map_err(ErrorResponse::new)?;
    let mut cmd = tokio::process::Command::new(&plan.program);
    cmd.args(&plan.args)
        .current_dir(&plan.current_dir)
        .kill_on_drop(true);
    if plan.clear_env {
        cmd.env_clear();
    }
    cmd.envs(plan.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    // Safety: pre_exec runs after fork() but before exec() in the child.
    unsafe {
        cmd.pre_exec(|| {
            escape_agent_cgroup();
            Ok(())
        });
    }
    Ok((cmd, timeout))
}

async fn handle_request_with_sessions(
    request: AgentRequest,
    sessions: &std::sync::Arc<SessionStore>,
    limits: AgentLimits,
) -> AgentResponse {
    let session_result = match &request {
        AgentRequest::SessionStart(req) => Some(
            sessions
                .start(req.clone(), limits.exec_timeout)
                .await
                .map(AgentResponse::Session),
        ),
        AgentRequest::SessionStartReplay(req) => Some(
            sessions
                .start_replay(req.clone(), limits.exec_timeout)
                .await
                .map(AgentResponse::Session),
        ),
        AgentRequest::SessionGet { id } => Some(sessions.get(id).await.map(AgentResponse::Session)),
        AgentRequest::SessionList => Some(
            sessions
                .list()
                .await
                .map(|sessions| AgentResponse::Sessions { sessions }),
        ),
        AgentRequest::SessionEvents { id, after } => Some(
            sessions
                .events(id, *after)
                .await
                .map(AgentResponse::SessionEvents),
        ),
        AgentRequest::SessionCancel { id } => {
            Some(sessions.cancel(id).await.map(AgentResponse::Session))
        }
        AgentRequest::SessionRemove { id } => Some(
            sessions
                .remove(id)
                .await
                .map(|()| AgentResponse::SessionRemoved),
        ),
        _ => None,
    };
    if let Some(result) = session_result {
        return result.unwrap_or_else(|error| {
            AgentResponse::Error(ErrorResponse {
                code: error.code(),
                message: format!("{error:#}"),
            })
        });
    }
    match request {
        AgentRequest::Ping => AgentResponse::Pong,
        AgentRequest::RestoreGuest(request) => match restore::reconcile(&request) {
            Ok(()) => AgentResponse::GuestRestored,
            Err(message) => AgentResponse::Error(ErrorResponse::new(message)),
        },

        AgentRequest::GuestInfo => match if_addrs::get_if_addrs() {
            Ok(addrs) => {
                let ipv4: Vec<String> = addrs
                    .into_iter()
                    .filter_map(|ifaddr| match ifaddr.addr {
                        if_addrs::IfAddr::V4(v4) if !v4.ip.is_loopback() => Some(v4.ip.to_string()),
                        _ => None,
                    })
                    .collect();
                AgentResponse::GuestInfo(GuestInfoResponse {
                    ipv4,
                    protocol_version: husker_agent_proto::PROTOCOL_VERSION,
                })
            }
            Err(e) => AgentResponse::Error(ErrorResponse::new(format!("get_if_addrs failed: {e}"))),
        },

        AgentRequest::Exec(req) => {
            let (cmd, timeout) = match build_exec_command(&req, limits.exec_timeout) {
                Ok(value) => value,
                Err(error) => return AgentResponse::Error(error),
            };
            run_exec_with_capture(cmd, timeout).await
        }

        AgentRequest::ReadFile(req) => {
            let open = tokio::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&req.path)
                .await;
            match open {
                Ok(mut file) => {
                    // Reported whatever slice is returned, so a chunking host
                    // knows when it has the whole file and can tell whether the
                    // file changed between its requests. Taken before the read
                    // so both describe the same file the bytes come from.
                    let (total_size, modified_nanos) = match file.metadata().await {
                        Ok(m) => {
                            let modified = m
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
                            (m.len(), modified)
                        }
                        Err(e) => {
                            return AgentResponse::Error(ErrorResponse::new(format!(
                                "read failed: {e}"
                            )));
                        }
                    };
                    let max = limits.max_read_bytes;
                    // A request for more than the ceiling is clamped rather
                    // than refused: the host discovers the real size from
                    // total_size and comes back for the rest. Only an
                    // unranged read of an oversized file still errors, since
                    // such a caller has no way to ask for the remainder.
                    //
                    // An omitted `len` means "to the ceiling", so a request
                    // that carries an offset is ranged whether or not it also
                    // carries a length: its caller has already shown it can
                    // ask for the remainder.
                    let want = req.len.unwrap_or(max).min(max);
                    let ranged = req.len.is_some() || req.offset > 0;
                    if req.offset > 0
                        && let Err(e) = file.seek(std::io::SeekFrom::Start(req.offset)).await
                    {
                        return AgentResponse::Error(ErrorResponse::new(format!(
                            "read failed: seeking to {}: {e}",
                            req.offset
                        )));
                    }
                    // One byte past the allowance distinguishes "filled the
                    // window" from "hit the ceiling" for the unranged case.
                    let mut limited = file.take(want + 1);
                    let mut data = Vec::new();
                    match limited.read_to_end(&mut data).await {
                        Ok(_) => {
                            if data.len() as u64 > want {
                                if !ranged {
                                    return AgentResponse::Error(ErrorResponse::new(format!(
                                        "read failed: file exceeds max read size of {max} bytes"
                                    )));
                                }
                                data.truncate(want as usize);
                            }
                            let size = data.len() as u64;
                            let encoded = base64_encode(&data);
                            AgentResponse::ReadFile(ReadFileResponse {
                                data: encoded,
                                size,
                                total_size: Some(total_size),
                                modified_nanos,
                            })
                        }
                        Err(e) => {
                            AgentResponse::Error(ErrorResponse::new(format!("read failed: {e}")))
                        }
                    }
                }
                Err(e) => AgentResponse::Error(ErrorResponse::new(format!("read failed: {e}"))),
            }
        }

        AgentRequest::WriteFile(req) => {
            let data = match base64_decode(&req.data) {
                Ok(d) => d,
                Err(e) => {
                    return AgentResponse::Error(ErrorResponse::new(format!(
                        "base64 decode failed: {e}"
                    )));
                }
            };
            let len = data.len() as u64;
            // `append` lets the host send a large file as a sequence of
            // chunks: the first chunk truncates (append = false, the
            // pre-chunking default), later chunks open for append so they add
            // to what is already on disk instead of replacing it.
            let open = tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(!req.append)
                .append(req.append)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&req.path)
                .await;
            match open {
                Ok(mut file) => match file.write_all(&data).await {
                    Ok(()) => {
                        // Flush before responding. tokio::fs::File dispatches the
                        // write to a background thread, so write_all can return
                        // before the bytes reach the OS, and dropping the file does
                        // not complete that write. Without the flush the response
                        // claims durability the data does not yet have, so a chunked
                        // append or a read-back can race ahead of bytes that never
                        // landed.
                        if let Err(e) = file.flush().await {
                            return AgentResponse::Error(ErrorResponse::new(format!(
                                "write failed: {e}"
                            )));
                        }
                        #[cfg(unix)]
                        if let Some(mode) = req.mode {
                            use std::os::unix::fs::PermissionsExt;
                            // Set the mode on the open fd (fchmod), not by
                            // re-resolving the path, and surface a failure to the
                            // caller instead of warning: a silently dropped mode
                            // (e.g. on an executable userdata script) would
                            // otherwise be reported as a successful write.
                            if let Err(e) = file
                                .set_permissions(std::fs::Permissions::from_mode(mode))
                                .await
                            {
                                return AgentResponse::Error(ErrorResponse::new(format!(
                                    "set mode on {} failed: {e}",
                                    req.path
                                )));
                            }
                        }
                        AgentResponse::WriteFile(WriteFileResponse { bytes_written: len })
                    }
                    Err(e) => {
                        AgentResponse::Error(ErrorResponse::new(format!("write failed: {e}")))
                    }
                },
                Err(e) => AgentResponse::Error(ErrorResponse::new(format!("write failed: {e}"))),
            }
        }

        AgentRequest::ReconfigureNetwork(req) => match apply_network_reconfigure(&req).await {
            Ok(()) => AgentResponse::ReconfigureNetwork(ReconfigureNetworkResponse {
                interface: req.interface,
                ipv4: req.ipv4,
            }),
            Err(e) => AgentResponse::Error(ErrorResponse::new(format!(
                "reconfigure-network failed: {e}"
            ))),
        },

        // Tunnel, ExecStream, ShellStart and Shutdown are handled in
        // handle_connection_with before reaching here, because each one
        // decides what happens to the connection itself. ShellData and
        // ShellResize are only valid during an active shell session.
        AgentRequest::SessionStart(_)
        | AgentRequest::SessionStartReplay(_)
        | AgentRequest::SessionGet { .. }
        | AgentRequest::SessionList
        | AgentRequest::SessionEvents { .. }
        | AgentRequest::SessionCancel { .. }
        | AgentRequest::SessionRemove { .. }
        | AgentRequest::Tunnel { .. }
        | AgentRequest::ExecStream(_)
        | AgentRequest::ExecStreamWithStdin(_)
        | AgentRequest::ShellStart(_)
        | AgentRequest::ShellData(_)
        | AgentRequest::ShellResize(_)
        | AgentRequest::Shutdown { .. } => AgentResponse::Error(ErrorResponse::new(
            "shell messages are not valid outside a shell session",
        )),
    }
}

/// Build `/etc/resolv.conf` contents for `dns`, or `None` to leave it untouched
/// when no servers are supplied. Used by the Linux-only network reconfigure.
#[cfg(target_os = "linux")]
fn resolv_conf_contents(dns: &[String]) -> Option<String> {
    if dns.is_empty() {
        return None;
    }
    Some(dns.iter().map(|s| format!("nameserver {s}\n")).collect())
}

/// Parse a `AA:BB:CC:DD:EE:FF` MAC string into six bytes.
#[cfg(target_os = "linux")]
fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for slot in out.iter_mut() {
        let part = parts
            .next()
            .ok_or_else(|| format!("mac {s} has too few octets"))?;
        *slot = u8::from_str_radix(part, 16).map_err(|e| format!("mac {s}: {e}"))?;
    }
    if parts.next().is_some() {
        return Err(format!("mac {s} has too many octets"));
    }
    Ok(out)
}

/// Apply a new network identity to the live guest via netlink (no `ip`
/// dependency, so it works on a distroless guest after a snapshot restore or
/// fork), then rewrite `/etc/resolv.conf`. Guest-only (it mutates real
/// interfaces), so it is never exercised by host-side tests.
#[cfg(target_os = "linux")]
async fn apply_network_reconfigure(req: &ReconfigureNetworkRequest) -> Result<(), String> {
    let iface = req.interface.clone();
    let mac = match req.mac.as_deref() {
        Some(s) => Some(parse_mac(s)?),
        None => None,
    };
    let addr: std::net::Ipv4Addr = req
        .ipv4
        .parse()
        .map_err(|e| format!("invalid ipv4 {}: {e}", req.ipv4))?;
    let prefix = req.prefix_len;
    let gateway = if req.gateway.is_empty() {
        None
    } else {
        Some(
            req.gateway
                .parse::<std::net::Ipv4Addr>()
                .map_err(|e| format!("invalid gateway {}: {e}", req.gateway))?,
        )
    };
    // netlink syscalls are blocking; keep them off the async reactor.
    tokio::task::spawn_blocking(move || {
        crate::netlink::reconfigure(&iface, mac, addr, prefix, gateway)
    })
    .await
    .map_err(|e| format!("netlink task panicked: {e}"))?
    .map_err(|e| format!("netlink reconfigure: {e}"))?;
    if let Some(contents) = resolv_conf_contents(&req.dns) {
        tokio::fs::write("/etc/resolv.conf", contents)
            .await
            .map_err(|e| format!("write /etc/resolv.conf: {e}"))?;
    }
    Ok(())
}

/// Network reconfigure targets real guest interfaces via netlink, so it is only
/// available on Linux; the macOS dev build returns a clear error.
#[cfg(not(target_os = "linux"))]
async fn apply_network_reconfigure(req: &ReconfigureNetworkRequest) -> Result<(), String> {
    let _ = req;
    Err("network reconfigure is only supported on Linux guests".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oci_cfg(env: &[&str], working_dir: Option<&str>) -> OciRuntimeConfig {
        OciRuntimeConfig {
            env: env.iter().map(|s| s.to_string()).collect(),
            working_dir: working_dir.map(|s| s.to_string()),
            entrypoint: vec![],
            cmd: vec![],
        }
    }

    #[test]
    fn merge_exec_env_overrides_and_appends_and_defaults_path() {
        let image = [
            "PATH=/usr/local/bin:/usr/bin".to_string(),
            "LANG=C".to_string(),
        ];
        let req = [
            ("PATH".to_string(), "/opt/bin".to_string()), // request overrides image PATH
            ("EXTRA".to_string(), "1".to_string()),       // request-only key appended
        ];
        let merged = merge_exec_env(&image, &req);
        // Image key order preserved; PATH overridden in place; new key appended.
        assert_eq!(
            merged,
            vec![
                ("PATH".to_string(), "/opt/bin".to_string()),
                ("LANG".to_string(), "C".to_string()),
                ("EXTRA".to_string(), "1".to_string()),
                ("HOME".to_string(), DEFAULT_HOME.to_string()),
            ]
        );

        // No PATH anywhere -> a default PATH is injected so bare names resolve.
        let merged = merge_exec_env(&["FOO=bar".to_string()], &[]);
        assert!(merged.iter().any(|(k, v)| k == "PATH" && v == DEFAULT_PATH));
        assert!(merged.iter().any(|(k, v)| k == "HOME" && v == DEFAULT_HOME));

        // An image or request may deliberately choose a different home.
        let merged = merge_exec_env(
            &["HOME=/home/app".to_string()],
            &[("HOME".to_string(), "/workspace".to_string())],
        );
        assert!(merged.iter().any(|(k, v)| k == "HOME" && v == "/workspace"));
        assert!(!merged.iter().any(|(k, v)| k == "HOME" && v == DEFAULT_HOME));

        // Malformed image entries (no '=') are skipped, not panicked on.
        let merged = merge_exec_env(&["NOTANENTRY".to_string()], &[]);
        assert!(merged.iter().all(|(k, _)| k != "NOTANENTRY"));
    }

    #[tokio::test]
    async fn exec_output_is_truncated_not_discarded_when_huge() {
        // A command emitting well over the per-stream cap of printable output must
        // return truncated output with a marker and exit 0 - never an error that
        // discards the whole response (the pre-fix behavior once output exceeded
        // the agent wire limit).
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg("yes ABCDEFGH | head -c 5000000");
        let resp = run_exec_with_capture(cmd, std::time::Duration::from_secs(30)).await;
        let AgentResponse::Exec(e) = resp else {
            panic!("expected an Exec response, output was discarded/errored");
        };
        assert_eq!(e.exit_code, 0, "command should succeed");
        assert!(
            e.stdout.contains("[husker: output truncated at 4 MiB]"),
            "stdout should carry the truncation marker"
        );
        assert!(
            e.stdout.len() <= MAX_EXEC_STREAM_BYTES + 64,
            "stdout should be capped near {MAX_EXEC_STREAM_BYTES} bytes, got {}",
            e.stdout.len()
        );
        assert!(
            e.stdout.len() > 1_000_000,
            "captured output must not be discarded"
        );
    }

    #[tokio::test]
    async fn exec_that_exceeds_timeout_is_killed_with_exit_124() {
        // A command that runs past the deadline must be killed and reported with the
        // conventional timeout exit code 124 plus a note - not left running or
        // returned as a generic error. Deterministic: sleep 10s vs a 300ms deadline.
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg("sleep 10");
        let start = std::time::Instant::now();
        let resp = run_exec_with_capture(cmd, std::time::Duration::from_millis(300)).await;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "the exec must be killed near the deadline, not run to completion"
        );
        let AgentResponse::Exec(e) = resp else {
            panic!("expected an Exec response from a timed-out command");
        };
        assert_eq!(
            e.exit_code, 124,
            "a timed-out exec must return exit code 124"
        );
        assert!(
            e.stderr.contains("timed out"),
            "stderr must note the timeout, got {:?}",
            e.stderr
        );
    }

    #[test]
    fn resolve_working_dir_prefers_request_then_image_then_root() {
        assert_eq!(resolve_working_dir(Some("/req"), Some("/img")), "/req");
        assert_eq!(resolve_working_dir(None, Some("/img")), "/img");
        assert_eq!(resolve_working_dir(None, None), "/");
        // Empty strings are treated as unset.
        assert_eq!(resolve_working_dir(Some(""), Some("/img")), "/img");
        assert_eq!(resolve_working_dir(Some(""), Some("")), "/");
    }

    #[test]
    fn resolve_program_finds_executable_on_path() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("toolx");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let path = dir.path().to_string_lossy().into_owned();
        assert_eq!(resolve_program("toolx", Some(&path)), bin.to_string_lossy());
        // A path with a slash is returned unchanged (no PATH search).
        assert_eq!(resolve_program("/abs/python3", Some(&path)), "/abs/python3");
        // Unresolved bare name is returned as-is (exec then fails as not-found).
        assert_eq!(resolve_program("nope", Some(&path)), "nope");
        // A non-executable file is not matched.
        let noexec = dir.path().join("data");
        std::fs::write(&noexec, b"x").unwrap();
        assert_eq!(resolve_program("data", Some(&path)), "data");
    }

    #[test]
    fn plan_exec_oci_image_uses_image_env_and_workdir() {
        let cfg = oci_cfg(&["PATH=/usr/local/bin", "LANG=C"], Some("/app"));
        // Use an absolute command so resolve_program does not touch the FS.
        let req = ExecRequest {
            command: "/usr/local/bin/python3".into(),
            args: vec!["-V".into()],
            working_dir: None,
            env: vec![("LANG".into(), "en_US".into())],
            timeout_secs: None,
        };
        let plan = plan_exec(&req, Some(&cfg)).unwrap();
        assert!(plan.clear_env, "OCI exec runs with container-clean env");
        assert_eq!(plan.program, "/usr/local/bin/python3");
        assert_eq!(plan.args, vec!["-V".to_string()]);
        assert_eq!(plan.current_dir, "/app", "falls back to image WorkingDir");
        // Request env overrides the image's LANG; image PATH retained.
        assert!(plan.env.contains(&("PATH".into(), "/usr/local/bin".into())));
        assert!(plan.env.contains(&("LANG".into(), "en_US".into())));
    }

    #[test]
    fn plan_exec_empty_command_uses_image_entrypoint_and_cmd() {
        // No command given: run the image's default (Entrypoint + Cmd), with any
        // request args appended - like `docker run <image> [extra args]`.
        let cfg = OciRuntimeConfig {
            env: vec!["PATH=/usr/local/bin".into()],
            working_dir: Some("/app".into()),
            entrypoint: vec!["/usr/local/bin/python3".into()],
            cmd: vec!["app.py".into()],
        };
        let req = ExecRequest {
            command: String::new(),
            args: vec!["--flag".into()],
            working_dir: None,
            env: vec![],
            timeout_secs: None,
        };
        let plan = plan_exec(&req, Some(&cfg)).unwrap();
        assert_eq!(plan.program, "/usr/local/bin/python3");
        assert_eq!(
            plan.args,
            vec!["app.py".to_string(), "--flag".to_string()],
            "image Cmd then the request args"
        );
        assert_eq!(plan.current_dir, "/app");
    }

    #[test]
    fn plan_exec_empty_command_without_an_image_default_errors() {
        // No command and no OCI image -> a clear error, not a panic or a blank
        // program.
        let req = ExecRequest {
            command: String::new(),
            args: vec![],
            working_dir: None,
            env: vec![],
            timeout_secs: None,
        };
        let err = plan_exec(&req, None).unwrap_err();
        assert!(err.contains("no command given"), "got: {err}");

        // An OCI image that declares neither Entrypoint nor Cmd is the same case.
        let empty_cfg = OciRuntimeConfig::default();
        let err = plan_exec(&req, Some(&empty_cfg)).unwrap_err();
        assert!(err.contains("no command given"), "got: {err}");
    }

    #[test]
    fn resolve_exec_timeout_clamps_request_else_uses_default() {
        let default_timeout = std::time::Duration::from_secs(600);
        // A requested timeout is used, clamped to [1, hard max].
        assert_eq!(
            resolve_exec_timeout(Some(120), default_timeout).as_secs(),
            120
        );
        assert_eq!(
            resolve_exec_timeout(Some(0), default_timeout).as_secs(),
            1,
            "floor at 1s"
        );
        assert_eq!(
            resolve_exec_timeout(Some(u64::MAX), default_timeout).as_secs(),
            AGENT_EXEC_HARD_MAX_SECS,
            "ceiling at the hard max"
        );
        // None falls back to the agent's configured default, whatever it is.
        assert_eq!(resolve_exec_timeout(None, default_timeout), default_timeout);
        let other = std::time::Duration::from_secs(7);
        assert_eq!(resolve_exec_timeout(None, other), other);
    }

    #[test]
    fn agent_limits_default_to_the_constants() {
        let limits = AgentLimits::default();
        assert_eq!(limits.exec_timeout.as_secs(), DEFAULT_EXEC_TIMEOUT_SECS);
        assert_eq!(limits.max_read_bytes, DEFAULT_MAX_READ_BYTES);
    }

    #[test]
    fn agent_limits_take_numeric_overrides_and_ignore_the_rest() {
        let unset = AgentLimits::from_lookup(|_| None);
        assert_eq!(unset, AgentLimits::default());

        let set = AgentLimits::from_lookup(|key| match key {
            "HUSKER_AGENT_EXEC_TIMEOUT_SECS" => Some("1".into()),
            "HUSKER_AGENT_MAX_READ_BYTES" => Some("64".into()),
            _ => None,
        });
        assert_eq!(set.exec_timeout, std::time::Duration::from_secs(1));
        assert_eq!(set.max_read_bytes, 64);

        // A value that is not a number leaves that limit at its default
        // rather than disabling or zeroing it.
        let garbage = AgentLimits::from_lookup(|key| match key {
            "HUSKER_AGENT_EXEC_TIMEOUT_SECS" => Some("soon".into()),
            "HUSKER_AGENT_MAX_READ_BYTES" => Some("".into()),
            _ => None,
        });
        assert_eq!(garbage, AgentLimits::default());
    }

    #[test]
    fn plan_exec_non_oci_keeps_inherited_env() {
        let req = ExecRequest {
            command: "echo".into(),
            args: vec!["hi".into()],
            working_dir: Some("/tmp".into()),
            env: vec![("FOO".into(), "bar".into())],
            timeout_secs: None,
        };
        let plan = plan_exec(&req, None).unwrap();
        assert!(!plan.clear_env, "non-OCI exec inherits the agent env");
        assert_eq!(plan.program, "echo", "no PATH resolution without an image");
        assert_eq!(plan.args, vec!["hi".to_string()]);
        assert_eq!(plan.current_dir, "/tmp");
        assert_eq!(
            plan.env,
            vec![
                ("FOO".to_string(), "bar".to_string()),
                ("HOME".to_string(), DEFAULT_HOME.to_string()),
            ]
        );
    }

    #[test]
    fn supervisor_mode_requires_pid1_and_marker() {
        // PID 1 with the explicit marker -> supervisor.
        assert!(is_supervisor_mode(
            true,
            "ro init=/usr/local/bin/husker-agent husker.init=1"
        ));
        // PID 1 without the marker -> not supervisor (avoid accidental init).
        assert!(!is_supervisor_mode(true, "ro console=ttyS0 quiet"));
        // The marker without being PID 1 -> not supervisor.
        assert!(!is_supervisor_mode(false, "husker.init=1"));
        // A substring must not match a whole token.
        assert!(!is_supervisor_mode(true, "husker.init=10"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_mac_parses_and_rejects_malformed() {
        assert_eq!(
            parse_mac("AA:FC:00:00:00:09").unwrap(),
            [0xAA, 0xFC, 0x00, 0x00, 0x00, 0x09]
        );
        assert!(parse_mac("AA:FC:00:00:00").is_err(), "too few octets");
        assert!(
            parse_mac("AA:FC:00:00:00:09:11").is_err(),
            "too many octets"
        );
        assert!(parse_mac("ZZ:FC:00:00:00:09").is_err(), "non-hex");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolv_conf_contents_one_line_per_server_or_none() {
        assert_eq!(resolv_conf_contents(&[]), None);
        assert_eq!(
            resolv_conf_contents(&["192.0.2.1".into(), "1.1.1.1".into()]),
            Some("nameserver 192.0.2.1\nnameserver 1.1.1.1\n".to_string())
        );
    }

    /// A power control that records what it was asked to apply instead of
    /// ending anything, and plans exactly what the host requested.
    #[derive(Default)]
    struct RecordingPower {
        applied: std::sync::Mutex<Vec<GuestPowerAction>>,
    }

    impl RecordingPower {
        fn applied(&self) -> Vec<GuestPowerAction> {
            self.applied.lock().unwrap().clone()
        }
    }

    impl PowerControl for RecordingPower {
        fn prepare(&self, requested: GuestPowerAction) -> GuestPowerAction {
            requested
        }

        fn apply(&self, action: GuestPowerAction) {
            self.applied.lock().unwrap().push(action);
        }
    }

    /// Serve one in-memory connection with `power` and an isolated session
    /// store; returns the host's end and the agent task.
    fn serve_in_memory(
        power: std::sync::Arc<dyn PowerControl>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>) {
        let (host, guest) = tokio::io::duplex(64 * 1024);
        let temp = tempfile::tempdir().unwrap();
        let store = SessionStore::new(temp.path().join("sessions"));
        let agent = tokio::spawn(async move {
            let _keep_store_dir = temp;
            handle_connection_with(guest, store, AgentLimits::default(), power).await
        });
        (host, agent)
    }

    async fn request_shutdown(
        host: &mut tokio::io::DuplexStream,
        requested: GuestPowerAction,
    ) -> AgentResponse {
        write_message(host, &AgentRequest::Shutdown { power: requested })
            .await
            .unwrap();
        read_message(host).await.unwrap().expect("ack before EOF")
    }

    #[tokio::test]
    async fn shutdown_without_power_control_answers_flush_and_keeps_serving() {
        let (mut host, _agent) = serve_in_memory(std::sync::Arc::new(NoPowerControl));
        let ack = request_shutdown(&mut host, GuestPowerAction::Reboot).await;
        assert!(
            matches!(
                ack,
                AgentResponse::ShuttingDown {
                    power: GuestPowerAction::Flush
                }
            ),
            "expected a Flush acknowledgement, got {ack:?}"
        );
        write_message(&mut host, &AgentRequest::Ping).await.unwrap();
        let pong: AgentResponse = read_message(&mut host).await.unwrap().unwrap();
        assert!(matches!(pong, AgentResponse::Pong), "got {pong:?}");
    }

    #[tokio::test]
    async fn shutdown_applies_the_planned_action_once_the_host_releases_the_connection() {
        let power = std::sync::Arc::new(RecordingPower::default());
        let (mut host, agent) = serve_in_memory(power.clone());
        let ack = request_shutdown(&mut host, GuestPowerAction::PowerOff).await;
        assert!(
            matches!(
                ack,
                AgentResponse::ShuttingDown {
                    power: GuestPowerAction::PowerOff
                }
            ),
            "expected the requested action back, got {ack:?}"
        );
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(
            power.applied().is_empty(),
            "power was applied while the host still held the connection"
        );
        drop(host);
        agent.await.unwrap().unwrap();
        assert_eq!(power.applied(), vec![GuestPowerAction::PowerOff]);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_applies_the_planned_action_when_the_host_never_releases() {
        let power = std::sync::Arc::new(RecordingPower::default());
        let (mut host, agent) = serve_in_memory(power.clone());
        request_shutdown(&mut host, GuestPowerAction::Reboot).await;
        let started = tokio::time::Instant::now();
        agent.await.unwrap().unwrap();
        assert!(
            started.elapsed() >= HOST_RELEASE_TIMEOUT,
            "ended the guest after {:?}, before the release timeout",
            started.elapsed()
        );
        assert_eq!(power.applied(), vec![GuestPowerAction::Reboot]);
        drop(host);
    }

    #[tokio::test]
    async fn session_refusals_carry_their_code_beside_the_message() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(SessionStore::new(temp.path().into()));
        let response = handle_request_with_sessions(
            AgentRequest::SessionGet {
                id: "00000000-0000-0000-0000-000000000000".into(),
            },
            &store,
            AgentLimits::default(),
        )
        .await;
        let AgentResponse::Error(error) = response else {
            panic!("expected an error, got {response:?}");
        };
        assert_eq!(error.code, Some(AgentErrorCode::SessionNotFound));
        assert_eq!(error.message, "session not found");

        let response = handle_request_with_sessions(
            AgentRequest::SessionRemove {
                id: "not-a-session-id".into(),
            },
            &store,
            AgentLimits::default(),
        )
        .await;
        let AgentResponse::Error(error) = response else {
            panic!("expected an error, got {response:?}");
        };
        assert_eq!(error.code, Some(AgentErrorCode::InvalidSessionId));
        assert_eq!(error.message, "invalid session id");
    }
}

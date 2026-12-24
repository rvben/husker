use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use husker_agent_proto::{
    AgentErrorCode, AgentRequest, AgentResponse, ErrorResponse, ExecRequest, FrameReader,
    GuestPowerAction, ReadFileRequest, ReconfigureNetworkRequest, ShellDataRequest,
    ShellResizeRequest, ShellStartRequest, WriteFileRequest, base64_decode, base64_encode,
    read_message, write_message,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("protocol error: {0}")]
    Protocol(#[from] husker_agent_proto::ProtocolError),
    #[error("unexpected response from agent")]
    UnexpectedResponse,
    #[error("agent returned error: {0}")]
    Agent(String),
    /// A refusal the guest agent classified, so callers can act on the
    /// class instead of the wording.
    #[error("agent returned error: {message}")]
    Rejected {
        code: AgentErrorCode,
        message: String,
    },
    #[error(
        "guest agent protocol v{reported} does not support sessions or preview tunnels; refresh \
         the guest image (v{required} required)"
    )]
    SessionsUnsupported { reported: u32, required: u32 },
    #[error(
        "the guest agent cannot read from a byte offset: it answered a read at offset {offset} \
         with the start of the file. The VM's image predates ranged reads in husker-agent \
         (protocol {required} or newer); rebuild or re-import the image with a current \
         husker-agent."
    )]
    RangedReadUnsupported { offset: u64, required: u32 },
    #[error(
        "the guest agent cannot append to a file: it reports protocol {reported}, and append-mode \
         writes need protocol {required} or newer. An older agent truncates on every write, so a \
         chunked upload would keep only its last chunk. Rebuild or re-import the VM's image with a \
         current husker-agent, or send the file in one write."
    )]
    AppendUnsupported { reported: u32, required: u32 },
    #[error("agent not ready after {timeout:?}{detail}{}", hint_line(next_step.as_deref()))]
    NotReady {
        timeout: Duration,
        /// The evidence appended to the message, such as the guest serial
        /// console tail. Empty when the lower level that produced the error
        /// has no access to the VM's logs.
        detail: String,
        /// Where to look next. It names the log of a VM that exists, so a
        /// caller that destroys the VM replaces or drops it.
        next_step: Option<String>,
    },
}

fn hint_line(hint: Option<&str>) -> String {
    hint.map(|hint| format!("\nhint: {hint}"))
        .unwrap_or_default()
}

/// Classify a refusal by the code the agent reports. An agent that sends a
/// code means a class the host can act on, such as a request this guest's
/// agent does not implement; one that sends only a message means a failure
/// described by its wording alone.
fn refusal(error: ErrorResponse) -> AgentError {
    match error.code {
        Some(code) => AgentError::Rejected {
            code,
            message: error.message,
        },
        None => AgentError::Agent(error.message),
    }
}

/// Classify a session or tunnel refusal. The agent's own code wins; without
/// one, the message is matched against the phrases that protocol 5 agents
/// from husker 0.4.51 and 0.4.52 send, which predate the code field.
fn session_refusal(mut error: ErrorResponse) -> AgentError {
    if error.code.is_none() {
        error.code = legacy_session_code(&error.message);
    }
    refusal(error)
}

/// The refusal phrases of session-capable agents built before the code field
/// existed. Each phrase is the start of the message those agents send.
fn legacy_session_code(message: &str) -> Option<AgentErrorCode> {
    const PHRASES: [(&str, AgentErrorCode); 6] = [
        ("session not found", AgentErrorCode::SessionNotFound),
        ("invalid session id", AgentErrorCode::InvalidSessionId),
        (
            "too many running sessions",
            AgentErrorCode::TooManyRunningSessions,
        ),
        (
            "session retention limit",
            AgentErrorCode::SessionRetentionLimit,
        ),
        ("cancel the running session", AgentErrorCode::SessionRunning),
        ("session id already exists", AgentErrorCode::SessionIdExists),
    ];
    PHRASES
        .iter()
        .find(|(phrase, _)| message.starts_with(phrase))
        .map(|(_, code)| *code)
}

/// Warn when a connected guest agent reports a protocol version that differs
/// from this daemon's. Version 0 means the agent predates protocol versioning
/// (logged at debug, not warn, to avoid noise for older guests).
fn warn_on_protocol_mismatch(guest_version: u32) {
    use husker_agent_proto::PROTOCOL_VERSION;
    if guest_version == PROTOCOL_VERSION {
        debug!(
            protocol_version = guest_version,
            "guest agent protocol version matches daemon"
        );
    } else if guest_version == 0 {
        debug!("guest agent predates protocol versioning (reports version 0)");
    } else {
        warn!(
            guest_protocol_version = guest_version,
            daemon_protocol_version = PROTOCOL_VERSION,
            "guest agent protocol version differs from daemon; some features may be unavailable"
        );
    }
}

/// One slice of a guest file, plus the size of the whole file it came from.
#[derive(Debug, Clone)]
pub struct RangedRead {
    /// The bytes returned for the requested range.
    pub data: Vec<u8>,
    /// Size of the entire file on the guest, which a chunking caller compares
    /// against bytes received so far to know when it is done. `None` from an
    /// agent that predates ranged reads; that is "unknown", not zero, and a
    /// caller must not treat it as a complete transfer.
    pub total_size: Option<u64>,
    /// The file's modification time in nanoseconds since the Unix epoch, which
    /// a chunking caller compares across requests to notice a file replaced
    /// mid-transfer by contents of the same length. `None` when the agent or
    /// the guest filesystem does not report one: unknown, not "unchanged".
    pub modified_nanos: Option<u64>,
}

/// Shared per-VM guest protocol version cache.
pub(crate) type ProtocolVersionCache = Arc<parking_lot::Mutex<HashMap<Uuid, u32>>>;

/// A typed connection to a guest agent.
pub struct AgentConnection<S> {
    stream: S,
    frame_reader: FrameReader,
    cached_protocol_version: Option<u32>,
    vm_protocol_cache: Option<(ProtocolVersionCache, Uuid)>,
    /// Pins the connection's VM active for the idle policy for as long as
    /// this connection is held; released on drop. Attached via
    /// `with_session_guard` by callers that resolve a VM id (e.g.
    /// `HuskerCore::agent_connect`). Never read - it exists purely for its
    /// `Drop` side effect, hence the leading underscore.
    _session_guard: Option<crate::ActiveSessionGuard>,
}

impl<S> AgentConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn session_request(
        &mut self,
        request: AgentRequest,
    ) -> Result<AgentResponse, AgentError> {
        let timeout = Duration::from_secs(10);
        tokio::time::timeout(timeout, self.session_request_inner(request)).await
            .map_err(|_| AgentError::NotReady { timeout,
                detail: ": guest session operation timed out; inspect session status before retrying a start".into(),
                next_step: None,
            })?
    }

    async fn session_request_inner(
        &mut self,
        request: AgentRequest,
    ) -> Result<AgentResponse, AgentError> {
        let reported = self.protocol_version().await?;
        let required = if matches!(request, AgentRequest::SessionStartReplay(_)) {
            husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_SESSION_REPLAY
        } else {
            husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_SESSIONS
        };
        if reported < required {
            return Err(AgentError::SessionsUnsupported { reported, required });
        }
        write_message(&mut self.stream, &request).await?;
        match read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?
        {
            AgentResponse::Error(error) => Err(session_refusal(error)),
            response => Ok(response),
        }
    }

    /// Restore wall time and require kernel clone notification support for a
    /// fork. Older guests remain resumable, but cannot be safely forked.
    ///
    /// `hostname` renames the guest, which a fork needs so it does not keep its
    /// source's name; a resume passes `None`.
    pub async fn restore_guest(
        &mut self,
        require_vmgenid: bool,
        hostname: Option<&str>,
    ) -> Result<bool, AgentError> {
        let version = self.protocol_version().await?;
        if version < husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_RESTORE {
            if require_vmgenid {
                return Err(AgentError::Agent(
                    "fork requires guest restore hooks (protocol v5); refresh the guest image"
                        .into(),
                ));
            }
            return Ok(false);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| AgentError::Agent(format!("host clock predates Unix epoch: {e}")))?;
        write_message(
            &mut self.stream,
            &AgentRequest::RestoreGuest(husker_agent_proto::RestoreGuestRequest {
                unix_time_secs: now
                    .as_secs()
                    .try_into()
                    .map_err(|_| AgentError::Agent("host clock out of range".into()))?,
                unix_time_nanos: now.subsec_nanos(),
                require_vmgenid,
                hostname: hostname.map(str::to_owned),
            }),
        )
        .await?;
        match read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?
        {
            AgentResponse::GuestRestored => Ok(true),
            AgentResponse::Error(error) => Err(refusal(error)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_start(
        &mut self,
        request: husker_agent_proto::SessionStartRequest,
    ) -> Result<husker_agent_proto::SessionInfo, AgentError> {
        match self
            .session_request(AgentRequest::SessionStart(request))
            .await?
        {
            AgentResponse::Session(info) => Ok(info),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_start_replay(
        &mut self,
        request: husker_agent_proto::SessionStartRequest,
    ) -> Result<husker_agent_proto::SessionInfo, AgentError> {
        match self
            .session_request(AgentRequest::SessionStartReplay(request))
            .await?
        {
            AgentResponse::Session(info) => Ok(info),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_get(
        &mut self,
        id: &str,
    ) -> Result<husker_agent_proto::SessionInfo, AgentError> {
        match self
            .session_request(AgentRequest::SessionGet { id: id.into() })
            .await?
        {
            AgentResponse::Session(info) => Ok(info),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_list(
        &mut self,
    ) -> Result<Vec<husker_agent_proto::SessionInfo>, AgentError> {
        match self.session_request(AgentRequest::SessionList).await? {
            AgentResponse::Sessions { sessions } => Ok(sessions),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_events(
        &mut self,
        id: &str,
        after: u64,
    ) -> Result<husker_agent_proto::SessionEventsResponse, AgentError> {
        match self
            .session_request(AgentRequest::SessionEvents {
                id: id.into(),
                after,
            })
            .await?
        {
            AgentResponse::SessionEvents(events) => Ok(events),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_cancel(
        &mut self,
        id: &str,
    ) -> Result<husker_agent_proto::SessionInfo, AgentError> {
        match self
            .session_request(AgentRequest::SessionCancel { id: id.into() })
            .await?
        {
            AgentResponse::Session(info) => Ok(info),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    pub async fn session_remove(&mut self, id: &str) -> Result<(), AgentError> {
        match self
            .session_request(AgentRequest::SessionRemove { id: id.into() })
            .await?
        {
            AgentResponse::SessionRemoved => Ok(()),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// The returned stream keeps its VM active until the preview connection closes.
    pub async fn tunnel(mut self, port: u16) -> Result<AgentTunnel<S>, AgentError> {
        match self.session_request(AgentRequest::Tunnel { port }).await? {
            AgentResponse::TunnelReady => Ok(AgentTunnel { connection: self }),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }
    /// Wrap an existing stream as an agent connection, with no session guard.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            frame_reader: FrameReader::new(),
            cached_protocol_version: None,
            vm_protocol_cache: None,
            _session_guard: None,
        }
    }

    /// Attach a shared per-VM protocol version cache so repeated connections
    /// to the same live VM skip redundant `GuestInfo` capability probes.
    pub(crate) fn with_protocol_cache(mut self, cache: ProtocolVersionCache, vm_id: Uuid) -> Self {
        self.cached_protocol_version = cache.lock().get(&vm_id).copied();
        self.vm_protocol_cache = Some((cache, vm_id));
        self
    }

    /// Return the guest's wire protocol version, querying `GuestInfo` at most
    /// once per VM generation / connection.
    pub async fn protocol_version(&mut self) -> Result<u32, AgentError> {
        if let Some(version) = self.cached_protocol_version {
            return Ok(version);
        }
        Ok(self.guest_info().await?.protocol_version)
    }

    /// Attach a session guard so this connection keeps its VM pinned active
    /// (per the idle policy) for as long as the connection is held.
    pub fn with_session_guard(mut self, guard: crate::ActiveSessionGuard) -> Self {
        self._session_guard = Some(guard);
        self
    }

    /// Check if the agent is alive.
    pub async fn ping(&mut self) -> Result<(), AgentError> {
        write_message(&mut self.stream, &AgentRequest::Ping).await?;
        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::Pong => Ok(()),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Ask the guest to make its storage durable and, when `power` is not
    /// [`GuestPowerAction::Flush`], to end itself once this connection closes.
    ///
    /// Returns the action the agent will carry out. The acknowledgement
    /// arrives after the guest's `sync`, so a returned value means the flush
    /// is done. An agent that predates power control answers `Flush` and keeps
    /// running; the caller then stops the VM from the host. Dropping the
    /// connection is the agent's cue that the acknowledgement was delivered.
    pub async fn shutdown(
        &mut self,
        power: GuestPowerAction,
    ) -> Result<GuestPowerAction, AgentError> {
        write_message(&mut self.stream, &AgentRequest::Shutdown { power }).await?;
        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::ShuttingDown { power } => Ok(power),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Query the guest's network addresses.
    pub async fn guest_info(
        &mut self,
    ) -> Result<husker_agent_proto::GuestInfoResponse, AgentError> {
        write_message(&mut self.stream, &AgentRequest::GuestInfo).await?;
        match read_reply(&mut self.stream).await? {
            AgentResponse::GuestInfo(info) => {
                warn_on_protocol_mismatch(info.protocol_version);
                self.cached_protocol_version = Some(info.protocol_version);
                if let Some((ref cache, vm_id)) = self.vm_protocol_cache {
                    cache.lock().insert(vm_id, info.protocol_version);
                }
                Ok(info)
            }
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Reconfigure the guest's primary interface in place: apply a new IPv4
    /// address, gateway, optional MAC, and DNS without rebooting. Used after a
    /// fork restore re-homes the guest onto a fresh host identity.
    pub async fn reconfigure_network(
        &mut self,
        interface: &str,
        ipv4: &str,
        prefix_len: u8,
        gateway: &str,
        mac: Option<&str>,
        dns: &[String],
    ) -> Result<(), AgentError> {
        let request = AgentRequest::ReconfigureNetwork(ReconfigureNetworkRequest {
            interface: interface.into(),
            ipv4: ipv4.into(),
            prefix_len,
            gateway: gateway.into(),
            mac: mac.map(Into::into),
            dns: dns.to_vec(),
        });
        write_message(&mut self.stream, &request).await?;
        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::ReconfigureNetwork(_) => Ok(()),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Execute a command inside the VM with the agent's default run timeout.
    pub async fn exec(
        &mut self,
        command: &str,
        args: &[&str],
        working_dir: Option<&str>,
        env: &[(&str, &str)],
    ) -> Result<ExecResult, AgentError> {
        self.exec_with_timeout(command, args, working_dir, env, None)
            .await
    }

    /// Execute a command inside the VM. `timeout_secs` is the max run time the
    /// guest agent enforces (it returns the partial output with exit 124 on
    /// timeout); `None` uses the agent's own default.
    pub async fn exec_with_timeout(
        &mut self,
        command: &str,
        args: &[&str],
        working_dir: Option<&str>,
        env: &[(&str, &str)],
        timeout_secs: Option<u64>,
    ) -> Result<ExecResult, AgentError> {
        let request = AgentRequest::Exec(ExecRequest {
            command: command.into(),
            args: args.iter().map(|s| (*s).into()).collect(),
            working_dir: working_dir.map(Into::into),
            env: env
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            timeout_secs,
        });
        write_message(&mut self.stream, &request).await?;

        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::Exec(r) => Ok(ExecResult {
                exit_code: r.exit_code,
                stdout: r.stdout,
                stderr: r.stderr,
            }),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Start a binary-safe, backpressured non-interactive exec stream.
    /// The connection is dedicated to this command until [`Self::exec_stream_recv`]
    /// returns [`ExecStreamEvent::Exit`]. Callers must first confirm the guest
    /// protocol supports streamed exec.
    pub async fn exec_stream_start(
        &mut self,
        command: &str,
        args: &[&str],
        working_dir: Option<&str>,
        env: &[(&str, &str)],
        timeout_secs: Option<u64>,
    ) -> Result<(), AgentError> {
        self.start_exec_stream(command, args, working_dir, env, timeout_secs, false)
            .await
    }

    pub async fn start_exec_stream(
        &mut self,
        command: &str,
        args: &[&str],
        working_dir: Option<&str>,
        env: &[(&str, &str)],
        timeout_secs: Option<u64>,
        stdin: bool,
    ) -> Result<(), AgentError> {
        let request = ExecRequest {
            command: command.into(),
            args: args.iter().map(|s| (*s).into()).collect(),
            working_dir: working_dir.map(Into::into),
            env: env
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            timeout_secs,
        };
        let request = if stdin {
            AgentRequest::ExecStreamWithStdin(request)
        } else {
            AgentRequest::ExecStream(request)
        };
        write_message(&mut self.stream, &request).await?;
        match read_message::<AgentResponse, _>(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?
        {
            AgentResponse::ExecStarted => Ok(()),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Receive the next stdout, stderr, or exit event from a streamed exec.
    pub async fn exec_stream_recv(&mut self) -> Result<ExecStreamEvent, AgentError> {
        read_exec_event(&mut self.stream).await
    }

    /// Borrow both directions while the connection keeps the VM active.
    pub fn split_exec(&mut self) -> (tokio::io::ReadHalf<&mut S>, tokio::io::WriteHalf<&mut S>) {
        tokio::io::split(&mut self.stream)
    }

    /// Read a file from the guest filesystem in full, subject to the agent's
    /// own single-response ceiling.
    pub async fn read_file(&mut self, path: &str) -> Result<Vec<u8>, AgentError> {
        self.read_file_range(path, 0, None).await.map(|r| r.data)
    }

    /// Read at most `len` bytes of a guest file starting at `offset`, so a
    /// caller can pull a file larger than one response carries as a sequence
    /// of requests. `len` of `None` reads to the agent's ceiling.
    ///
    /// An agent older than
    /// [`husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_RANGED_READ`] ignores
    /// `offset` entirely and answers every request with the start of the file,
    /// so a reassembled result would be the first chunk repeated: right length,
    /// wrong bytes, reported as success. Such an agent is recognised by the
    /// absence of `total_size` in its response, and a read it answered from the
    /// wrong place is refused here with
    /// [`AgentError::RangedReadUnsupported`] rather than returned as bytes.
    ///
    /// A read at offset 0 is passed through, because the whole file a legacy
    /// agent returns does start where the caller asked. Its missing
    /// `total_size` tells the caller the range was not applied and the answer
    /// is the complete file, which is the only thing such an agent can serve.
    pub async fn read_file_range(
        &mut self,
        path: &str,
        offset: u64,
        len: Option<u64>,
    ) -> Result<RangedRead, AgentError> {
        let request = AgentRequest::ReadFile(ReadFileRequest {
            path: path.into(),
            offset,
            len,
        });
        write_message(&mut self.stream, &request).await?;

        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::ReadFile(r) => {
                if offset > 0 && r.total_size.is_none() {
                    return Err(AgentError::RangedReadUnsupported {
                        offset,
                        required: husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_RANGED_READ,
                    });
                }
                let data = base64_decode(&r.data)
                    .map_err(|e| AgentError::Agent(format!("base64 decode failed: {e}")))?;
                Ok(RangedRead {
                    data,
                    total_size: r.total_size,
                    modified_nanos: r.modified_nanos,
                })
            }
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Write a file to the guest filesystem. `append` opens the destination
    /// for append instead of truncating it, so a caller can send a large file
    /// as a sequence of chunks (first chunk `append = false`, later chunks
    /// `append = true`).
    ///
    /// An agent older than
    /// [`husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND`] has no append
    /// path: it ignores the flag and truncates on every write, so a chunked
    /// upload would end as its last chunk alone, reported as success. An
    /// append-mode write therefore asks the guest its protocol version first
    /// and is refused with [`AgentError::AppendUnsupported`] before any bytes
    /// are sent, whichever caller (REST, SDK, CLI) asked for it.
    pub async fn write_file(
        &mut self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        append: bool,
    ) -> Result<u64, AgentError> {
        if append {
            let reported = self.protocol_version().await?;
            let required = husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND;
            if reported < required {
                return Err(AgentError::AppendUnsupported { reported, required });
            }
        }
        let request = AgentRequest::WriteFile(WriteFileRequest {
            path: path.into(),
            data: base64_encode(data),
            mode,
            append,
        });
        write_message(&mut self.stream, &request).await?;

        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::WriteFile(r) => Ok(r.bytes_written),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Begin a Protocol v9 raw binary file upload stream, taking ownership of
    /// this connection until [`AgentFileWriter::finish`] completes.
    pub async fn write_file_stream_start(
        mut self,
        path: &str,
        mode: Option<u32>,
    ) -> Result<AgentFileWriter<S>, AgentError> {
        let request = AgentRequest::WriteFileStream(husker_agent_proto::WriteFileStreamRequest {
            path: path.into(),
            mode,
        });
        write_message(&mut self.stream, &request).await?;
        match read_reply(&mut self.stream).await? {
            AgentResponse::WriteFileStreamReady => Ok(AgentFileWriter { connection: self }),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Begin a Protocol v9 raw binary file download stream, taking ownership of
    /// this connection until EOF or drop.
    pub async fn read_file_stream_start(
        mut self,
        path: &str,
        offset: u64,
    ) -> Result<AgentFileReader<S>, AgentError> {
        let request = AgentRequest::ReadFileStream(husker_agent_proto::ReadFileStreamRequest {
            path: path.into(),
            offset,
        });
        write_message(&mut self.stream, &request).await?;
        match read_reply(&mut self.stream).await? {
            AgentResponse::ReadFileStreamMeta(meta) => Ok(AgentFileReader {
                connection: self,
                total_size: meta.total_size,
                modified_nanos: meta.modified_nanos,
                bytes_received: 0,
                finished: false,
            }),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Start an interactive shell session.
    ///
    /// After calling this, use `shell_send`, `shell_recv`, and `shell_resize`
    /// to interact with the shell. The connection is no longer usable for
    /// regular requests after starting a shell.
    pub async fn shell_start(
        &mut self,
        command: Option<&str>,
        cols: u16,
        rows: u16,
    ) -> Result<(), AgentError> {
        let request = AgentRequest::ShellStart(ShellStartRequest {
            command: command.map(Into::into),
            env: vec![("TERM".into(), "xterm".into())],
            cols,
            rows,
        });
        write_message(&mut self.stream, &request).await?;
        let response: AgentResponse = read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::ShellStarted => Ok(()),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Send stdin data to the shell.
    pub async fn shell_send(&mut self, data: &[u8]) -> Result<(), AgentError> {
        let request = AgentRequest::ShellData(ShellDataRequest {
            data: base64_encode(data),
        });
        write_message(&mut self.stream, &request).await?;
        Ok(())
    }

    /// Receive output or exit event from the shell.
    ///
    /// Cancellation-safe for use inside `tokio::select!`.
    pub async fn shell_recv(&mut self) -> Result<ShellEvent, AgentError> {
        let response: AgentResponse = self
            .frame_reader
            .read_message(&mut self.stream)
            .await?
            .ok_or(AgentError::UnexpectedResponse)?;
        match response {
            AgentResponse::ShellData(r) => {
                let data = base64_decode(&r.data)
                    .map_err(|e| AgentError::Agent(format!("base64 decode failed: {e}")))?;
                Ok(ShellEvent::Data(data))
            }
            AgentResponse::ShellExit(r) => Ok(ShellEvent::Exit(r.exit_code)),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Resize the shell terminal.
    pub async fn shell_resize(&mut self, cols: u16, rows: u16) -> Result<(), AgentError> {
        let request = AgentRequest::ShellResize(ShellResizeRequest { cols, rows });
        write_message(&mut self.stream, &request).await?;
        Ok(())
    }
}

pub struct AgentTunnel<S> {
    connection: AgentConnection<S>,
}

impl<S: AsyncRead + Unpin> AsyncRead for AgentTunnel<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().connection.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AgentTunnel<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().connection.stream).poll_write(cx, buf)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().connection.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().connection.stream).poll_shutdown(cx)
    }
}

/// Result of executing a command inside a VM.
#[derive(Debug)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Decode one stdout, stderr, or exit frame from the guest.
pub async fn read_exec_event(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<ExecStreamEvent, AgentError> {
    match read_message::<AgentResponse, _>(reader)
        .await?
        .ok_or(AgentError::UnexpectedResponse)?
    {
        AgentResponse::ExecStdinReady => Ok(ExecStreamEvent::StdinReady),
        AgentResponse::ExecStdout(chunk) => base64_decode(&chunk.data)
            .map(ExecStreamEvent::Stdout)
            .map_err(|e| AgentError::Agent(format!("base64 decode failed: {e}"))),
        AgentResponse::ExecStderr(chunk) => base64_decode(&chunk.data)
            .map(ExecStreamEvent::Stderr)
            .map_err(|e| AgentError::Agent(format!("base64 decode failed: {e}"))),
        AgentResponse::ExecExit(exit) => Ok(ExecStreamEvent::Exit(exit.exit_code)),
        AgentResponse::Error(e) => Err(refusal(e)),
        _ => Err(AgentError::UnexpectedResponse),
    }
}

/// Events received during a non-interactive exec stream.
#[derive(Debug)]
pub enum ExecStreamEvent {
    StdinReady,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
}

/// Read an answer the guest gives without delay, with a deadline on its arrival:
/// `read_message` itself waits without limit for a message to begin.
async fn read_reply<S>(stream: &mut S) -> Result<AgentResponse, AgentError>
where
    S: AsyncRead + Unpin,
{
    let limit = husker_agent_proto::default_read_timeout();
    tokio::time::timeout(limit, read_message(stream))
        .await
        .map_err(|_| {
            AgentError::Protocol(husker_agent_proto::ProtocolError::ReadTimeout {
                declared: 4,
                timeout_secs: limit.as_secs(),
            })
        })??
        .ok_or(AgentError::UnexpectedResponse)
}

/// Active Protocol v9 raw binary file writer over a dedicated vsock connection.
pub struct AgentFileWriter<S> {
    connection: AgentConnection<S>,
}

impl<S> AgentFileWriter<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// If a write fails because the guest closed the stream early (e.g. disk
    /// full), try reading a final `AgentResponse::Error` frame so the caller
    /// gets the guest's real error instead of a generic broken pipe.
    async fn surface_guest_error_or(&mut self, io_err: std::io::Error) -> AgentError {
        if let Ok(Ok(Some(AgentResponse::Error(e)))) = tokio::time::timeout(
            Duration::from_millis(200),
            read_message::<AgentResponse, _>(&mut self.connection.stream),
        )
        .await
        {
            return refusal(e);
        }
        AgentError::Protocol(husker_agent_proto::ProtocolError::Io(io_err))
    }

    /// Send raw bytes, splitting into `<= FILE_STREAM_CHUNK_BYTES` frames.
    pub async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AgentError> {
        let io_timeout = husker_agent_proto::default_read_timeout();
        for piece in data.chunks(husker_agent_proto::FILE_STREAM_CHUNK_BYTES) {
            let write_fut = async {
                self.connection
                    .stream
                    .write_all(&(piece.len() as u32).to_be_bytes())
                    .await?;
                self.connection.stream.write_all(piece).await
            };
            match tokio::time::timeout(io_timeout, write_fut).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(self.surface_guest_error_or(e).await),
                Err(_) => {
                    return Err(AgentError::Protocol(
                        husker_agent_proto::ProtocolError::ReadTimeout {
                            declared: piece.len(),
                            timeout_secs: io_timeout.as_secs(),
                        },
                    ));
                }
            }
        }
        Ok(())
    }

    /// Terminate the stream, wait for the guest to flush/chmod, and return the
    /// total bytes written.
    pub async fn finish(mut self) -> Result<u64, AgentError> {
        let io_timeout = husker_agent_proto::default_read_timeout();
        let finish_write = async {
            self.connection
                .stream
                .write_all(&0u32.to_be_bytes())
                .await?;
            self.connection.stream.flush().await
        };
        match tokio::time::timeout(io_timeout, finish_write).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(self.surface_guest_error_or(e).await),
            Err(_) => {
                return Err(AgentError::Protocol(
                    husker_agent_proto::ProtocolError::ReadTimeout {
                        declared: 4,
                        timeout_secs: io_timeout.as_secs(),
                    },
                ));
            }
        }
        match read_reply(&mut self.connection.stream).await? {
            AgentResponse::WriteFile(r) => Ok(r.bytes_written),
            AgentResponse::Error(e) => Err(refusal(e)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }
}

/// Active Protocol v9 raw binary file reader over a dedicated vsock connection.
pub struct AgentFileReader<S> {
    connection: AgentConnection<S>,
    total_size: u64,
    modified_nanos: Option<u64>,
    bytes_received: u64,
    finished: bool,
}

impl<S> AgentFileReader<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    pub fn modified_nanos(&self) -> Option<u64> {
        self.modified_nanos
    }

    /// Read the next raw binary chunk, returning `Ok(None)` only after the
    /// zero-length terminator AND matching [`AgentResponse::ReadFileStreamDone`]
    /// integrity trailer have been received.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, AgentError> {
        if self.finished {
            return Ok(None);
        }
        let chunk_timeout = husker_agent_proto::default_read_timeout();
        let len = tokio::time::timeout(chunk_timeout, self.connection.stream.read_u32())
            .await
            .map_err(|_| {
                AgentError::Protocol(husker_agent_proto::ProtocolError::ReadTimeout {
                    declared: 4,
                    timeout_secs: chunk_timeout.as_secs(),
                })
            })?
            .map_err(husker_agent_proto::ProtocolError::Io)? as usize;

        if len == 0 {
            match read_reply(&mut self.connection.stream).await? {
                AgentResponse::ReadFileStreamDone { bytes_sent } => {
                    if bytes_sent != self.bytes_received {
                        return Err(AgentError::Agent(format!(
                            "file stream byte count mismatch: guest sent {bytes_sent}, host received {}",
                            self.bytes_received
                        )));
                    }
                    self.finished = true;
                    return Ok(None);
                }
                AgentResponse::Error(e) => return Err(refusal(e)),
                _ => return Err(AgentError::UnexpectedResponse),
            }
        }

        if len > husker_agent_proto::FILE_STREAM_CHUNK_BYTES {
            return Err(AgentError::Protocol(
                husker_agent_proto::ProtocolError::MessageTooLarge { size: len },
            ));
        }

        let mut buf = Vec::with_capacity(len);
        tokio::time::timeout(chunk_timeout, async {
            let mut limited = (&mut self.connection.stream).take(len as u64);
            while buf.len() < len {
                let n = limited.read_buf(&mut buf).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated read stream chunk",
                    ));
                }
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| {
            AgentError::Protocol(husker_agent_proto::ProtocolError::ReadTimeout {
                declared: len,
                timeout_secs: chunk_timeout.as_secs(),
            })
        })?
        .map_err(husker_agent_proto::ProtocolError::Io)?;

        self.bytes_received = self.bytes_received.saturating_add(buf.len() as u64);
        Ok(Some(buf))
    }
}

/// Events received during a shell session.
#[derive(Debug)]
pub enum ShellEvent {
    /// Output data from the shell.
    Data(Vec<u8>),
    /// Shell process exited.
    Exit(i32),
}

#[cfg(test)]
mod tests {
    use super::*;
    use husker_agent_proto::{GuestInfoResponse, PROTOCOL_VERSION};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn protocol_version_caches_across_calls_and_connections() {
        let cache: ProtocolVersionCache = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let vm_id = Uuid::new_v4();
        let guest_info_calls = Arc::new(AtomicUsize::new(0));

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let calls_ref = Arc::clone(&guest_info_calls);
        let server = tokio::spawn(async move {
            while let Ok(Some(req)) = read_message::<AgentRequest, _>(&mut server_io).await {
                if matches!(req, AgentRequest::GuestInfo) {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    let resp = AgentResponse::GuestInfo(GuestInfoResponse {
                        ipv4: vec![],
                        protocol_version: PROTOCOL_VERSION,
                    });
                    write_message(&mut server_io, &resp).await.unwrap();
                }
            }
        });

        let mut conn1 =
            AgentConnection::new(client_io).with_protocol_cache(Arc::clone(&cache), vm_id);
        assert_eq!(conn1.protocol_version().await.unwrap(), PROTOCOL_VERSION);
        assert_eq!(conn1.protocol_version().await.unwrap(), PROTOCOL_VERSION);
        drop(conn1);
        server.await.unwrap();
        assert_eq!(guest_info_calls.load(Ordering::SeqCst), 1);

        // Second connection seeded from the same VM cache makes zero GuestInfo RPCs.
        let (client_io2, _server_io2) = tokio::io::duplex(64);
        let mut conn2 =
            AgentConnection::new(client_io2).with_protocol_cache(Arc::clone(&cache), vm_id);
        assert_eq!(conn2.protocol_version().await.unwrap(), PROTOCOL_VERSION);
        assert_eq!(guest_info_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn file_stream_client_round_trips_against_real_agent() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client-stream.bin");
        let path_str = path.to_string_lossy().into_owned();
        let payload: Vec<u8> = (0..(husker_agent_proto::FILE_STREAM_CHUNK_BYTES + 4096))
            .map(|i| (i % 251) as u8)
            .collect();

        let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
        let agent = tokio::spawn(async move { husker_agent::handle_connection(agent_io).await });
        let mut writer = AgentConnection::new(client_io)
            .write_file_stream_start(&path_str, Some(0o600))
            .await
            .unwrap();
        writer.write_chunk(&payload).await.unwrap();
        assert_eq!(writer.finish().await.unwrap(), payload.len() as u64);
        agent.await.unwrap().unwrap();

        let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
        let agent = tokio::spawn(async move { husker_agent::handle_connection(agent_io).await });
        let mut reader = AgentConnection::new(client_io)
            .read_file_stream_start(&path_str, 0)
            .await
            .unwrap();
        assert_eq!(reader.total_size(), payload.len() as u64);
        let mut got = Vec::new();
        while let Some(chunk) = reader.next_chunk().await.unwrap() {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, payload);
        drop(reader);
        agent.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_guest_that_never_answers_a_file_stream_is_given_up_on() {
        let (client_io, _silent_guest) = tokio::io::duplex(64 * 1024);
        let info = AgentConnection::new(client_io).guest_info().await;
        assert!(matches!(info, Err(AgentError::Protocol(_))));

        let (client_io, _silent_guest) = tokio::io::duplex(64 * 1024);
        let write = AgentConnection::new(client_io)
            .write_file_stream_start("/f", None)
            .await;
        assert!(matches!(write, Err(AgentError::Protocol(_))));

        let (client_io, _silent_guest) = tokio::io::duplex(64 * 1024);
        let read = AgentConnection::new(client_io)
            .read_file_stream_start("/f", 0)
            .await;
        assert!(matches!(read, Err(AgentError::Protocol(_))));

        let (client_io, _silent_guest) = tokio::io::duplex(64 * 1024);
        let writer = AgentFileWriter {
            connection: AgentConnection::new(client_io),
        };
        assert!(matches!(
            writer.finish().await,
            Err(AgentError::Protocol(_))
        ));
    }
}

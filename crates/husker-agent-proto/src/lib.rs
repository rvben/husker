//! Shared host/guest protocol messages and framing helpers for husker agent communication.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod sessions;
pub use sessions::*;
pub mod frozen_bundle;
pub mod job_result;
pub mod job_spec;

/// Messages sent from the host to the guest agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AgentRequest {
    /// Start a detached command with durable, bounded output in the guest.
    SessionStart(SessionStartRequest),
    /// Durable specification-checked replay, supported by protocol v7+.
    SessionStartReplay(SessionStartRequest),
    SessionGet {
        id: String,
    },
    SessionList,
    SessionEvents {
        id: String,
        after: u64,
    },
    SessionCancel {
        id: String,
    },
    SessionRemove {
        id: String,
    },
    /// Switch this connection to a byte tunnel to a guest-loopback TCP port.
    Tunnel {
        port: u16,
    },
    /// Reconcile wall time after restoring a snapshot. Forks additionally
    /// require a bound VMGenID driver before joining an external network.
    RestoreGuest(RestoreGuestRequest),
    /// Execute a command inside the VM.
    Exec(ExecRequest),

    /// Execute a command and return stdout/stderr as bounded chunks while it runs.
    ExecStream(ExecRequest),
    /// After ExecStarted, stdin is a sequence of big-endian u32 lengths and
    /// raw bytes. ExecStarted permits one frame, then ExecStdinReady permits
    /// each subsequent frame. A zero length closes child stdin.
    ExecStreamWithStdin(ExecRequest),

    /// Read a file from the guest filesystem.
    ReadFile(ReadFileRequest),

    /// Write a file to the guest filesystem.
    WriteFile(WriteFileRequest),

    /// Stream a file to the guest as raw length-prefixed binary chunks (v9+).
    ///
    /// After [`AgentResponse::WriteFileStreamReady`], the host writes a sequence
    /// of `[u32 BE len][len raw bytes]` frames (each `<= FILE_STREAM_CHUNK_BYTES`),
    /// terminated by a zero length (`0u32`). The agent then replies with
    /// [`AgentResponse::WriteFile`] (or [`AgentResponse::Error`]) and closes
    /// the stream.
    WriteFileStream(WriteFileStreamRequest),

    /// Stream a file from the guest as raw length-prefixed binary chunks (v9+).
    ///
    /// The agent replies with [`AgentResponse::ReadFileStreamMeta`] (or
    /// [`AgentResponse::Error`]), then streams `[u32 BE len][len raw bytes]`
    /// frames (each `<= FILE_STREAM_CHUNK_BYTES`), terminated by a zero length
    /// (`0u32`) and then either [`AgentResponse::ReadFileStreamDone`] or, when
    /// the read failed or the file changed, [`AgentResponse::Error`]. A
    /// disconnect before that trailer is therefore never a clean EOF.
    ReadFileStream(ReadFileStreamRequest),

    /// Check if the agent is alive.
    Ping,

    /// Report guest network info (non-loopback IPv4 addresses).
    GuestInfo,

    /// Start an interactive shell session.
    ShellStart(ShellStartRequest),

    /// Send stdin data to the shell.
    ShellData(ShellDataRequest),

    /// Resize the shell terminal.
    ShellResize(ShellResizeRequest),

    /// Reconfigure the guest's primary network interface in place, without
    /// rebooting. Sent after a snapshot restore or fork gives the VM a new
    /// host-side identity (TAP/IP), so the live guest picks up the new address,
    /// gateway, and DNS.
    ReconfigureNetwork(ReconfigureNetworkRequest),

    /// Flush all dirty pages to disk and unmount the data volume, acknowledge
    /// with [`AgentResponse::ShuttingDown`], then apply `power`. Sent by the
    /// host as the first step of a stop, a destroy and the daemon's shutdown
    /// drain, so that writes to a named volume (`--volume`) are durable and
    /// the guest ends itself instead of being killed mid-write.
    Shutdown {
        /// What to do with guest power once the flush is done. Absent on the
        /// wire from hosts that predate the field, which means `Flush`.
        #[serde(default)]
        power: GuestPowerAction,
    },
}

/// What the guest does with its power state after a [`AgentRequest::Shutdown`]
/// has flushed and unmounted the data volume.
///
/// The host asks for the action its VMM exits on: Firecracker ends the VM
/// process when the guest reboots but only halts it on power-off, while QEMU
/// and Apple Virtualization end it on power-off. The agent answers with the
/// action it will actually take, which is `Flush` when it has no control over
/// guest power (an agent serving on a host-side Unix socket, or an embedder),
/// so the host knows whether to wait for the VM process to exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestPowerAction {
    /// Flush and unmount only; the host terminates the VM process itself.
    /// The wire default, so a `Shutdown` or `ShuttingDown` without the field
    /// means exactly what it meant before the field existed.
    #[default]
    Flush,
    /// Reboot after flushing. Exits the VM process on Firecracker.
    Reboot,
    /// Power off after flushing. Exits the VM process on QEMU and Apple
    /// Virtualization.
    PowerOff,
}

/// Kernel command-line key through which the host names the power action that
/// ends this guest's VM: `husker.exit=reboot` or `husker.exit=poweroff`. A
/// guest that must end its own boot reads it there, because no `Shutdown`
/// request carries the action on that path.
pub const GUEST_EXIT_CMDLINE_KEY: &str = "husker.exit";

impl GuestPowerAction {
    /// The kernel command-line argument naming this action, or `None` for
    /// `Flush`, which does not end the guest.
    pub fn exit_cmdline_arg(self) -> Option<String> {
        let value = match self {
            GuestPowerAction::Flush => return None,
            GuestPowerAction::Reboot => "reboot",
            GuestPowerAction::PowerOff => "poweroff",
        };
        Some(format!("{GUEST_EXIT_CMDLINE_KEY}={value}"))
    }

    /// The action the last `husker.exit=` argument in `cmdline` names, or
    /// `None` when there is none (a daemon that predates the key wrote the
    /// cmdline) or its value is unknown.
    pub fn named_in_exit_cmdline(cmdline: &str) -> Option<Self> {
        let prefix = format!("{GUEST_EXIT_CMDLINE_KEY}=");
        match cmdline
            .split_whitespace()
            .filter_map(|token| token.strip_prefix(prefix.as_str()))
            .next_back()?
        {
            "reboot" => Some(GuestPowerAction::Reboot),
            "poweroff" => Some(GuestPowerAction::PowerOff),
            _ => None,
        }
    }

    /// The action a `husker.exit=` argument in `cmdline` names
    /// ([`Self::named_in_exit_cmdline`]), or else `Reboot`, which ends a VM on
    /// Firecracker, the backend daemons that predate the key boot direct
    /// kernels on by default.
    pub fn from_exit_cmdline(cmdline: &str) -> Self {
        Self::named_in_exit_cmdline(cmdline).unwrap_or(GuestPowerAction::Reboot)
    }
}

/// Messages sent from the guest agent back to the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AgentResponse {
    Session(SessionInfo),
    Sessions {
        sessions: Vec<SessionInfo>,
    },
    SessionEvents(SessionEventsResponse),
    SessionRemoved,
    TunnelReady,
    GuestRestored,
    /// Result of a command execution.
    Exec(ExecResponse),

    /// A streamed command was spawned successfully.
    ExecStarted,
    /// The guest consumed a stdin chunk and can accept the next.
    ExecStdinReady,

    /// One binary-safe stdout chunk from a streamed command.
    ExecStdout(ExecStreamData),

    /// One binary-safe stderr chunk from a streamed command.
    ExecStderr(ExecStreamData),

    /// A streamed command exited and no more chunks will follow.
    ExecExit(ExecStreamExit),

    /// Contents of a file read from the guest.
    ReadFile(ReadFileResponse),

    /// Acknowledgement of a file write.
    WriteFile(WriteFileResponse),

    /// Ready to receive raw binary file chunks for [`AgentRequest::WriteFileStream`].
    WriteFileStreamReady,

    /// Metadata header sent before raw binary file chunks for [`AgentRequest::ReadFileStream`].
    ReadFileStreamMeta(ReadFileStreamMeta),

    /// Integrity trailer sent after the terminating zero-length chunk of
    /// [`AgentRequest::ReadFileStream`].
    ReadFileStreamDone {
        bytes_sent: u64,
    },

    /// Response to a ping.
    Pong,

    /// An error occurred processing the request.
    Error(ErrorResponse),

    /// Guest network information.
    GuestInfo(GuestInfoResponse),

    /// Shell session started successfully.
    ShellStarted,

    /// Output data from the shell.
    ShellData(ShellDataResponse),

    /// Shell process exited.
    ShellExit(ShellExitResponse),

    /// Acknowledgement that the guest network was reconfigured.
    ReconfigureNetwork(ReconfigureNetworkResponse),

    /// Acknowledgement that the guest has synced dirty pages and unmounted the
    /// data volume. `power` is the action the guest applies once the host
    /// closes this connection: `Flush` means the host must end the VM process
    /// itself, anything else means the host should wait for the process to
    /// exit on its own.
    ShuttingDown {
        /// Absent on the wire from agents that predate the field, which means
        /// `Flush`: such an agent never touches guest power.
        #[serde(default)]
        power: GuestPowerAction,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreGuestRequest {
    pub unix_time_secs: i64,
    pub unix_time_nanos: u32,
    pub require_vmgenid: bool,
    /// Name the restored guest takes as its hostname, so a fork does not keep
    /// its source's. Optional so a request from an older host stays valid; an
    /// older guest agent ignores the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    /// The program to run. An empty string means "use the imported OCI image's
    /// default" ([`OciRuntimeConfig::argv`] = Entrypoint + Cmd), like
    /// `docker run <image>` with no command; the agent errors if there is no
    /// OCI config or it declares no default.
    pub command: String,
    pub args: Vec<String>,
    pub working_dir: Option<String>,
    pub env: Vec<(String, String)>,
    /// Max seconds the command may run before the agent kills it and returns the
    /// partial output (with exit code 124). `None` uses the agent default.
    /// `#[serde(default)]` so an older agent tolerates the field and a newer one
    /// tolerates its absence.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Canonical in-guest path of the imported OCI runtime config. `import-oci`
/// writes [`OciRuntimeConfig`] here inside the rootfs; the guest agent reads it
/// to apply the image's environment and working directory when exec'ing.
pub const OCI_CONFIG_PATH: &str = "/etc/husker/oci-config.json";

/// Runtime configuration captured from an imported OCI/Docker image and written
/// into its rootfs at [`OCI_CONFIG_PATH`]. The guest agent applies it so that
/// commands run with the image's `PATH`/environment and working directory,
/// matching container semantics (a bare `python3` resolves, `$PWD` is the
/// image's `WorkingDir`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntimeConfig {
    /// `Env` entries as `KEY=VALUE` strings (e.g. `PATH=/usr/local/bin:...`).
    #[serde(default)]
    pub env: Vec<String>,
    /// `WorkingDir`, if the image set one.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// `Entrypoint` from the image (default command prefix).
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// `Cmd` from the image (default command / args).
    #[serde(default)]
    pub cmd: Vec<String>,
}

impl OciRuntimeConfig {
    /// The image's default argv: `Entrypoint` followed by `Cmd`. Used when an
    /// exec request carries no command (run the image's default, like
    /// `docker run <image>`). Empty when the image declares neither.
    pub fn argv(&self) -> Vec<String> {
        let mut argv = self.entrypoint.clone();
        argv.extend(self.cmd.iter().cloned());
        argv
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecStreamData {
    /// Base64-encoded bytes. Exec output is not required to be UTF-8.
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecStreamExit {
    pub exit_code: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileRequest {
    pub path: String,
    /// Byte offset to begin reading at. Lets the host pull a file larger than
    /// one response can carry as a sequence of ranged reads. `#[serde(default)]`
    /// so a sender built before this field existed still decodes. An agent
    /// older than [`MIN_PROTOCOL_VERSION_FOR_RANGED_READ`] has no code path for
    /// offsets and returns the file from the start whatever this says, which is
    /// why a chunking host must check the guest's reported version first rather
    /// than trust the offset to be honoured.
    #[serde(default)]
    pub offset: u64,
    /// Maximum bytes to return starting at `offset`. `None` means "as much as
    /// the agent's own ceiling allows", the behaviour from before ranged reads.
    #[serde(default)]
    pub len: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileResponse {
    /// Base64-encoded file contents. For a ranged request this carries only the
    /// requested slice, not the whole file.
    pub data: String,
    /// Bytes carried by this response, which for a ranged read is the slice
    /// rather than the file. Read [`ReadFileResponse::total_size`] for the file.
    pub size: u64,
    /// Size of the whole file on the guest, independent of how much of it this
    /// response carries. A chunking host needs it to know when it has read
    /// everything, and to notice a file rewritten underneath a transfer that
    /// takes several requests. `None` from an agent predating ranged reads,
    /// which is indistinguishable from a genuinely unknown size and so must
    /// never be defaulted to zero.
    #[serde(default)]
    pub total_size: Option<u64>,
    /// The file's modification time as nanoseconds since the Unix epoch, taken
    /// from the same `stat` as `total_size`. A chunking host compares it across
    /// requests to catch a file replaced mid-transfer whose new contents happen
    /// to be the same length, which comparing sizes alone cannot see. `None`
    /// when the agent predates the field or the filesystem reports no
    /// modification time: unknown, never "unchanged".
    #[serde(default)]
    pub modified_nanos: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteFileRequest {
    pub path: String,
    /// Base64-encoded file contents.
    pub data: String,
    pub mode: Option<u32>,
    /// Open the destination for append instead of truncating it. Used by the
    /// host to send a large file as a sequence of chunks: the first chunk
    /// truncates, later chunks append. `#[serde(default)]` so a sender built
    /// before this field existed still decodes, and an agent older than
    /// [`MIN_PROTOCOL_VERSION_FOR_APPEND`] always truncates regardless of what
    /// a sender puts here, since it has no code path for append at all.
    #[serde(default)]
    pub append: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteFileResponse {
    pub bytes_written: u64,
}

/// Request to stream a file to the guest as raw length-prefixed binary chunks (v9+).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteFileStreamRequest {
    pub path: String,
    pub mode: Option<u32>,
}

/// Request to stream a file from the guest as raw length-prefixed binary chunks (v9+).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileStreamRequest {
    pub path: String,
    #[serde(default)]
    pub offset: u64,
}

/// File metadata sent before raw binary chunks in [`AgentRequest::ReadFileStream`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileStreamMeta {
    pub total_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_nanos: Option<u64>,
}

/// Why the guest agent refused a request, when the refusal has a stable
/// classification. It travels beside the human-readable message so the host
/// can choose a status and an error kind without parsing prose. An agent
/// newer than the host may send a code this list does not name; it decodes
/// as [`AgentErrorCode::Unknown`] and the host treats the failure as
/// unclassified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentErrorCode {
    /// The session id is not a hyphenated hexadecimal UUID.
    InvalidSessionId,
    /// No session with that id exists on the guest.
    SessionNotFound,
    /// The limit on simultaneously running sessions is reached.
    TooManyRunningSessions,
    /// The limit on retained sessions is reached; finished sessions have to
    /// be removed before another can start or the list can be read.
    SessionRetentionLimit,
    /// The session is still running, so it cannot be removed yet.
    SessionRunning,
    /// A session with that id already exists.
    SessionIdExists,
    SessionReplayConflict,
    /// Nothing on the guest accepted the tunnel's loopback connection.
    TunnelConnectFailed,
    /// The request could not be decoded as one this agent implements: a type
    /// it does not know, or a shape its protocol version does not know.
    UnsupportedRequest,
    /// A code this host does not know.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub message: String,
    /// Stable classification of the refusal. Absent when the failure has no
    /// classification, and from agents built before codes existed, whose
    /// errors decode with `None` here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<AgentErrorCode>,
}

impl ErrorResponse {
    /// An unclassified failure, described only by its message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
        }
    }
}

/// Guest network information reported by the agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInfoResponse {
    /// Non-loopback IPv4 addresses, primary first.
    pub ipv4: Vec<String>,
    /// Wire-protocol version the guest agent implements. Absent (deserialized
    /// as 0) for agents built before protocol versioning; the host uses it to
    /// detect and warn about a daemon/guest mismatch on connect.
    #[serde(default)]
    pub protocol_version: u32,
}

/// New network identity to apply to a guest interface after restore/fork.
///
/// A forked VM shares its source's snapshot, so it boots with the source's MAC
/// and IP. husker puts every guest on one shared L2 bridge, and Firecracker's
/// snapshot `network_overrides` only rebinds the host TAP (not the guest MAC),
/// so the guest itself must take a fresh MAC and IP to avoid colliding with the
/// source on the bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconfigureNetworkRequest {
    /// Interface to reconfigure (e.g. `"eth0"`).
    pub interface: String,
    /// New IPv4 address (dotted quad, no prefix).
    pub ipv4: String,
    /// Prefix length for the address (e.g. `24`).
    pub prefix_len: u8,
    /// Default gateway IPv4 address.
    pub gateway: String,
    /// New link-layer (MAC) address. `None` leaves the current MAC unchanged
    /// (e.g. a plain restore that keeps the source's identity).
    #[serde(default)]
    pub mac: Option<String>,
    /// DNS servers to write to `/etc/resolv.conf`. Empty leaves it unchanged.
    pub dns: Vec<String>,
}

/// Result of applying a [`ReconfigureNetworkRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconfigureNetworkResponse {
    /// The interface that was reconfigured.
    pub interface: String,
    /// The IPv4 address now assigned to it.
    pub ipv4: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellStartRequest {
    /// Shell command to run (default: /bin/sh if None).
    pub command: Option<String>,
    pub env: Vec<(String, String)>,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellDataRequest {
    /// Base64-encoded stdin data.
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellResizeRequest {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellDataResponse {
    /// Base64-encoded stdout/stderr data.
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellExitResponse {
    pub exit_code: i32,
}

/// Encode a message as a length-prefixed JSON frame.
///
/// Wire format: 4-byte big-endian length prefix followed by JSON bytes.
pub fn encode_message<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut buf, msg)?;
    let payload_len = buf.len() - 4;
    if payload_len > MAX_MESSAGE_SIZE {
        return Err(ProtocolError::MessageTooLarge { size: payload_len });
    }
    buf[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(buf)
}

/// Decode a length-prefixed JSON frame from a byte buffer.
///
/// Returns the decoded message and the number of bytes consumed,
/// or `None` if the buffer doesn't contain a complete frame.
pub fn decode_message<T: for<'de> Deserialize<'de>>(
    buf: &[u8],
) -> Result<Option<(T, usize)>, ProtocolError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_MESSAGE_SIZE {
        return Err(ProtocolError::MessageTooLarge { size: len });
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let msg = serde_json::from_slice(&buf[4..4 + len])?;
    Ok(Some((msg, 4 + len)))
}

/// Maximum allowed message size (16 MiB) to prevent unbounded allocations.
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Default vsock port the guest agent listens on.
pub const AGENT_VSOCK_PORT: u32 = 52;

/// Text the guest agent writes to the serial console when it was started as
/// PID 1 without the `husker.init=1` kernel marker, just before it ends the
/// guest. The host matches it in the console tail of the failed boot to
/// explain the failure.
pub const UNPREPARED_INIT_CONSOLE_MARKER: &str =
    "husker-agent started as PID 1 without husker.init=1";

/// Wire-protocol version implemented by this build of the agent and host.
///
/// Bump this whenever the framed message contract changes in a way that a peer
/// must be aware of. The agent reports it via [`GuestInfoResponse`], and the
/// host warns when a connected guest reports a different (non-zero) version.
///
/// v6 added [`GuestPowerAction`] to `Shutdown` and `ShuttingDown`. A v5 agent
/// ignores the requested action and answers without one, which decodes as
/// `Flush`, so a host needs no version check to stay correct against it.
/// v9 added raw binary streaming file transfer (`WriteFileStream` and
/// `ReadFileStream`), eliminating per-chunk base64/JSON encoding and
/// per-chunk vsock round-trips.
pub const PROTOCOL_VERSION: u32 = 9;
/// Minimum protocol version supporting [`AgentRequest::WriteFileStream`] and
/// [`AgentRequest::ReadFileStream`].
pub const MIN_PROTOCOL_VERSION_FOR_FILE_STREAM: u32 = 9;
/// Maximum payload bytes per raw binary chunk in file streaming (256 KiB).
pub const FILE_STREAM_CHUNK_BYTES: usize = 256 * 1024;
pub const MIN_PROTOCOL_VERSION_FOR_EXEC_STDIN: u32 = 8;
pub const EXEC_STDIN_CHUNK_BYTES: usize = 16 * 1024;
/// Per-stream limit for buffered command output.
pub const MAX_EXEC_STREAM_BYTES: usize = 4 * 1024 * 1024;
/// Durable specification-checked replay uses a distinct request variant.
pub const MIN_PROTOCOL_VERSION_FOR_SESSION_REPLAY: u32 = 7;

/// Detached sessions and loopback TCP tunnels were added together in v5.
pub const MIN_PROTOCOL_VERSION_FOR_SESSIONS: u32 = 5;
/// Guest wall-clock reconciliation and kernel clone notification checks.
pub const MIN_PROTOCOL_VERSION_FOR_RESTORE: u32 = 5;

/// Minimum [`PROTOCOL_VERSION`] an agent must report for `WriteFileRequest.append`
/// to be honoured. An agent older than this always truncates on every write, so
/// a chunked transfer against it would silently keep only the final chunk. Hosts
/// that chunk a large file must check the connected guest's reported version
/// against this constant before sending any append-mode chunk, and fail loudly
/// rather than let a legacy agent produce a corrupt file that reports success.
pub const MIN_PROTOCOL_VERSION_FOR_APPEND: u32 = 2;

/// Minimum [`PROTOCOL_VERSION`] an agent must report for `ReadFileRequest`'s
/// `offset`/`len` to be honoured. An older agent ignores both and returns the
/// file from the start, so a host that chunked a read against it would
/// reassemble the first chunk repeated N times: a file of exactly the right
/// length and entirely wrong contents, reported as a success. Hosts that chunk
/// a read must check the guest's reported version against this constant and
/// fail loudly instead.
pub const MIN_PROTOCOL_VERSION_FOR_RANGED_READ: u32 = 3;

/// Minimum protocol version supporting [`AgentRequest::ExecStream`]. Hosts
/// must fall back to buffered [`AgentRequest::Exec`] for older guest images.
pub const MIN_PROTOCOL_VERSION_FOR_EXEC_STREAM: u32 = 4;

/// Default wall-clock deadline for receiving a single framed payload once
/// the length prefix has been read. Callers who need a different bound can
/// use [`read_message_with_timeout`]. Operators can override the default
/// via the `HUSKER_PROTO_READ_TIMEOUT_SECS` environment variable.
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 30;

/// Upper bound on a single chunk read while receiving a payload (64 KiB).
/// Growing the buffer one chunk at a time keeps per-connection memory
/// proportional to bytes actually received rather than to the length the peer
/// declared. Written as a literal so mutating an arithmetic operator cannot
/// silently drive it to zero (which would spin the chunked read loop).
const PAYLOAD_READ_CHUNK: usize = 65_536;

/// Resolve the payload read timeout, honouring `HUSKER_PROTO_READ_TIMEOUT_SECS`.
pub fn default_read_timeout() -> Duration {
    let secs = std::env::var("HUSKER_PROTO_READ_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_READ_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Read a single length-prefixed JSON message from an async stream.
///
/// Returns `None` on clean EOF (stream closed with no partial data).
/// Returns an error on truncated messages or protocol violations.
///
/// Applies the default payload read timeout (see [`default_read_timeout`])
/// once the length prefix has been received. No timeout applies while
/// waiting for the next message to begin.
pub async fn read_message<T, S>(stream: &mut S) -> Result<Option<T>, ProtocolError>
where
    T: for<'de> Deserialize<'de>,
    S: tokio::io::AsyncRead + Unpin,
{
    read_message_with_timeout(stream, default_read_timeout()).await
}

/// Variant of [`read_message`] that takes an explicit payload read timeout.
pub async fn read_message_with_timeout<T, S>(
    stream: &mut S,
    payload_timeout: Duration,
) -> Result<Option<T>, ProtocolError>
where
    T: for<'de> Deserialize<'de>,
    S: tokio::io::AsyncRead + Unpin,
{
    // Length prefix: no timeout. An idle connection waiting for the next
    // request is legitimate; bounding that belongs at the connection layer.
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_MESSAGE_SIZE {
        return Err(ProtocolError::MessageTooLarge { size: len });
    }

    // Payload: bounded deadline + chunked allocation. Growing the buffer as
    // bytes arrive means a peer cannot force MAX_MESSAGE_SIZE of RAM to be
    // reserved up front by claiming a large length it never delivers.
    let payload = match tokio::time::timeout(payload_timeout, read_exact_chunked(stream, len)).await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            return Err(ProtocolError::ReadTimeout {
                declared: len,
                timeout_secs: payload_timeout.as_secs(),
            });
        }
    };

    let msg = serde_json::from_slice(&payload)?;
    Ok(Some(msg))
}

/// Read exactly `len` bytes from `stream`, growing the buffer one
/// [`PAYLOAD_READ_CHUNK`]-sized piece at a time so a peer cannot force a large
/// up-front allocation by declaring a length it never delivers.
async fn read_exact_chunked<S>(stream: &mut S, len: usize) -> std::io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut payload: Vec<u8> = Vec::with_capacity(len.min(PAYLOAD_READ_CHUNK));
    let mut remaining = len;
    while remaining > 0 {
        let this_chunk = remaining.min(PAYLOAD_READ_CHUNK);
        payload.reserve(this_chunk);
        let target = payload.len() + this_chunk;
        while payload.len() < target {
            let need = (target - payload.len()) as u64;
            let n = stream.take(need).read_buf(&mut payload).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof",
                ));
            }
        }
        remaining -= this_chunk;
    }
    Ok(payload)
}

/// Cancellation-safe incremental reader for length-prefixed JSON frames.
///
/// Unlike [`read_message`], which keeps partial frame state on its future's
/// stack and desynchronizes the byte stream if cancelled inside `tokio::select!`,
/// `FrameReader` preserves partial header and payload bytes across dropped
/// futures so concurrent `select!` loops remain frame-aligned.
#[derive(Debug, Default)]
pub struct FrameReader {
    len_buf: [u8; 4],
    len_read: usize,
    /// `(declared_len, payload_deadline)` once the 4-byte length prefix is read.
    in_flight: Option<(usize, tokio::time::Instant)>,
    payload: Vec<u8>,
}

impl FrameReader {
    /// Create a new frame reader with empty internal state.
    pub fn new() -> Self {
        Self::default()
    }

    fn reset(&mut self) {
        self.len_read = 0;
        self.in_flight = None;
        self.payload.clear();
    }

    /// Read the next length-prefixed JSON message using [`default_read_timeout`].
    pub async fn read_message<T, S>(&mut self, stream: &mut S) -> Result<Option<T>, ProtocolError>
    where
        T: for<'de> Deserialize<'de>,
        S: tokio::io::AsyncRead + Unpin,
    {
        self.read_message_with_timeout(stream, default_read_timeout())
            .await
    }

    /// Cancellation-safe variant of [`read_message_with_timeout`].
    pub async fn read_message_with_timeout<T, S>(
        &mut self,
        stream: &mut S,
        payload_timeout: Duration,
    ) -> Result<Option<T>, ProtocolError>
    where
        T: for<'de> Deserialize<'de>,
        S: tokio::io::AsyncRead + Unpin,
    {
        while self.in_flight.is_none() {
            let n = stream.read(&mut self.len_buf[self.len_read..]).await?;
            if n == 0 {
                if self.len_read == 0 {
                    return Ok(None);
                }
                self.reset();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated length prefix",
                )
                .into());
            }
            self.len_read += n;
            if self.len_read == 4 {
                let len = u32::from_be_bytes(self.len_buf) as usize;
                if len > MAX_MESSAGE_SIZE {
                    self.reset();
                    return Err(ProtocolError::MessageTooLarge { size: len });
                }
                self.in_flight = Some((len, tokio::time::Instant::now() + payload_timeout));
                self.payload.clear();
            }
        }

        let (len, deadline) = self.in_flight.expect("in_flight set above");
        let read_result = tokio::time::timeout_at(deadline, async {
            while self.payload.len() < len {
                let remaining = len - self.payload.len();
                let this_chunk = remaining.min(PAYLOAD_READ_CHUNK);
                self.payload.reserve(this_chunk);
                let n = stream
                    .take(this_chunk as u64)
                    .read_buf(&mut self.payload)
                    .await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated frame payload",
                    ));
                }
            }
            Ok(())
        })
        .await;

        match read_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                self.reset();
                return Err(e.into());
            }
            Err(_) => {
                self.reset();
                return Err(ProtocolError::ReadTimeout {
                    declared: len,
                    timeout_secs: payload_timeout.as_secs(),
                });
            }
        }

        let parsed = serde_json::from_slice(&self.payload);
        self.reset();
        Ok(Some(parsed?))
    }
}

/// Write a single length-prefixed JSON message to an async stream.
pub async fn write_message<T, S>(stream: &mut S, msg: &T) -> Result<(), ProtocolError>
where
    T: Serialize,
    S: tokio::io::AsyncWrite + Unpin,
{
    let frame = encode_message(msg)?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("message too large: {size} bytes (max {MAX_MESSAGE_SIZE})")]
    MessageTooLarge { size: usize },
    #[error("payload read timed out after {timeout_secs}s (declared {declared} bytes)")]
    ReadTimeout { declared: usize, timeout_secs: u64 },
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

// --- Base64 encoding/decoding ---
// Both the guest agent and host-side client need base64 for file transfer.

pub fn base64_encode(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|e| format!("invalid base64: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reconfigure_network_round_trip() {
        let req = AgentRequest::ReconfigureNetwork(ReconfigureNetworkRequest {
            interface: "eth0".into(),
            ipv4: "192.0.2.10".into(),
            prefix_len: 24,
            gateway: "192.0.2.1".into(),
            mac: Some("AA:FC:00:00:00:09".into()),
            dns: vec!["192.0.2.1".into(), "1.1.1.1".into()],
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, consumed): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        match decoded {
            AgentRequest::ReconfigureNetwork(r) => {
                assert_eq!(r.interface, "eth0");
                assert_eq!(r.ipv4, "192.0.2.10");
                assert_eq!(r.prefix_len, 24);
                assert_eq!(r.gateway, "192.0.2.1");
                assert_eq!(r.mac.as_deref(), Some("AA:FC:00:00:00:09"));
                assert_eq!(r.dns, vec!["192.0.2.1".to_string(), "1.1.1.1".to_string()]);
            }
            other => panic!("expected ReconfigureNetwork, got {other:?}"),
        }

        let resp = AgentResponse::ReconfigureNetwork(ReconfigureNetworkResponse {
            interface: "eth0".into(),
            ipv4: "192.0.2.10".into(),
        });
        let encoded = encode_message(&resp).unwrap();
        let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
        assert!(matches!(decoded, AgentResponse::ReconfigureNetwork(_)));
    }

    #[test]
    fn file_stream_messages_round_trip() {
        let write_req = AgentRequest::WriteFileStream(WriteFileStreamRequest {
            path: "/tmp/blob.bin".into(),
            mode: Some(0o640),
        });
        let encoded = encode_message(&write_req).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentRequest::WriteFileStream(r) => {
                assert_eq!(r.path, "/tmp/blob.bin");
                assert_eq!(r.mode, Some(0o640));
            }
            other => panic!("expected WriteFileStream, got {other:?}"),
        }

        let read_req = AgentRequest::ReadFileStream(ReadFileStreamRequest {
            path: "/tmp/blob.bin".into(),
            offset: 1024,
        });
        let encoded = encode_message(&read_req).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentRequest::ReadFileStream(r) => {
                assert_eq!(r.path, "/tmp/blob.bin");
                assert_eq!(r.offset, 1024);
            }
            other => panic!("expected ReadFileStream, got {other:?}"),
        }

        for resp in [
            AgentResponse::WriteFileStreamReady,
            AgentResponse::ReadFileStreamMeta(ReadFileStreamMeta {
                total_size: 8192,
                modified_nanos: Some(123_456),
            }),
            AgentResponse::ReadFileStreamDone { bytes_sent: 8192 },
        ] {
            let encoded = encode_message(&resp).unwrap();
            let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
            match (resp, decoded) {
                (AgentResponse::WriteFileStreamReady, AgentResponse::WriteFileStreamReady) => {}
                (AgentResponse::ReadFileStreamMeta(a), AgentResponse::ReadFileStreamMeta(b)) => {
                    assert_eq!(a.total_size, b.total_size);
                    assert_eq!(a.modified_nanos, b.modified_nanos);
                }
                (
                    AgentResponse::ReadFileStreamDone { bytes_sent: a },
                    AgentResponse::ReadFileStreamDone { bytes_sent: b },
                ) => assert_eq!(a, b),
                _ => panic!("mismatched response round trip"),
            }
        }
    }

    #[test]
    fn guest_info_round_trip() {
        let req = AgentRequest::GuestInfo;
        let bytes = serde_json::to_vec(&req).unwrap();
        let back: AgentRequest = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(back, AgentRequest::GuestInfo));

        let resp = AgentResponse::GuestInfo(GuestInfoResponse {
            ipv4: vec!["192.0.2.7".into()],
            protocol_version: PROTOCOL_VERSION,
        });
        let bytes = serde_json::to_vec(&resp).unwrap();
        let back: AgentResponse = serde_json::from_slice(&bytes).unwrap();
        match back {
            AgentResponse::GuestInfo(g) => {
                assert_eq!(g.ipv4, vec!["192.0.2.7".to_string()]);
                assert_eq!(g.protocol_version, PROTOCOL_VERSION);
            }
            other => panic!("expected GuestInfo, got {other:?}"),
        }
    }

    #[test]
    fn guest_info_protocol_version_defaults_to_zero_for_legacy_agents() {
        // An agent built before protocol versioning omits the field entirely;
        // the host must still decode the response, seeing version 0.
        let legacy = r#"{"type":"GuestInfo","ipv4":["192.0.2.7"]}"#;
        let back: AgentResponse = serde_json::from_str(legacy).unwrap();
        match back {
            AgentResponse::GuestInfo(g) => {
                assert_eq!(g.ipv4, vec!["192.0.2.7".to_string()]);
                assert_eq!(g.protocol_version, 0, "legacy agent reports version 0");
            }
            other => panic!("expected GuestInfo, got {other:?}"),
        }
        assert_eq!(PROTOCOL_VERSION, 9);
        assert_eq!(MIN_PROTOCOL_VERSION_FOR_FILE_STREAM, 9);
        assert_eq!(FILE_STREAM_CHUNK_BYTES, 262_144);
        assert_eq!(MIN_PROTOCOL_VERSION_FOR_EXEC_STDIN, 8);
        assert_eq!(MIN_PROTOCOL_VERSION_FOR_EXEC_STREAM, 4);
    }

    #[test]
    fn exec_stdin_chunk_is_16_kib() {
        assert_eq!(EXEC_STDIN_CHUNK_BYTES, 16_384);
    }

    #[test]
    fn exec_output_capture_limit_is_4_mib_per_stream() {
        assert_eq!(MAX_EXEC_STREAM_BYTES, 4_194_304);
    }

    #[test]
    fn error_codes_round_trip_and_tolerate_both_directions_of_skew() {
        let coded = AgentResponse::Error(ErrorResponse {
            message: "session not found".into(),
            code: Some(AgentErrorCode::SessionNotFound),
        });
        let value = serde_json::to_value(&coded).unwrap();
        assert_eq!(value["code"], "session_not_found");
        match serde_json::from_value::<AgentResponse>(value).unwrap() {
            AgentResponse::Error(back) => {
                assert_eq!(back.message, "session not found");
                assert_eq!(back.code, Some(AgentErrorCode::SessionNotFound));
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // An unclassified failure omits the field, so an older host that
        // only knows `message` decodes it unchanged.
        let plain = serde_json::to_value(AgentResponse::Error(ErrorResponse::new("boom"))).unwrap();
        assert_eq!(plain.get("code"), None, "{plain}");
        assert_eq!(plain["message"], "boom");

        // An agent older than codes sends only the message.
        let legacy = r#"{"type":"Error","message":"session not found"}"#;
        match serde_json::from_str::<AgentResponse>(legacy).unwrap() {
            AgentResponse::Error(back) => assert_eq!(back.code, None),
            other => panic!("expected Error, got {other:?}"),
        }

        // An agent newer than this host sends a code it does not know.
        let future = r#"{"type":"Error","message":"x","code":"not_in_this_build"}"#;
        match serde_json::from_str::<AgentResponse>(future).unwrap() {
            AgentResponse::Error(back) => assert_eq!(back.code, Some(AgentErrorCode::Unknown)),
            other => panic!("expected Error, got {other:?}"),
        }

        // The wire name of a request the agent cannot decode is what a host
        // branches on to tell "refresh the image" from a guest-side failure.
        let unsupported = serde_json::to_value(AgentErrorCode::UnsupportedRequest).unwrap();
        assert_eq!(unsupported, "unsupported_request");
    }

    #[test]
    fn restore_messages_preserve_clock_and_clone_requirements() {
        let request = AgentRequest::RestoreGuest(RestoreGuestRequest {
            unix_time_secs: 1_800_000_000,
            unix_time_nanos: 123_456_789,
            require_vmgenid: true,
            hostname: Some("clone-1".into()),
        });
        let bytes = serde_json::to_vec(&request).unwrap();
        let AgentRequest::RestoreGuest(decoded) = serde_json::from_slice(&bytes).unwrap() else {
            panic!("wrong restore request");
        };
        assert_eq!(decoded.unix_time_secs, 1_800_000_000);
        assert_eq!(decoded.unix_time_nanos, 123_456_789);
        assert!(decoded.require_vmgenid);
        assert_eq!(decoded.hostname.as_deref(), Some("clone-1"));
        // A request written before the field existed still decodes.
        let legacy: RestoreGuestRequest = serde_json::from_str(
            r#"{"unix_time_secs":1,"unix_time_nanos":2,"require_vmgenid":false}"#,
        )
        .unwrap();
        assert_eq!(legacy.hostname, None);
        assert_eq!(MIN_PROTOCOL_VERSION_FOR_RESTORE, 5);
        assert!(matches!(
            serde_json::from_slice::<AgentResponse>(
                &serde_json::to_vec(&AgentResponse::GuestRestored).unwrap()
            )
            .unwrap(),
            AgentResponse::GuestRestored
        ));
    }

    #[test]
    fn streamed_exec_messages_round_trip_binary_data_and_exit() {
        let req = AgentRequest::ExecStream(ExecRequest {
            command: "build".into(),
            args: vec!["--verbose".into()],
            working_dir: Some("/work".into()),
            env: vec![("HOME".into(), "/root".into())],
            timeout_secs: Some(60),
        });
        let bytes = serde_json::to_vec(&req).unwrap();
        assert!(matches!(
            serde_json::from_slice::<AgentRequest>(&bytes).unwrap(),
            AgentRequest::ExecStream(_)
        ));

        let bytes = serde_json::to_vec(&AgentResponse::ExecStdout(ExecStreamData {
            data: base64_encode(&[0, 0xff, b'\n']),
        }))
        .unwrap();
        match serde_json::from_slice::<AgentResponse>(&bytes).unwrap() {
            AgentResponse::ExecStdout(chunk) => {
                assert_eq!(base64_decode(&chunk.data).unwrap(), [0, 0xff, b'\n']);
            }
            other => panic!("expected stdout chunk, got {other:?}"),
        }

        let exit = AgentResponse::ExecExit(ExecStreamExit { exit_code: 42 });
        let bytes = serde_json::to_vec(&exit).unwrap();
        assert!(matches!(
            serde_json::from_slice::<AgentResponse>(&bytes).unwrap(),
            AgentResponse::ExecExit(ExecStreamExit { exit_code: 42 })
        ));
    }

    #[test]
    fn read_file_request_range_defaults_to_whole_file_for_legacy_senders() {
        // A sender built before ranged reads omits both fields; the agent must
        // still decode the request and read the file from the start, which is
        // the only behaviour that existed before offsets were added.
        let legacy = r#"{"type":"ReadFile","path":"/tmp/f"}"#;
        let back: AgentRequest = serde_json::from_str(legacy).unwrap();
        match back {
            AgentRequest::ReadFile(r) => {
                assert_eq!(r.path, "/tmp/f");
                assert_eq!(r.offset, 0, "legacy sender must decode as offset 0");
                assert_eq!(r.len, None, "legacy sender must decode as read-to-ceiling");
            }
            other => panic!("expected ReadFile, got {other:?}"),
        }
    }

    #[test]
    fn read_file_response_total_size_is_none_from_a_legacy_agent() {
        // An agent predating ranged reads omits total_size. It must decode as
        // None rather than 0: a host cannot tell "size unknown" from "the file
        // is empty" if the absent value is coerced into a real one, and it
        // would then treat a zero-length answer as a complete transfer.
        let legacy = r#"{"type":"ReadFile","data":"aGk=","size":2}"#;
        let back: AgentResponse = serde_json::from_str(legacy).unwrap();
        match back {
            AgentResponse::ReadFile(r) => {
                assert_eq!(r.size, 2);
                assert_eq!(r.total_size, None, "absent total_size must stay unknown");
            }
            other => panic!("expected ReadFile, got {other:?}"),
        }
    }

    #[test]
    fn write_file_request_append_defaults_to_false_for_legacy_senders() {
        // A sender built before `append` existed omits the field entirely; the
        // agent must still decode the request, and treat it as a truncating
        // write (the only behaviour that existed before append was added).
        let legacy = r#"{"type":"WriteFile","path":"/tmp/f","data":"aGk=","mode":null}"#;
        let back: AgentRequest = serde_json::from_str(legacy).unwrap();
        match back {
            AgentRequest::WriteFile(w) => {
                assert_eq!(w.path, "/tmp/f");
                assert!(!w.append, "legacy sender must decode as append = false");
            }
            other => panic!("expected WriteFile, got {other:?}"),
        }
    }

    #[test]
    fn write_file_request_append_round_trips_true() {
        let req = AgentRequest::WriteFile(WriteFileRequest {
            path: "/tmp/f".into(),
            data: base64_encode(b"chunk"),
            mode: None,
            append: true,
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentRequest::WriteFile(w) => assert!(w.append),
            other => panic!("expected WriteFile, got {other:?}"),
        }
    }

    #[test]
    fn oci_runtime_config_round_trips_and_defaults() {
        let cfg = OciRuntimeConfig {
            env: vec![
                "PATH=/usr/local/bin:/usr/bin".into(),
                "PYTHON_VERSION=3.12".into(),
            ],
            working_dir: Some("/app".into()),
            entrypoint: vec!["python3".into()],
            cmd: vec!["app.py".into()],
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let back: OciRuntimeConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);

        // Missing fields default (forward/backward compatibility of the file).
        let minimal: OciRuntimeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal, OciRuntimeConfig::default());
        assert!(minimal.env.is_empty());
        assert!(minimal.working_dir.is_none());
    }

    #[test]
    fn roundtrip_exec_request() {
        let req = AgentRequest::Exec(ExecRequest {
            command: "ls".into(),
            args: vec!["-la".into()],
            working_dir: Some("/tmp".into()),
            env: vec![("FOO".into(), "bar".into())],
            timeout_secs: None,
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, consumed): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        match decoded {
            AgentRequest::Exec(e) => {
                assert_eq!(e.command, "ls");
                assert_eq!(e.args, vec!["-la"]);
            }
            _ => panic!("expected Exec"),
        }
    }

    #[test]
    fn roundtrip_ping_pong() {
        let ping = AgentRequest::Ping;
        let encoded = encode_message(&ping).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        assert!(matches!(decoded, AgentRequest::Ping));

        let pong = AgentResponse::Pong;
        let encoded = encode_message(&pong).unwrap();
        let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
        assert!(matches!(decoded, AgentResponse::Pong));
    }

    #[test]
    fn roundtrip_shutdown() {
        let req = AgentRequest::Shutdown {
            power: GuestPowerAction::Reboot,
        };
        let encoded = encode_message(&req).unwrap();
        let (decoded, consumed): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        assert!(matches!(
            decoded,
            AgentRequest::Shutdown {
                power: GuestPowerAction::Reboot
            }
        ));

        let resp = AgentResponse::ShuttingDown {
            power: GuestPowerAction::PowerOff,
        };
        let encoded = encode_message(&resp).unwrap();
        let (decoded, consumed): (AgentResponse, usize) =
            decode_message(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        assert!(matches!(
            decoded,
            AgentResponse::ShuttingDown {
                power: GuestPowerAction::PowerOff
            }
        ));
    }

    #[test]
    fn shutdown_power_action_wire_names_are_stable() {
        // The names are the contract with agents built from other versions,
        // so pin them rather than whatever the derive currently emits.
        let cases = [
            (
                GuestPowerAction::Flush,
                r#"{"type":"Shutdown","power":"flush"}"#,
            ),
            (
                GuestPowerAction::Reboot,
                r#"{"type":"Shutdown","power":"reboot"}"#,
            ),
            (
                GuestPowerAction::PowerOff,
                r#"{"type":"Shutdown","power":"power_off"}"#,
            ),
        ];
        for (power, wire) in cases {
            assert_eq!(
                serde_json::to_string(&AgentRequest::Shutdown { power }).unwrap(),
                wire
            );
        }
        assert_eq!(
            serde_json::to_string(&AgentResponse::ShuttingDown {
                power: GuestPowerAction::PowerOff
            })
            .unwrap(),
            r#"{"type":"ShuttingDown","power":"power_off"}"#
        );
    }

    #[test]
    fn shutdown_without_a_power_action_means_flush_on_both_sides() {
        // A v5 host sends the bare variant and a v5 agent answers with the
        // bare variant; both must keep their pre-v6 meaning. A v5 agent also
        // ignores the field a v6 host sends, which the default on the
        // response side turns into "the host ends the process itself".
        let request: AgentRequest = serde_json::from_str(r#"{"type":"Shutdown"}"#).unwrap();
        assert!(matches!(
            request,
            AgentRequest::Shutdown {
                power: GuestPowerAction::Flush
            }
        ));
        let response: AgentResponse = serde_json::from_str(r#"{"type":"ShuttingDown"}"#).unwrap();
        assert!(matches!(
            response,
            AgentResponse::ShuttingDown {
                power: GuestPowerAction::Flush
            }
        ));
        assert_eq!(GuestPowerAction::default(), GuestPowerAction::Flush);
    }

    #[test]
    fn guest_exit_action_round_trips_through_the_kernel_cmdline() {
        for action in [GuestPowerAction::Reboot, GuestPowerAction::PowerOff] {
            let arg = action.exit_cmdline_arg().unwrap();
            let cmdline = format!("console=ttyS0 reboot=k panic=1 {arg} root=/dev/vda rw");
            assert_eq!(GuestPowerAction::from_exit_cmdline(&cmdline), action);
        }
        assert_eq!(
            GuestPowerAction::PowerOff.exit_cmdline_arg().as_deref(),
            Some("husker.exit=poweroff")
        );
        assert_eq!(GuestPowerAction::Flush.exit_cmdline_arg(), None);
    }

    #[test]
    fn guest_exit_action_defaults_to_reboot() {
        for cmdline in [
            "",
            "console=ttyS0 reboot=k panic=1",
            "husker.exit=halt",
            "husker.exit=",
            "xhusker.exit=poweroff",
        ] {
            assert_eq!(
                GuestPowerAction::from_exit_cmdline(cmdline),
                GuestPowerAction::Reboot,
                "{cmdline:?}"
            );
            assert_eq!(
                GuestPowerAction::named_in_exit_cmdline(cmdline),
                None,
                "{cmdline:?} names no action"
            );
        }
        assert_eq!(
            GuestPowerAction::named_in_exit_cmdline("console=ttyS0 husker.exit=reboot"),
            Some(GuestPowerAction::Reboot)
        );
        assert_eq!(
            GuestPowerAction::from_exit_cmdline("husker.exit=reboot husker.exit=poweroff"),
            GuestPowerAction::PowerOff
        );
    }

    #[test]
    fn incomplete_buffer_returns_none() {
        let req = AgentRequest::Ping;
        let encoded = encode_message(&req).unwrap();
        // Truncate the buffer
        let partial = &encoded[..encoded.len() - 1];
        let result: Result<Option<(AgentRequest, usize)>, _> = decode_message(partial);
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn empty_buffer_returns_none() {
        let result: Result<Option<(AgentRequest, usize)>, _> = decode_message(&[]);
        assert!(result.unwrap().is_none());
    }

    #[tokio::test]
    async fn read_message_times_out_on_slow_payload() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        // Advertise 1000 payload bytes but never send any of them. The length
        // prefix is accepted; the payload read must hit the deadline.
        tokio::spawn(async move {
            writer.write_all(&1000u32.to_be_bytes()).await.unwrap();
            // Hold the stream open well past the reader's deadline.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let err =
            read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(150))
                .await
                .expect_err("slow payload must time out");

        match err {
            ProtocolError::ReadTimeout {
                declared,
                timeout_secs: _,
            } => {
                assert_eq!(declared, 1000);
            }
            other => panic!("expected ReadTimeout, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_message_reads_chunked_payload() {
        // A payload larger than PAYLOAD_READ_CHUNK exercises the growth loop.
        let msg = AgentRequest::Exec(ExecRequest {
            command: "x".repeat(200_000),
            args: vec![],
            working_dir: None,
            env: vec![],
            timeout_secs: None,
        });
        let bytes = encode_message(&msg).unwrap();

        let (mut writer, mut reader) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            writer.write_all(&bytes).await.unwrap();
        });

        let got: AgentRequest = read_message_with_timeout(&mut reader, Duration::from_secs(5))
            .await
            .unwrap()
            .unwrap();

        match got {
            AgentRequest::Exec(exec) => assert_eq!(exec.command.len(), 200_000),
            _ => panic!("expected Exec"),
        }
    }

    #[test]
    fn oversized_message_rejected() {
        let mut buf = vec![0u8; 8];
        let bogus_len = (MAX_MESSAGE_SIZE as u32 + 1).to_be_bytes();
        buf[..4].copy_from_slice(&bogus_len);
        let result: Result<Option<(AgentRequest, usize)>, _> = decode_message(&buf);
        assert!(matches!(result, Err(ProtocolError::MessageTooLarge { .. })));
    }

    #[test]
    fn base64_roundtrip_empty() {
        let data = b"";
        let encoded = base64_encode(data);
        assert_eq!(encoded, "");
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64_roundtrip_one_byte() {
        let data = b"A";
        let encoded = base64_encode(data);
        assert_eq!(encoded, "QQ==");
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64_roundtrip_two_bytes() {
        let data = b"AB";
        let encoded = base64_encode(data);
        assert_eq!(encoded, "QUI=");
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64_roundtrip_three_bytes() {
        let data = b"ABC";
        let encoded = base64_encode(data);
        assert_eq!(encoded, "QUJD");
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64_roundtrip_hello_world() {
        let data = b"Hello, World!";
        let encoded = base64_encode(data);
        assert_eq!(encoded, "SGVsbG8sIFdvcmxkIQ==");
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64_roundtrip_binary_data() {
        let data: Vec<u8> = (0..=255).collect();
        let encoded = base64_encode(&data);
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64_decode_invalid_length() {
        assert!(base64_decode("QQ=").is_err());
    }

    #[test]
    fn base64_decode_invalid_char() {
        assert!(base64_decode("QQ!=").is_err());
    }

    #[test]
    fn roundtrip_shell_start() {
        let req = AgentRequest::ShellStart(ShellStartRequest {
            command: Some("/bin/bash".into()),
            env: vec![("TERM".into(), "xterm-256color".into())],
            cols: 80,
            rows: 24,
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, consumed): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        match decoded {
            AgentRequest::ShellStart(s) => {
                assert_eq!(s.command.as_deref(), Some("/bin/bash"));
                assert_eq!(s.cols, 80);
                assert_eq!(s.rows, 24);
                assert_eq!(s.env, vec![("TERM".into(), "xterm-256color".into())]);
            }
            _ => panic!("expected ShellStart"),
        }
    }

    #[test]
    fn roundtrip_shell_start_default_command() {
        let req = AgentRequest::ShellStart(ShellStartRequest {
            command: None,
            env: vec![],
            cols: 120,
            rows: 40,
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentRequest::ShellStart(s) => {
                assert!(s.command.is_none());
                assert_eq!(s.cols, 120);
                assert_eq!(s.rows, 40);
            }
            _ => panic!("expected ShellStart"),
        }
    }

    #[test]
    fn roundtrip_shell_data_request() {
        let req = AgentRequest::ShellData(ShellDataRequest {
            data: base64_encode(b"ls -la\n"),
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentRequest::ShellData(s) => {
                let bytes = base64_decode(&s.data).unwrap();
                assert_eq!(bytes, b"ls -la\n");
            }
            _ => panic!("expected ShellData"),
        }
    }

    #[test]
    fn roundtrip_shell_resize() {
        let req = AgentRequest::ShellResize(ShellResizeRequest {
            cols: 200,
            rows: 50,
        });
        let encoded = encode_message(&req).unwrap();
        let (decoded, _): (AgentRequest, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentRequest::ShellResize(s) => {
                assert_eq!(s.cols, 200);
                assert_eq!(s.rows, 50);
            }
            _ => panic!("expected ShellResize"),
        }
    }

    #[test]
    fn roundtrip_shell_started() {
        let resp = AgentResponse::ShellStarted;
        let encoded = encode_message(&resp).unwrap();
        let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
        assert!(matches!(decoded, AgentResponse::ShellStarted));
    }

    #[test]
    fn roundtrip_shell_data_response() {
        let resp = AgentResponse::ShellData(ShellDataResponse {
            data: base64_encode(b"total 42\ndrwxr-xr-x"),
        });
        let encoded = encode_message(&resp).unwrap();
        let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentResponse::ShellData(s) => {
                let bytes = base64_decode(&s.data).unwrap();
                assert_eq!(bytes, b"total 42\ndrwxr-xr-x");
            }
            _ => panic!("expected ShellData response"),
        }
    }

    #[test]
    fn roundtrip_shell_exit() {
        let resp = AgentResponse::ShellExit(ShellExitResponse { exit_code: 42 });
        let encoded = encode_message(&resp).unwrap();
        let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentResponse::ShellExit(s) => {
                assert_eq!(s.exit_code, 42);
            }
            _ => panic!("expected ShellExit response"),
        }
    }

    #[test]
    fn roundtrip_shell_exit_zero() {
        let resp = AgentResponse::ShellExit(ShellExitResponse { exit_code: 0 });
        let encoded = encode_message(&resp).unwrap();
        let (decoded, _): (AgentResponse, usize) = decode_message(&encoded).unwrap().unwrap();
        match decoded {
            AgentResponse::ShellExit(s) => {
                assert_eq!(s.exit_code, 0);
            }
            _ => panic!("expected ShellExit response"),
        }
    }

    // --- Framing/argv hardening (kills mutants surfaced by `make mutation-gate`) --
    //
    // These pin the length-prefix size guards, the framing constants, the OCI
    // argv helper, and the read/write round trip. Each targets a specific
    // cargo-mutants survivor on husker-agent-proto's safety-critical code.

    #[test]
    fn argv_is_entrypoint_followed_by_cmd() {
        let cfg = OciRuntimeConfig {
            entrypoint: vec!["python3".into()],
            cmd: vec!["app.py".into(), "--verbose".into()],
            ..Default::default()
        };
        assert_eq!(cfg.argv(), vec!["python3", "app.py", "--verbose"]);
        // Empty when the image declares neither entrypoint nor cmd.
        assert!(OciRuntimeConfig::default().argv().is_empty());
        // Entrypoint-only and cmd-only preserve order and content.
        let ep_only = OciRuntimeConfig {
            entrypoint: vec!["/bin/sh".into()],
            ..Default::default()
        };
        assert_eq!(ep_only.argv(), vec!["/bin/sh"]);
        let cmd_only = OciRuntimeConfig {
            cmd: vec!["echo".into(), "hi".into()],
            ..Default::default()
        };
        assert_eq!(cmd_only.argv(), vec!["echo", "hi"]);
    }

    #[test]
    fn framing_size_constants_are_exact() {
        assert_eq!(MAX_MESSAGE_SIZE, 16_777_216);
        assert_eq!(PAYLOAD_READ_CHUNK, 65_536);
    }

    #[test]
    fn decode_rejects_prefix_over_max_at_four_bytes() {
        // Buffer holds only the 4-byte length prefix, declaring MAX+1. The size
        // guard must reject before the completeness check (`buf.len() < 4` is
        // false at exactly four bytes).
        let buf = ((MAX_MESSAGE_SIZE as u32) + 1).to_be_bytes();
        let result: Result<Option<(AgentRequest, usize)>, _> = decode_message(&buf);
        assert!(matches!(
            result,
            Err(ProtocolError::MessageTooLarge { size }) if size == MAX_MESSAGE_SIZE + 1
        ));
    }

    #[test]
    fn decode_allows_prefix_at_exactly_max_and_waits() {
        // A prefix of exactly MAX is within bounds; with no payload the frame is
        // incomplete, so decode returns None rather than rejecting it.
        let buf = (MAX_MESSAGE_SIZE as u32).to_be_bytes();
        let result: Result<Option<(AgentRequest, usize)>, _> = decode_message(&buf);
        assert!(matches!(result, Ok(None)));
    }

    #[tokio::test]
    async fn write_message_emits_a_decodable_frame() {
        let mut sink = Vec::new();
        write_message(&mut sink, &AgentRequest::Ping).await.unwrap();
        assert!(!sink.is_empty(), "writer must emit the framed bytes");
        let (decoded, consumed): (AgentRequest, usize) = decode_message(&sink).unwrap().unwrap();
        assert_eq!(consumed, sink.len());
        assert!(matches!(decoded, AgentRequest::Ping));
    }

    #[tokio::test]
    async fn encode_and_write_reject_payload_larger_than_max() {
        // A payload strictly larger than MAX must be rejected by both the sync
        // encoder and the async writer, not only when it is exactly MAX.
        let oversize = AgentRequest::Exec(ExecRequest {
            command: "x".repeat(MAX_MESSAGE_SIZE + 1024),
            args: vec![],
            working_dir: None,
            env: vec![],
            timeout_secs: None,
        });
        assert!(matches!(
            encode_message(&oversize),
            Err(ProtocolError::MessageTooLarge { .. })
        ));
        let mut sink = Vec::new();
        let err = write_message(&mut sink, &oversize)
            .await
            .expect_err("writer must reject an oversize payload");
        assert!(matches!(err, ProtocolError::MessageTooLarge { .. }));
    }

    #[tokio::test]
    async fn read_message_rejects_prefix_over_max_without_reading_payload() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        tokio::spawn(async move {
            writer
                .write_all(&((MAX_MESSAGE_SIZE as u32) + 1).to_be_bytes())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let err =
            read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(250))
                .await
                .expect_err("oversize prefix must be rejected");
        assert!(matches!(
            err,
            ProtocolError::MessageTooLarge { size } if size == MAX_MESSAGE_SIZE + 1
        ));
    }

    #[tokio::test]
    async fn read_message_accepts_max_prefix_then_times_out_awaiting_payload() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        tokio::spawn(async move {
            writer
                .write_all(&(MAX_MESSAGE_SIZE as u32).to_be_bytes())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let err =
            read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(150))
                .await
                .expect_err("missing payload must hit the deadline");
        assert!(matches!(
            err,
            ProtocolError::ReadTimeout { declared, .. } if declared == MAX_MESSAGE_SIZE
        ));
    }

    #[tokio::test]
    async fn read_message_surfaces_non_eof_errors() {
        // A clean EOF on the length prefix means "no message" (Ok(None)); any
        // other read error must propagate rather than be swallowed as EOF.
        struct ErroringReader(std::io::ErrorKind);
        impl tokio::io::AsyncRead for ErroringReader {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::Error::new(self.0, "boom")))
            }
        }

        let mut reader = ErroringReader(std::io::ErrorKind::ConnectionReset);
        let result =
            read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_secs(1)).await;
        assert!(matches!(result, Err(ProtocolError::Io(_))));
    }

    #[test]
    fn default_read_timeout_resolves_env_then_default() {
        // Directly asserting the resolved Duration catches a resolver that
        // collapses to Duration::ZERO (which would make every payload read time
        // out instantly) - the round-trip tests miss it because a pre-buffered
        // payload completes before even a zero deadline fires.
        //
        // SAFETY: no other test in this binary reads the timeout env var (the
        // rest pass explicit timeouts), so mutating it here is race-free.
        unsafe {
            std::env::set_var("HUSKER_PROTO_READ_TIMEOUT_SECS", "5");
        }
        assert_eq!(default_read_timeout(), Duration::from_secs(5));
        unsafe {
            std::env::remove_var("HUSKER_PROTO_READ_TIMEOUT_SECS");
        }
        assert_eq!(default_read_timeout(), Duration::from_secs(30));
        assert_eq!(
            default_read_timeout(),
            Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS)
        );
    }

    #[tokio::test]
    async fn frame_reader_survives_mid_header_and_mid_payload_cancellation() {
        let (mut writer, mut reader) = tokio::io::duplex(256);
        let msg1 = AgentRequest::Exec(ExecRequest {
            command: "echo".into(),
            args: vec!["hello-world".into()],
            working_dir: None,
            env: vec![],
            timeout_secs: None,
        });
        let msg2 = AgentRequest::Ping;
        let frame1 = encode_message(&msg1).unwrap();
        let frame2 = encode_message(&msg2).unwrap();

        let mut framer = FrameReader::new();

        // Deliver only 2 of the 4 header bytes, cancel mid-header.
        writer.write_all(&frame1[..2]).await.unwrap();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            framer
                .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_secs(1)),
        )
        .await;
        assert!(cancelled.is_err(), "future should be cancelled mid-header");

        // Deliver rest of header + partial payload, cancel mid-payload.
        writer.write_all(&frame1[2..10]).await.unwrap();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            framer
                .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_secs(1)),
        )
        .await;
        assert!(cancelled.is_err(), "future should be cancelled mid-payload");

        // Deliver remainder of frame1 + full frame2.
        writer.write_all(&frame1[10..]).await.unwrap();
        writer.write_all(&frame2).await.unwrap();
        drop(writer);

        let decoded1: AgentRequest = framer
            .read_message_with_timeout(&mut reader, Duration::from_secs(1))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(decoded1, AgentRequest::Exec(e) if e.command == "echo"));

        let decoded2: AgentRequest = framer.read_message(&mut reader).await.unwrap().unwrap();
        assert!(matches!(decoded2, AgentRequest::Ping));

        // Clean EOF returns None.
        let eof: Option<AgentRequest> = framer.read_message(&mut reader).await.unwrap();
        assert!(eof.is_none());
    }

    #[tokio::test]
    async fn frame_reader_resets_state_after_malformed_json_and_accepts_max_boundary() {
        // Malformed JSON resets internal state so a subsequent valid frame decodes cleanly.
        let (mut writer, mut reader) = tokio::io::duplex(256);
        let bad = b"not-json";
        writer
            .write_all(&(bad.len() as u32).to_be_bytes())
            .await
            .unwrap();
        writer.write_all(bad).await.unwrap();
        writer
            .write_all(&encode_message(&AgentRequest::Ping).unwrap())
            .await
            .unwrap();
        drop(writer);

        let mut framer = FrameReader::new();
        assert!(matches!(
            framer
                .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_secs(1))
                .await,
            Err(ProtocolError::Json(_))
        ));
        let next: AgentRequest = framer.read_message(&mut reader).await.unwrap().unwrap();
        assert!(matches!(next, AgentRequest::Ping));

        // Exact MAX_MESSAGE_SIZE header is accepted (times out waiting for payload, not MessageTooLarge).
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&(MAX_MESSAGE_SIZE as u32).to_be_bytes())
            .await
            .unwrap();
        let mut framer = FrameReader::new();
        let err = framer
            .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(50))
            .await
            .expect_err("missing payload must time out");
        assert!(matches!(
            err,
            ProtocolError::ReadTimeout { declared, .. } if declared == MAX_MESSAGE_SIZE
        ));
        drop(writer);
    }

    #[tokio::test]
    async fn frame_reader_rejects_oversize_truncated_and_timeout() {
        // Oversize length prefix.
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&((MAX_MESSAGE_SIZE as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let mut framer = FrameReader::new();
        let err = framer
            .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(100))
            .await
            .expect_err("oversize prefix must fail");
        assert!(
            matches!(err, ProtocolError::MessageTooLarge { size } if size == MAX_MESSAGE_SIZE + 1)
        );

        // Truncated header -> UnexpectedEof error (not None).
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[0, 0]).await.unwrap();
        drop(writer);
        let mut framer = FrameReader::new();
        let err = framer
            .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(100))
            .await
            .expect_err("truncated header must error");
        assert!(matches!(err, ProtocolError::Io(_)));

        // Truncated payload -> UnexpectedEof error.
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&10u32.to_be_bytes()).await.unwrap();
        writer.write_all(b"1234").await.unwrap();
        drop(writer);
        let mut framer = FrameReader::new();
        let err = framer
            .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(100))
            .await
            .expect_err("truncated payload must error");
        assert!(matches!(err, ProtocolError::Io(_)));

        // Payload timeout.
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&10u32.to_be_bytes()).await.unwrap();
        let mut framer = FrameReader::new();
        let err = framer
            .read_message_with_timeout::<AgentRequest, _>(&mut reader, Duration::from_millis(50))
            .await
            .expect_err("stalled payload must time out");
        assert!(matches!(
            err,
            ProtocolError::ReadTimeout { declared: 10, .. }
        ));
        drop(writer);
    }

    proptest! {
        #[test]
        fn prop_base64_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let encoded = base64_encode(&data);
            let decoded = base64_decode(&encoded).unwrap();
            prop_assert_eq!(decoded, data);
        }

        #[test]
        fn prop_frame_roundtrip_random_exec(
            cmd in ".*",
            args in proptest::collection::vec(".*", 0..8),
            wd in proptest::option::of(".*")
        ) {
            let req = AgentRequest::Exec(ExecRequest {
                command: cmd.clone(),
                args: args.clone(),
                working_dir: wd.clone(),
                env: Vec::new(),
                timeout_secs: None,
            });
            let encoded = encode_message(&req).unwrap();
            let decoded: Option<(AgentRequest, usize)> = decode_message(&encoded).unwrap();
            let (decoded, consumed) = decoded.unwrap();
            prop_assert_eq!(consumed, encoded.len());
            match decoded {
                AgentRequest::Exec(exec) => {
                    prop_assert_eq!(exec.command, cmd);
                    prop_assert_eq!(exec.args, args);
                    prop_assert_eq!(exec.working_dir, wd);
                }
                other => prop_assert!(false, "unexpected decoded variant: {other:?}"),
            }
        }
    }
}

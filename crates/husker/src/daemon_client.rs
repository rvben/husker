//! Client-side adapter for the husker daemon HTTP seam.
//!
//! Command modules describe an HTTP operation; this module owns the transport
//! policy shared by every operation: base-URL resolution, bearer
//! authentication, connection diagnostics, and decoding the daemon's stable
//! error envelope. Keeping those concerns here prevents command orchestration
//! from depending on raw `reqwest` setup.

use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use husker_api::{
    AddPortForwardRequest, ErrorResponse, ExecRequest, ExecResponse, GuestInfoResponse,
    PortForwardResponse, ProfilesResponse, ReadFileRequest, ReadFileResponse, ReadyResponse,
    VmResponse, WriteFileRequest, WriteFileResponse, WsExecInput, WsExecOutput,
};

use crate::cli_contract::CliErrorKind;
use crate::{BootDiagnosis, JOB_DESTROYED_VM_HINT};

/// A blocked read from a pipe or terminal must not hold the Tokio runtime
/// open when the guest exits first. The CLI process owns this reader thread.
fn stdin_chunks() -> std::io::Result<tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>> {
    use std::io::Read;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    std::thread::Builder::new()
        .name("exec-stdin".into())
        .spawn(move || {
            let mut input = std::io::stdin().lock();
            let mut buf = [0; husker_agent_proto::EXEC_STDIN_CHUNK_BYTES];
            loop {
                let chunk = match input.read(&mut buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    result => result.map(|n| buf[..n].to_vec()),
                };
                let done = !matches!(&chunk, Ok(bytes) if !bytes.is_empty());
                if tx.blocking_send(chunk).is_err() || done {
                    break;
                }
            }
        })?;
    Ok(rx)
}

/// Conservative decoded payload size for one guest-file write. The daemon's
/// default policy accepts up to 1 MiB, but that configured limit is not yet
/// exposed to clients, so uploads stay comfortably below the default.
pub(crate) const FILE_WRITE_CHUNK_BYTES: usize = 512 * 1024;

/// Total sends of one rate-limited request, the first included. Backpressure
/// that outlasts this is a real failure, and waiting on it silently hides that
/// from whoever is watching the job.
pub(crate) const RATE_LIMIT_MAX_ATTEMPTS: u32 = 8;
/// Shortest wait between attempts, so a daemon asking for an immediate retry
/// cannot turn the client into a tight loop.
pub(crate) const RATE_LIMIT_MIN_DELAY: Duration = Duration::from_millis(100);
/// Longest wait between attempts. The daemon's window is a minute wide, so
/// nothing is gained by sleeping past one.
pub(crate) const RATE_LIMIT_MAX_DELAY: Duration = Duration::from_secs(60);

/// How long to wait before re-sending a request the daemon rate-limited.
///
/// `Retry-After` wins whenever it is readable: the daemon knows when its window
/// frees and the client can only guess. An unreadable value doubles the wait
/// per attempt, so an unguided client still backs off instead of hammering.
fn rate_limit_delay(headers: &reqwest::header::HeaderMap, attempt: u32) -> Duration {
    let stated = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let delay = stated.unwrap_or_else(|| {
        Duration::from_secs(1)
            .saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1).min(31)))
    });
    delay.clamp(RATE_LIMIT_MIN_DELAY, RATE_LIMIT_MAX_DELAY)
}

/// The remedy for a daemon the CLI cannot connect to.
const DAEMON_UNREACHABLE_HINT: &str =
    "start it with `husker daemon`, or point at a running daemon via --api-url / HUSKER_API_URL";

/// A failure returned by the daemon and suitable for the CLI error envelope.
/// `message` states what failed and `hint` carries the remedy, so a consumer
/// that keys on the message never has to strip one.
#[derive(Debug, Clone)]
pub(crate) struct ApiFailure {
    pub(crate) message: String,
    /// The CLI's own kind, which selects the exit code. A daemon refusal is
    /// classified into it when the failure is built, so the kind the
    /// envelope reports and the exit code cannot disagree.
    pub(crate) kind: CliErrorKind,
    /// The kind the daemon named, kept for the CLI's own handling of a
    /// specific refusal. Absent for a failure the CLI raised itself or a
    /// daemon answer that carried no envelope.
    pub(crate) daemon_kind: Option<String>,
    /// The fields of the daemon's refusal, when its kind carries any (a VM in
    /// the wrong state names the state). The CLI chooses its own remedies
    /// from these, never from the words of the message.
    pub(crate) details: Option<serde_json::Value>,
    pub(crate) hint: Option<String>,
    /// What the console said, when the failure is a boot that failed. Its
    /// hint depends on the VM still existing, so a caller that destroys the
    /// VM words the hint again from this.
    pub(crate) boot: Option<Box<BootDiagnosis>>,
}

impl ApiFailure {
    /// Add a remedy the CLI knows for this failure. A hint the daemon sent
    /// stays first, since it describes the refusal itself.
    pub(crate) fn add_hint(&mut self, hint: impl Into<String>) {
        let hint = hint.into();
        self.hint = Some(match self.hint.take() {
            Some(existing) => format!("{existing}; {hint}"),
            None => hint,
        });
    }

    /// Add what the console says about the boot that failed: the evidence to
    /// the message, the place to look next to the hint.
    pub(crate) fn attach_boot(&mut self, diagnosis: BootDiagnosis) {
        self.message.push_str(&diagnosis.console_block());
        self.add_hint(diagnosis.hint());
        self.boot = Some(Box::new(diagnosis));
    }

    /// Word the hint for a VM the job has destroyed since. A hint about
    /// reaching a VM or reading its log cannot be followed any more; the way
    /// to see more is to keep the VM of the next run.
    pub(crate) fn job_destroyed_vm(&mut self) {
        if let Some(boot) = &self.boot {
            self.hint = Some(boot.hint_after_job_destroyed_vm());
        } else if self.refused_as("agent_not_ready") {
            self.hint = Some(JOB_DESTROYED_VM_HINT.into());
        }
    }

    /// Whether the daemon refused the request under `kind`.
    pub(crate) fn refused_as(&self, kind: &str) -> bool {
        self.daemon_kind.as_deref() == Some(kind)
    }

    /// The lifecycle state the daemon refused the request for, when it
    /// refused the request because of the VM's state and said which.
    pub(crate) fn refused_vm_state(&self) -> Option<&str> {
        if !self.refused_as("invalid_state") {
            return None;
        }
        self.details.as_ref()?.get("actual")?.as_str()
    }

    /// A failure the CLI raises itself, filed under one of its own error
    /// kinds.
    pub(crate) fn with_kind(
        kind: CliErrorKind,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            message: message.into(),
            kind,
            daemon_kind: None,
            details: None,
            hint,
            boot: None,
        }
    }

    /// Preserve structured daemon failures and connection classification when
    /// an operation has travelled through `anyhow` orchestration.
    pub(crate) fn from_error(error: &anyhow::Error) -> Self {
        if let Some(failure) = error.downcast_ref::<Self>() {
            return failure.clone();
        }
        if error.chain().any(|cause| cause.is::<DaemonUnreachable>()) {
            return Self::with_kind(
                CliErrorKind::DaemonUnreachable,
                format!("{error:#}"),
                Some(DAEMON_UNREACHABLE_HINT.into()),
            );
        }
        Self::with_kind(CliErrorKind::Error, format!("{error:#}"), None)
    }

    /// The failure a WebSocket session reported in-band. `status` is the HTTP
    /// status the REST routes answer with for the same failure, so it files
    /// the failure under the same kind. A frame from a daemon older than this
    /// contract carries neither it nor a kind and stays a general failure.
    pub(crate) fn from_frame(
        kind: Option<String>,
        message: String,
        hint: Option<String>,
        status: Option<u16>,
    ) -> Self {
        Self {
            message,
            kind: CliErrorKind::from_daemon(kind.as_deref(), status),
            daemon_kind: kind,
            details: None,
            hint,
            boot: None,
        }
    }
}

/// Decode a refused response into the CLI's failure model: the daemon's
/// envelope when it sent one, the legacy `error` string or the raw body
/// otherwise, and a message naming `subject` when the body is empty.
fn decode_failure(status: reqwest::StatusCode, body: &str, subject: &str) -> ApiFailure {
    let mut daemon_kind = None;
    let mut details = None;
    let mut hint = None;
    let message = if body.is_empty() {
        match status.as_u16() {
            404 => format!("{subject} not found"),
            409 => format!("{subject} already exists"),
            _ => format!("{subject}: {status}"),
        }
    } else if let Ok(error) = serde_json::from_str::<ErrorResponse>(body) {
        daemon_kind = Some(error.kind);
        details = error.details.map(|details| *details);
        hint = error.hint;
        error.message
    } else {
        match serde_json::from_str::<serde_json::Value>(body) {
            Ok(json) => json["error"]
                .as_str()
                .map_or_else(|| body.to_string(), String::from),
            Err(_) => body.to_string(),
        }
    };
    ApiFailure {
        message,
        kind: CliErrorKind::from_daemon(daemon_kind.as_deref(), Some(status.as_u16())),
        daemon_kind,
        details,
        hint,
        boot: None,
    }
}

/// Why the daemon refused a WebSocket handshake.
pub(crate) enum HandshakeRefusal {
    /// The daemon does not serve the route at all. Nothing reached a handler,
    /// so a caller with another transport may use that instead.
    RouteMissing,
    /// The daemon's answer about this request: the VM is unknown, the token is
    /// rejected, the caller is denied. Asking again another way would only
    /// repeat the answer.
    Refused(ApiFailure),
}

/// Whether a failed answer says "no such route" rather than something about
/// the request: 404 with an empty body, the `route_not_found` envelope or a
/// body that is not the daemon's envelope, or 405 `method_not_allowed`.
fn route_is_missing(status: reqwest::StatusCode, failure: &ApiFailure) -> bool {
    matches!(status.as_u16(), 404 | 405)
        && matches!(
            failure.daemon_kind.as_deref(),
            None | Some("route_not_found") | Some("method_not_allowed")
        )
}

/// Whether a refused file stream means the daemon or the guest agent predates
/// streaming, so the same transfer is to go over the chunked routes.
fn stream_is_unsupported(status: reqwest::StatusCode, failure: &ApiFailure) -> bool {
    route_is_missing(status, failure)
        || failure.daemon_kind.as_deref() == Some("file_stream_unsupported")
}

/// Classify a refused WebSocket handshake.
///
/// A daemon that predates a route answers 404 with an empty body or the
/// `route_not_found` envelope, or 405 `method_not_allowed` when another method
/// owns the path. A body that is not the daemon's envelope is read the same
/// way, as a proxy's page for a route nothing serves. Any other answer is
/// about the request itself.
pub(crate) fn classify_handshake(
    response: tungstenite::http::Response<Option<Vec<u8>>>,
    subject: &str,
) -> HandshakeRefusal {
    let status = response.status();
    let body = response
        .into_body()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let failure = decode_failure(status, &body, subject);
    if route_is_missing(status, &failure) {
        HandshakeRefusal::RouteMissing
    } else {
        HandshakeRefusal::Refused(failure)
    }
}

impl fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiFailure {}

impl From<String> for ApiFailure {
    fn from(message: String) -> Self {
        Self::with_kind(CliErrorKind::Error, message, None)
    }
}

impl From<&str> for ApiFailure {
    fn from(message: &str) -> Self {
        message.to_string().into()
    }
}

/// Marker attached to connection failures so the process adapter can select
/// the stable daemon-unreachable exit code.
#[derive(Debug)]
pub(crate) struct DaemonUnreachable;

impl fmt::Display for DaemonUnreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("daemon unreachable")
    }
}

impl std::error::Error for DaemonUnreachable {}

/// Reusable adapter for one resolved daemon target.
///
/// Cloning this value reuses reqwest's connection pool. The base URL and token
/// travel with the client, so command modules cannot accidentally authenticate
/// one target with another target's policy.
#[derive(Clone, Debug)]
pub(crate) struct DaemonClient {
    http: reqwest::Client,
    base_url: String,
    api_token: Option<String>,
}

/// A validated guest-file read response paired with its already-decoded raw
/// bytes so callers do not decode the same base64 payload a second time.
#[derive(Debug)]
pub(crate) struct DecodedReadFile {
    pub(crate) body: ReadFileResponse,
    pub(crate) bytes: Vec<u8>,
}

impl std::ops::Deref for DecodedReadFile {
    type Target = ReadFileResponse;

    fn deref(&self) -> &Self::Target {
        &self.body
    }
}

/// Result of reading the rest of a guest file as one binary stream.
#[derive(Debug)]
pub(crate) enum FileStreamReadOutcome {
    /// The buffer now holds the whole file.
    Complete,
    /// The file is not the one the transfer started with; its size and
    /// modification time now.
    Changed((u64, Option<u64>)),
    /// Daemon predates `/files/stream` or guest predates protocol v9; fall back
    /// to ranged JSON reads.
    Unsupported,
    Failed(ApiFailure),
}

/// A guest-file read either carries a contract-checked slice or the daemon's
/// structured refusal. The payload-size distinction is retained because it
/// selects the one useful compatibility diagnostic the CLI can perform.
#[derive(Debug)]
pub(crate) enum FileReadOutcome {
    Read(DecodedReadFile),
    Failed {
        failure: ApiFailure,
        payload_too_large: bool,
    },
}

/// Result of the backward-compatible profiles probe. Only an absent endpoint
/// or an unreachable older daemon counts as unavailable; a malformed success
/// response is contract drift and remains an error.
#[derive(Debug)]
pub(crate) enum ProfilesOutcome {
    Available(ProfilesResponse),
    Unavailable,
}

/// One presentation-neutral event from a streamed command.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DaemonExecEvent {
    Started {
        streaming: Option<bool>,
        guest_protocol_version: Option<u32>,
    },
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

impl DaemonExecEvent {
    /// Explain why a WebSocket command is not producing incremental output.
    /// Legacy fieldless `started` events remain silent because their daemon did
    /// not communicate enough capability information to make that claim.
    pub(crate) fn compatibility_warning(&self) -> Option<String> {
        let Self::Started {
            streaming: Some(false),
            guest_protocol_version,
        } = self
        else {
            return None;
        };
        let version = guest_protocol_version
            .map(|version| format!(" v{version}"))
            .unwrap_or_default();
        Some(format!(
            "guest agent protocol{version} predates streamed exec (v{}); output will appear when the command exits. Refresh this guest image to restore live output.",
            husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_EXEC_STREAM
        ))
    }
}

impl DaemonClient {
    pub(crate) async fn tunnel(
        &self,
        name: &str,
        port: u16,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    > {
        let base = self
            .base_url
            .replacen("http://", "ws://", 1)
            .replacen("https://", "wss://", 1);
        let mut request = format!("{base}/v1/vms/{name}/tunnel/{port}").into_client_request()?;
        if let Some(token) = &self.api_token {
            request.headers_mut().insert(
                tungstenite::http::header::AUTHORIZATION,
                tungstenite::http::HeaderValue::from_str(&format!("Bearer {token}"))?,
            );
        }
        let (socket, _) = tokio::time::timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async(request),
        )
        .await
        .map_err(|_elapsed| {
            ApiFailure::with_kind(
                CliErrorKind::Timeout,
                "guest preview handshake timed out",
                None,
            )
        })?
        .context("opening authenticated guest preview tunnel")?;
        Ok(socket)
    }
    pub(crate) fn new(base_url: impl Into<String>, api_token: Option<String>) -> Self {
        let base_url = normalize_base_url(base_url.into());
        let http = build_http_client(&base_url, None).unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            base_url,
            api_token,
        }
    }

    pub(crate) fn with_timeout(
        base_url: impl Into<String>,
        api_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self> {
        let base_url = normalize_base_url(base_url.into());
        Ok(Self {
            http: build_http_client(&base_url, Some(timeout))?,
            base_url,
            api_token,
        })
    }

    pub(crate) fn get(&self, path: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::GET, path)
    }

    pub(crate) fn post(&self, path: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::POST, path)
    }

    pub(crate) fn put(&self, path: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::PUT, path)
    }

    pub(crate) fn delete(&self, path: impl AsRef<str>) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::DELETE, path)
    }

    /// Fetch one VM through the daemon's shared wire contract.
    ///
    /// The route, subject used for daemon failures, and response DTO belong to
    /// this operation. Callers receive a VM, not a transport response they have
    /// to interpret independently.
    pub(crate) async fn vm(&self, name: &str) -> Result<VmResponse> {
        self.execute_json(self.get(format!("/v1/vms/{name}")), &format!("VM '{name}'"))
            .await
    }

    /// Execute a command in a VM and require the daemon's complete exec result.
    pub(crate) async fn exec(&self, name: &str, request: &ExecRequest) -> Result<ExecResponse> {
        self.execute_json(
            self.post(format!("/v1/vms/{name}/exec")).json(request),
            &format!("VM '{name}'"),
        )
        .await
    }

    /// Collect streamed output for the atomic JSON response when stdin is attached.
    pub(crate) async fn exec_json(
        &self,
        name: &str,
        request: &ExecRequest,
        stdin: bool,
    ) -> Result<ExecResponse> {
        if !stdin {
            return self.exec(name, request).await;
        }
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit_code = self
            .exec_stream(name, request, true, |event| {
                let (buf, bytes) = match event {
                    DaemonExecEvent::Stdout(bytes) => (&mut stdout, bytes),
                    DaemonExecEvent::Stderr(bytes) => (&mut stderr, bytes),
                    DaemonExecEvent::Started { .. } => return Ok(()),
                };
                // One extra byte records truncation without growing either buffer.
                let room = husker_agent_proto::MAX_EXEC_STREAM_BYTES + 1 - buf.len();
                buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
                Ok(())
            })
            .await?
            .context("daemon does not support exec stdin")?;
        let text = |mut buf: Vec<u8>| {
            let cap = husker_agent_proto::MAX_EXEC_STREAM_BYTES;
            let truncated = buf.len() > cap;
            buf.truncate(cap);
            let mut text = String::from_utf8_lossy(&buf).into_owned();
            if truncated {
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!(
                    "[husker: output truncated at {} MiB]",
                    cap / (1024 * 1024)
                ));
            }
            text
        };
        Ok(ExecResponse {
            exit_code,
            stdout: text(stdout),
            stderr: text(stderr),
        })
    }

    /// Execute through the daemon's binary-safe WebSocket transport.
    ///
    /// `Ok(None)` means the selected daemon predates the streaming route; the
    /// caller may safely issue one buffered HTTP exec because no command was
    /// accepted. Any other refusal of the handshake is the daemon's answer
    /// about this request and is returned as the `ApiFailure` it decodes to.
    /// Once the upgrade succeeds, every error is terminal so a partially
    /// executed command is never retried.
    pub(crate) async fn exec_stream<F>(
        &self,
        name: &str,
        request: &ExecRequest,
        stdin: bool,
        mut on_event: F,
    ) -> Result<Option<i32>>
    where
        F: FnMut(DaemonExecEvent) -> Result<()>,
    {
        let ws_url = self
            .base_url
            .replacen("http://", "ws://", 1)
            .replacen("https://", "wss://", 1);
        let url = format!("{ws_url}/v1/vms/{name}/exec/stream");
        let mut ws_request = url
            .into_client_request()
            .context("building exec websocket request")?;
        if let Some(token) = &self.api_token {
            let header = tungstenite::http::HeaderValue::from_str(&format!("Bearer {token}"))
                .context("invalid API token for websocket auth header")?;
            ws_request
                .headers_mut()
                .insert(tungstenite::http::header::AUTHORIZATION, header);
        }
        let (mut ws, _) = match tokio_tungstenite::connect_async(ws_request).await {
            Ok(value) => value,
            Err(tungstenite::Error::Http(response)) => {
                return match classify_handshake(*response, &format!("VM '{name}'")) {
                    HandshakeRefusal::RouteMissing if stdin => {
                        anyhow::bail!("exec stdin requires a newer daemon")
                    }
                    HandshakeRefusal::RouteMissing => Ok(None),
                    HandshakeRefusal::Refused(failure) => Err(failure.into()),
                };
            }
            Err(error) => return Err(error).context("connecting to exec WebSocket"),
        };
        let start = if stdin {
            WsExecInput::StartWithStdin {
                request: request.clone(),
            }
        } else {
            WsExecInput::Start {
                request: request.clone(),
            }
        };
        ws.send(tungstenite::Message::Text(
            serde_json::to_string(&start)?.into(),
        ))
        .await?;
        let (mut sender, mut receiver) = ws.split();
        let (ready, mut credits) = tokio::sync::mpsc::channel(1);
        let input = async {
            credits.recv().await.context("missing exec start")?;
            let mut chunks = stdin_chunks()?;
            while let Some(chunk) = chunks.recv().await {
                let bytes = chunk.context("reading standard input")?;
                let eof = bytes.is_empty();
                if sender
                    .send(tungstenite::Message::Binary(bytes.into()))
                    .await
                    .is_err()
                    || eof
                {
                    break;
                }
                credits.recv().await.context("exec input channel closed")?;
            }
            // Output and exit can arrive after the command closes stdin.
            std::future::pending::<Result<Option<i32>>>().await
        };
        let output = async {
            while let Some(message) = receiver.next().await {
                match message? {
                    tungstenite::Message::Text(text) => {
                        match serde_json::from_str::<WsExecOutput>(&text)? {
                            WsExecOutput::Started {
                                streaming,
                                guest_protocol_version,
                            } => {
                                if stdin {
                                    ready.try_send(())?;
                                }
                                on_event(DaemonExecEvent::Started {
                                    streaming,
                                    guest_protocol_version,
                                })?;
                            }
                            WsExecOutput::StdinReady => ready.try_send(())?,
                            WsExecOutput::Stdout { data } => {
                                let bytes = husker_agent_proto::base64_decode(&data)
                                    .map_err(|e| anyhow::anyhow!("base64 decode: {e}"))?;
                                on_event(DaemonExecEvent::Stdout(bytes))?;
                            }
                            WsExecOutput::Stderr { data } => {
                                let bytes = husker_agent_proto::base64_decode(&data)
                                    .map_err(|e| anyhow::anyhow!("base64 decode: {e}"))?;
                                on_event(DaemonExecEvent::Stderr(bytes))?;
                            }
                            WsExecOutput::Exit { exit_code } => return Ok(Some(exit_code)),
                            WsExecOutput::Error {
                                kind,
                                message,
                                hint,
                                status,
                            } => {
                                return Err(
                                    ApiFailure::from_frame(kind, message, hint, status).into()
                                );
                            }
                        }
                    }
                    tungstenite::Message::Close(_) => break,
                    _ => {}
                }
            }
            anyhow::bail!("exec stream closed before an exit status")
        };
        tokio::select! {
            result = output => result,
            result = input, if stdin => result,
        }
    }

    /// Read one byte range from a guest file through the shared API contract.
    /// `connect_timeout_secs` is how long the daemon may wait for the guest
    /// agent to come up; `None` leaves it to the daemon's boot-mode default.
    pub(crate) async fn read_file(
        &self,
        name: &str,
        path: &str,
        offset: u64,
        len: Option<u64>,
        connect_timeout_secs: Option<u64>,
    ) -> Result<FileReadOutcome> {
        let request = ReadFileRequest {
            path: path.to_string(),
            offset,
            len,
            connect_timeout_secs,
        };
        let subject = format!("VM '{name}'");
        let response = self
            .send(
                self.post(format!("/v1/vms/{name}/files/read"))
                    .json(&request),
            )
            .await?;
        if !response.status().is_success() {
            let payload_too_large = response.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE;
            return Ok(FileReadOutcome::Failed {
                failure: self.error(response, &subject).await,
                payload_too_large,
            });
        }
        let body: ReadFileResponse = self.decode_json(response, &subject).await?;
        let bytes = husker_agent_proto::base64_decode(&body.data)
            .map_err(|error| anyhow::anyhow!("{subject} returned invalid base64: {error}"))?;
        let decoded_size = bytes.len() as u64;
        anyhow::ensure!(
            body.size == decoded_size,
            "{subject} file response reports {} bytes but contains {decoded_size}",
            body.size
        );
        Ok(FileReadOutcome::Read(DecodedReadFile { body, bytes }))
    }

    fn file_stream_path(name: &str, params: &[(&str, String)]) -> String {
        let mut url = reqwest::Url::parse(&format!("http://localhost/v1/vms/{name}/files/stream"))
            .expect("static base url");
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }
        match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        }
    }

    /// Fetch what `buf` does not hold yet of a guest file, over
    /// `GET /v1/vms/{name}/files/stream`, and append it.
    ///
    /// `expected` is the size and modification time of the file the bytes in
    /// `buf` came from. A stream of any other file is `Changed`, before a byte
    /// of it is read.
    pub(crate) async fn read_file_stream(
        &self,
        name: &str,
        path: &str,
        buf: &mut Vec<u8>,
        expected: (u64, Option<u64>),
        connect_timeout_secs: Option<u64>,
    ) -> Result<FileStreamReadOutcome> {
        let subject = format!("VM '{name}'");
        let mut query = vec![
            ("path", path.to_string()),
            ("offset", buf.len().to_string()),
        ];
        if let Some(secs) = connect_timeout_secs {
            query.push(("connect_timeout_secs", secs.to_string()));
        }
        let route = Self::file_stream_path(name, &query);
        let mut response = self.send(self.get(route)).await?;
        let status = response.status();
        if !status.is_success() {
            let failure = self.error(response, &subject).await;
            if stream_is_unsupported(status, &failure) {
                return Ok(FileStreamReadOutcome::Unsupported);
            }
            return Ok(FileStreamReadOutcome::Failed(failure));
        }

        let header = |name: &str| -> Option<u64> {
            response.headers().get(name)?.to_str().ok()?.parse().ok()
        };
        let total = header("x-husker-total-size")
            .ok_or_else(|| anyhow::anyhow!("{subject} streamed {path} without its size"))?;
        let found = (total, header("x-husker-modified-nanos"));
        if found != expected {
            return Ok(FileStreamReadOutcome::Changed(found));
        }

        while let Some(chunk) = response.chunk().await.map_err(|e| {
            anyhow::anyhow!(
                "reading {path} from {subject} stopped after {} of {total} bytes: {e}. The file \
                 may have changed during the transfer; the daemon log has the reason",
                buf.len()
            )
        })? {
            anyhow::ensure!(
                (buf.len() + chunk.len()) as u64 <= total,
                "{subject} streamed more of {path} than its {total} bytes"
            );
            buf.extend_from_slice(&chunk);
        }
        anyhow::ensure!(
            buf.len() as u64 == total,
            "{subject} streamed {path} up to {} of its {total} bytes",
            buf.len()
        );
        Ok(FileStreamReadOutcome::Complete)
    }

    /// Upload `data` over `PUT /v1/vms/{name}/files/stream`. `None` means the
    /// daemon or guest cannot stream and the chunked route is to be used.
    ///
    /// An empty request goes first. It creates or empties the file and shows
    /// whether streaming works. A refusal of the data itself could be lost, as
    /// a daemon that does not read a body may close the connection on it, and
    /// sending the file again then risks two writers in the guest at once.
    async fn try_write_file_stream(
        &self,
        name: &str,
        path: &str,
        data: bytes::Bytes,
        mode: Option<u32>,
        connect_timeout_secs: Option<u64>,
    ) -> Result<Option<u64>> {
        let expected = data.len() as u64;
        if self
            .put_file_stream(name, path, bytes::Bytes::new(), mode, connect_timeout_secs)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let written = self
            .put_file_stream(name, path, data, mode, connect_timeout_secs)
            .await
            .and_then(|written| {
                written.ok_or_else(|| anyhow::anyhow!("streaming stopped being supported"))
            })
            .and_then(|written| {
                anyhow::ensure!(
                    written == expected,
                    "{written} of {expected} bytes were written"
                );
                Ok(written)
            })
            .with_context(|| {
                format!("writing {path} to VM '{name}' failed; the file there may be incomplete")
            })?;
        Ok(Some(written))
    }

    /// Send one `PUT /v1/vms/{name}/files/stream` and return the number of bytes
    /// the guest reports, or `None` if the daemon or guest predates streaming.
    async fn put_file_stream(
        &self,
        name: &str,
        path: &str,
        data: bytes::Bytes,
        mode: Option<u32>,
        connect_timeout_secs: Option<u64>,
    ) -> Result<Option<u64>> {
        let subject = format!("VM '{name}'");
        let mut query = vec![("path", path.to_string())];
        if let Some(mode) = mode {
            query.push(("mode", mode.to_string()));
        }
        if let Some(secs) = connect_timeout_secs {
            query.push(("connect_timeout_secs", secs.to_string()));
        }
        let response = self
            .send(
                self.put(Self::file_stream_path(name, &query))
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(data),
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            let failure = self.error(response, &subject).await;
            if stream_is_unsupported(status, &failure) {
                return Ok(None);
            }
            return Err(failure.into());
        }
        let body: WriteFileResponse = self.decode_json(response, &subject).await?;
        Ok(Some(body.bytes_written))
    }

    /// Fetch the readiness state without allowing a missing `ready` field to
    /// become a false value.
    pub(crate) async fn ready(&self, name: &str) -> Result<ReadyResponse> {
        self.execute_json(
            self.get(format!("/v1/vms/{name}/ready")),
            &format!("VM '{name}'"),
        )
        .await
    }

    /// Fetch the guest-agent feature contract for one VM.
    pub(crate) async fn guest_info(&self, name: &str) -> Result<GuestInfoResponse> {
        self.execute_json(
            self.get(format!("/v1/vms/{name}/guest-info")),
            &format!("VM '{name}'"),
        )
        .await
    }

    async fn write_file_expecting(
        &self,
        name: &str,
        request: &WriteFileRequest,
        expected: u64,
    ) -> Result<WriteFileResponse> {
        let response: WriteFileResponse = self
            .execute_json(
                self.post(format!("/v1/vms/{name}/files/write"))
                    .json(request),
                &format!("VM '{name}'"),
            )
            .await?;
        anyhow::ensure!(
            response.bytes_written == expected,
            "VM '{name}' reported writing {} of {expected} bytes to {}",
            response.bytes_written,
            request.path
        );
        Ok(response)
    }

    /// Write one guest-file chunk and require the daemon to report the number
    /// of bytes accepted.
    #[cfg(test)]
    pub(crate) async fn write_file(
        &self,
        name: &str,
        request: &WriteFileRequest,
    ) -> Result<WriteFileResponse> {
        let expected = husker_agent_proto::base64_decode(&request.data)
            .map_err(|error| {
                anyhow::anyhow!("file-write request contained invalid base64: {error}")
            })?
            .len() as u64;
        self.write_file_expecting(name, request, expected).await
    }

    /// Write a complete byte buffer, splitting large files into append-mode
    /// requests after verifying that the guest agent supports them. Every
    /// request carries `connect_timeout_secs`, the wait for the guest agent
    /// the caller allows (`None` for the daemon's boot-mode default).
    pub(crate) async fn write_file_bytes(
        &self,
        name: &str,
        path: &str,
        data: bytes::Bytes,
        mode: Option<u32>,
        connect_timeout_secs: Option<u64>,
    ) -> Result<u64> {
        // A file that fits one request gains nothing from a stream.
        if data.len() > FILE_WRITE_CHUNK_BYTES
            && let Some(written) = self
                .try_write_file_stream(name, path, data.clone(), mode, connect_timeout_secs)
                .await?
        {
            return Ok(written);
        }

        if data.len() <= FILE_WRITE_CHUNK_BYTES {
            return Ok(self
                .write_file_expecting(
                    name,
                    &WriteFileRequest {
                        path: path.to_string(),
                        data: husker_agent_proto::base64_encode(&data),
                        mode,
                        append: false,
                        connect_timeout_secs,
                    },
                    data.len() as u64,
                )
                .await?
                .bytes_written);
        }

        let protocol_version = self.guest_info(name).await?.protocol_version;
        let required = husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND;
        anyhow::ensure!(
            protocol_version >= required,
            "cannot write a file larger than {FILE_WRITE_CHUNK_BYTES} bytes to VM '{name}': \
             the guest agent reports protocol version {protocol_version}, but chunked writes \
             require version {required} or newer. The VM image predates append support; \
             rebuild or re-import it with a current husker-agent"
        );

        let mut bytes_written = 0u64;
        for (index, chunk) in data.chunks(FILE_WRITE_CHUNK_BYTES).enumerate() {
            bytes_written += self
                .write_file_expecting(
                    name,
                    &WriteFileRequest {
                        path: path.to_string(),
                        data: husker_agent_proto::base64_encode(chunk),
                        mode,
                        append: index > 0,
                        connect_timeout_secs,
                    },
                    chunk.len() as u64,
                )
                .await?
                .bytes_written;
        }
        Ok(bytes_written)
    }

    /// Add a host-to-guest port mapping and return the daemon's effective bind.
    /// A requested host port of zero is intentionally not a usable fallback:
    /// only the daemon knows which port it actually bound.
    pub(crate) async fn add_port_forward(
        &self,
        name: &str,
        host_port: u16,
        guest_port: u16,
        bind_addr: Option<&str>,
    ) -> Result<PortForwardResponse> {
        let request = AddPortForwardRequest {
            host_port,
            guest_port,
            bind_addr: bind_addr.map(str::to_string),
        };
        self.execute_json(
            self.post(format!("/v1/vms/{name}/ports")).json(&request),
            &format!("VM '{name}'"),
        )
        .await
    }

    pub(crate) async fn profiles(&self) -> Result<ProfilesOutcome> {
        let response = match self.try_send(self.get("/v1/profiles")).await {
            Ok(response) => response,
            Err(_) => return Ok(ProfilesOutcome::Unavailable),
        };
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(ProfilesOutcome::Unavailable);
        }
        if !response.status().is_success() {
            return Err(self.error(response, "listing daemon profiles").await.into());
        }
        Ok(ProfilesOutcome::Available(
            self.decode_json(response, "listing daemon profiles")
                .await?,
        ))
    }

    fn request(&self, method: reqwest::Method, path: impl AsRef<str>) -> reqwest::RequestBuilder {
        let request = self.http.request(method, self.url(path.as_ref()));
        match self.api_token.as_deref() {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }

    /// Send a request through this adapter, enriching connection failures with
    /// the resolved target and a stable marker for exit-code selection.
    ///
    /// A rate-limited response is backpressure rather than a result: the daemon
    /// refuses it before the handler runs, so the request never took effect and
    /// re-sending it cannot duplicate anything. Chunked uploads and downloads
    /// are bursts by construction, and without this a large transfer fails the
    /// whole command partway through instead of simply slowing down. Retries
    /// are bounded, so a daemon that stays saturated is still reported.
    ///
    /// Only a 429 that carries `Retry-After` is re-sent. The daemon's rate
    /// limiter always sets it; a handler's 429 (the host memory reserve, the
    /// VM limit, job or session capacity) never does, because it reports the
    /// daemon's state after the handler ran, and re-sending would only delay
    /// that answer by the whole backoff schedule.
    pub(crate) async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let mut pending = request;
        let mut attempt = 1;
        loop {
            // A body that cannot be cloned (a stream) is sent once, as before.
            let spare = (attempt < RATE_LIMIT_MAX_ATTEMPTS)
                .then(|| pending.try_clone())
                .flatten();
            let response = self.send_once(pending).await?;
            let Some(spare) = spare else {
                return Ok(response);
            };
            if response.status() != reqwest::StatusCode::TOO_MANY_REQUESTS
                || !response
                    .headers()
                    .contains_key(reqwest::header::RETRY_AFTER)
            {
                return Ok(response);
            }
            tokio::time::sleep(rate_limit_delay(response.headers(), attempt)).await;
            pending = spare;
            attempt += 1;
        }
    }

    async fn send_once(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        request.send().await.map_err(|error| {
            if error.is_connect() {
                anyhow::Error::new(DaemonUnreachable)
                    .context(format!("cannot connect to daemon at {}", self.base_url))
            } else {
                anyhow::anyhow!(error)
            }
        })
    }

    /// Send without translating transport errors. This is reserved for
    /// compatibility probes where an unreachable daemon intentionally means
    /// "feature unavailable" rather than a command failure.
    pub(crate) async fn try_send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> std::result::Result<reqwest::Response, reqwest::Error> {
        request.send().await
    }

    /// Decode a non-success response into the CLI's stable failure model.
    pub(crate) async fn error(&self, response: reqwest::Response, subject: &str) -> ApiFailure {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        decode_failure(status, &body, subject)
    }

    /// Whether a failed response says the daemon has no such route, rather
    /// than answering about the request.
    pub(crate) async fn answers_route_missing(&self, response: reqwest::Response) -> bool {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        route_is_missing(status, &decode_failure(status, &body, "route"))
    }

    /// Decode the failure of a request sent to a `-restricted` route. A daemon
    /// that predates the route answers "no such route" before it creates
    /// anything; that is reported as an outdated daemon, not as a missing VM.
    pub(crate) async fn restricted_error(
        &self,
        response: reqwest::Response,
        subject: &str,
    ) -> ApiFailure {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        let failure = decode_failure(status, &body, subject);
        if route_is_missing(status, &failure) {
            return ApiFailure::with_kind(
                CliErrorKind::Error,
                "the daemon at the current --api-url is too old to restrict a fork's network \
                 (it has no restricted fork or checkout route); nothing was created. Upgrade \
                 the daemon, or drop --net."
                    .to_owned(),
                None,
            );
        }
        failure
    }

    /// Complete an operation whose success response is part of the daemon's
    /// JSON contract. Keeping status handling and strict DTO decoding together
    /// prevents each command from inventing its own fallback semantics.
    pub(crate) async fn execute_json<T>(
        &self,
        request: reqwest::RequestBuilder,
        subject: &str,
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self.send(request).await?;
        if !response.status().is_success() {
            return Err(self.error(response, subject).await.into());
        }
        self.decode_json(response, subject).await
    }

    async fn decode_json<T>(&self, response: reqwest::Response, subject: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        response
            .json::<T>()
            .await
            .with_context(|| format!("daemon returned an invalid response for {subject}"))
    }

    fn url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        }
    }
}

fn is_loopback_http(base_url: &str) -> bool {
    reqwest::Url::parse(base_url).is_ok_and(|url| {
        url.scheme() == "http"
            && matches!(
                url.host_str(),
                Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
            )
    })
}

/// Build a `reqwest::Client`, skipping OS proxy discovery for loopback HTTP
/// targets (`127.0.0.1`, `localhost`, `[::1]`) to avoid cold-start overhead.
fn build_http_client(base_url: &str, timeout: Option<Duration>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    if is_loopback_http(base_url) {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

fn normalize_base_url(mut base_url: String) -> String {
    while base_url.ends_with('/') {
        base_url.pop();
    }
    base_url
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::extract::Json as ExtractJson;
    use axum::extract::ws::{Message, WebSocketUpgrade};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;

    use super::*;

    async fn serve(app: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), task)
    }

    #[test]
    fn request_joins_paths_and_applies_bearer_auth() {
        let client = DaemonClient::new("http://example.invalid/", Some("secret".into()));
        let request = client.get("/v1/health").build().unwrap();

        assert_eq!(request.url().as_str(), "http://example.invalid/v1/health");
        assert_eq!(
            request.headers()[reqwest::header::AUTHORIZATION],
            "Bearer secret"
        );
    }

    #[test]
    fn request_without_token_has_no_authorization_header() {
        let client = DaemonClient::new("http://example.invalid", None);
        let request = client.get("v1/health").build().unwrap();

        assert_eq!(request.url().as_str(), "http://example.invalid/v1/health");
        assert!(
            !request
                .headers()
                .contains_key(reqwest::header::AUTHORIZATION)
        );
    }

    #[test]
    fn exec_compatibility_warning_requires_an_explicit_buffered_mode() {
        let buffered = DaemonExecEvent::Started {
            streaming: Some(false),
            guest_protocol_version: Some(3),
        };
        assert_eq!(
            buffered.compatibility_warning().as_deref(),
            Some(
                "guest agent protocol v3 predates streamed exec (v4); output will appear when the command exits. Refresh this guest image to restore live output."
            )
        );
        assert!(
            DaemonExecEvent::Started {
                streaming: None,
                guest_protocol_version: None,
            }
            .compatibility_warning()
            .is_none()
        );
    }

    #[test]
    fn absolute_looking_path_cannot_redirect_credentials_to_another_host() {
        let client = DaemonClient::new("http://daemon.invalid", Some("secret".into()));
        let request = client
            .get("https://attacker.invalid/collect")
            .build()
            .unwrap();

        assert_eq!(
            request.url().as_str(),
            "http://daemon.invalid/https://attacker.invalid/collect"
        );
    }

    #[tokio::test]
    async fn send_reuses_target_in_connection_diagnostic() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let base_url = format!("http://{address}");
        let client = DaemonClient::with_timeout(&base_url, None, Duration::from_secs(2)).unwrap();

        let error = client.send(client.get("/v1/health")).await.unwrap_err();

        assert!(error.chain().any(|cause| cause.is::<DaemonUnreachable>()));
        assert!(format!("{error:#}").contains(&base_url));
        let failure = ApiFailure::from_error(&error);
        assert_eq!(failure.kind, CliErrorKind::DaemonUnreachable);
        assert!(failure.daemon_kind.is_none());
        assert!(
            !failure.message.contains("hint"),
            "the remedy belongs in the hint field: {}",
            failure.message
        );
        assert_eq!(failure.hint.as_deref(), Some(DAEMON_UNREACHABLE_HINT));
    }

    #[test]
    fn a_cli_hint_follows_the_daemons_own() {
        let mut failure = ApiFailure::from_frame(
            Some("vm_conflict".into()),
            "VM is busy".into(),
            Some("stop it first".into()),
            Some(409),
        );
        failure.add_hint("or pick another name");
        assert_eq!(
            failure.hint.as_deref(),
            Some("stop it first; or pick another name")
        );

        let mut bare = ApiFailure::from("plain failure");
        bare.add_hint("retry");
        assert_eq!(bare.hint.as_deref(), Some("retry"));
        assert_eq!(bare.message, "plain failure");
    }

    #[tokio::test]
    async fn error_decodes_stable_daemon_envelope() {
        let app = axum::Router::new().route(
            "/v1/fail",
            get(|| async {
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "kind": "vm_conflict",
                        "message": "VM is busy",
                        "hint": "stop it first"
                    })),
                )
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let response = client.send(client.get("/v1/fail")).await.unwrap();

        let failure = client.error(response, "VM 'x'").await;

        assert_eq!(failure.daemon_kind.as_deref(), Some("vm_conflict"));
        assert_eq!(failure.kind, CliErrorKind::Conflict);
        assert_eq!(failure.message, "VM is busy");
        assert_eq!(failure.hint.as_deref(), Some("stop it first"));
        assert!(failure.details.is_none());
        assert!(failure.refused_as("vm_conflict"));
        assert!(!failure.refused_as("invalid_state"));
        assert!(failure.refused_vm_state().is_none());
        task.abort();
    }

    /// A VM in the wrong state is refused as `invalid_state` with the state
    /// in the details. That is where the CLI reads it from: the same state
    /// in the message alone, or details under another kind, name no state.
    #[tokio::test]
    async fn error_reads_the_refused_vm_state_from_the_details() {
        let app = axum::Router::new()
            .route(
                "/v1/wrong-state",
                get(|| async {
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "kind": "invalid_state",
                            "message": "VM 'stopped-worker' is suspended, expected running",
                            "details": {
                                "vm": "stopped-worker",
                                "actual": "suspended",
                                "expected": "running"
                            }
                        })),
                    )
                }),
            )
            .route(
                "/v1/message-only",
                get(|| async {
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "kind": "invalid_state",
                            "message": "VM 'vm' is stopped, expected running"
                        })),
                    )
                }),
            )
            .route(
                "/v1/other-kind",
                get(|| async {
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "kind": "volume_attached",
                            "message": "volume 'data' is attached to VM 'vm'",
                            "details": {"actual": "stopped"}
                        })),
                    )
                }),
            );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let response = client.send(client.get("/v1/wrong-state")).await.unwrap();
        let failure = client.error(response, "VM 'stopped-worker'").await;
        assert_eq!(failure.kind, CliErrorKind::Conflict);
        assert_eq!(failure.refused_vm_state(), Some("suspended"));
        assert_eq!(
            failure.details,
            Some(json!({
                "vm": "stopped-worker",
                "actual": "suspended",
                "expected": "running"
            }))
        );

        let response = client.send(client.get("/v1/message-only")).await.unwrap();
        let failure = client.error(response, "VM 'vm'").await;
        assert!(failure.refused_as("invalid_state"));
        assert!(failure.refused_vm_state().is_none());

        let response = client.send(client.get("/v1/other-kind")).await.unwrap();
        let failure = client.error(response, "VM 'vm'").await;
        assert!(failure.refused_vm_state().is_none());
        task.abort();
    }

    /// The daemon answers 400 for a request argument it rejects. The CLI
    /// files that under its own `invalid_usage`, exactly as it files a flag
    /// the parser refused, and keeps the daemon's message and remedy.
    #[tokio::test]
    async fn error_files_a_rejected_request_argument_as_invalid_usage() {
        let app = axum::Router::new().route(
            "/v1/vms",
            get(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "kind": "invalid_argument",
                        "message": "vmm \"qemu\" was requested, but this daemon runs apple_vz only",
                        "hint": "omit --vmm to use the daemon's backend"
                    })),
                )
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let response = client.send(client.get("/v1/vms")).await.unwrap();

        let failure = client.error(response, "VM 'x'").await;

        assert_eq!(failure.kind, CliErrorKind::InvalidUsage);
        assert_eq!(failure.daemon_kind.as_deref(), Some("invalid_argument"));
        assert_eq!(
            failure.message,
            "vmm \"qemu\" was requested, but this daemon runs apple_vz only"
        );
        assert_eq!(
            failure.hint.as_deref(),
            Some("omit --vmm to use the daemon's backend")
        );
        task.abort();
    }

    #[tokio::test]
    async fn error_falls_back_for_empty_not_found_response() {
        let app = axum::Router::new().route("/v1/missing", get(|| async { StatusCode::NOT_FOUND }));
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let response = client.send(client.get("/v1/missing")).await.unwrap();

        let failure = client.error(response, "VM 'ghost'").await;

        assert_eq!(failure.kind, CliErrorKind::NotFound);
        assert!(failure.daemon_kind.is_none());
        assert_eq!(failure.message, "VM 'ghost' not found");
        task.abort();
    }

    #[tokio::test]
    async fn error_preserves_legacy_json_and_plain_text_messages() {
        let app = axum::Router::new()
            .route(
                "/v1/legacy",
                get(|| async {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": "backend exploded" })),
                    )
                }),
            )
            .route(
                "/v1/plain",
                get(|| async { (StatusCode::BAD_GATEWAY, "gateway timeout") }),
            );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let legacy = client.send(client.get("/v1/legacy")).await.unwrap();
        assert_eq!(
            client.error(legacy, "running VM").await.message,
            "backend exploded"
        );

        let plain = client.send(client.get("/v1/plain")).await.unwrap();
        assert_eq!(
            client.error(plain, "running VM").await.message,
            "gateway timeout"
        );
        task.abort();
    }

    #[tokio::test]
    async fn error_maps_denied_conflict_and_generic_empty_responses() {
        let app = axum::Router::new()
            .route("/v1/denied", get(|| async { StatusCode::FORBIDDEN }))
            .route("/v1/conflict", get(|| async { StatusCode::CONFLICT }))
            .route(
                "/v1/failure",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let denied = client.send(client.get("/v1/denied")).await.unwrap();
        assert_eq!(
            client.error(denied, "VM").await.kind,
            CliErrorKind::PermissionDenied
        );

        let conflict = client.send(client.get("/v1/conflict")).await.unwrap();
        let conflict = client.error(conflict, "VM 'demo'").await;
        assert_eq!(conflict.kind, CliErrorKind::Conflict);
        assert_eq!(conflict.message, "VM 'demo' already exists");

        let failure = client.send(client.get("/v1/failure")).await.unwrap();
        assert_eq!(
            client.error(failure, "creating VM").await.message,
            "creating VM: 500 Internal Server Error"
        );
        task.abort();
    }

    #[tokio::test]
    async fn vm_read_owns_its_route_and_decodes_the_shared_contract() {
        let app = axum::Router::new().route(
            "/v1/vms/demo",
            get(|| async {
                Json(json!({
                    "id": "vm-1",
                    "name": "demo",
                    "state": "running",
                    "pid": 42,
                    "vcpu_count": 2,
                    "mem_size_mib": 512,
                    "vsock_cid": 7,
                    "host_ip": "172.16.0.1",
                    "guest_ip": "172.16.0.2",
                    "created_at": "2026-08-13T00:00:00Z",
                    "updated_at": "2026-08-13T00:00:01Z",
                    "userdata_status": null,
                    "vmm": "firecracker",
                    "boot_mode": "direct",
                    "rootfs_path": "/images/rootfs.ext4",
                    "kernel_path": "/images/vmlinux",
                    "volume": null,
                    "network": "nat",
                    "idle_timeout_secs": null,
                    "suspend_ttl_secs": null,
                    "auto_resume": null,
                    "suspended_at": null
                }))
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let vm = client.vm("demo").await.unwrap();

        assert_eq!(vm.name, "demo");
        assert_eq!(vm.boot_mode, husker_core::BootKind::DirectKernel);
        task.abort();
    }

    #[tokio::test]
    async fn vm_read_rejects_a_response_that_drifted_from_the_shared_contract() {
        let app = axum::Router::new().route(
            "/v1/vms/demo",
            get(|| async { Json(json!({ "id": "vm-1", "name": "demo" })) }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let error = client.vm("demo").await.unwrap_err();

        assert!(format!("{error:#}").contains("invalid response for VM 'demo'"));
        task.abort();
    }

    #[tokio::test]
    async fn file_read_sends_the_shared_request_and_requires_the_shared_response() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/files/read",
            axum::routing::post(
                |ExtractJson(request): ExtractJson<serde_json::Value>| async move {
                    assert_eq!(request["path"], "/tmp/result");
                    assert_eq!(request["offset"], 12);
                    assert_eq!(request["len"], 64);
                    assert_eq!(request["connect_timeout_secs"], 7);
                    Json(json!({
                        "data": "aGVsbG8=",
                        "size": 5,
                        "total_size": 17,
                        "modified_nanos": 99
                    }))
                },
            ),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let file = client
            .read_file("demo", "/tmp/result", 12, Some(64), Some(7))
            .await
            .unwrap();

        let FileReadOutcome::Read(file) = file else {
            panic!("expected a file slice");
        };
        assert_eq!(file.size, 5);
        assert_eq!(file.total_size, Some(17));
        task.abort();
    }

    #[tokio::test]
    async fn file_read_rejects_a_size_that_disagrees_with_its_data() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/files/read",
            axum::routing::post(|| async {
                Json(json!({
                    "data": "aGVsbG8=",
                    "size": 4,
                    "total_size": 5,
                    "modified_nanos": 99
                }))
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let error = client
            .read_file("demo", "/tmp/result", 0, None, None)
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("reports 4 bytes but contains 5"));
        task.abort();
    }

    #[tokio::test]
    async fn exec_rejects_a_success_response_without_an_exit_code() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/exec",
            axum::routing::post(|| async { Json(json!({ "stdout": "ok", "stderr": "" })) }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let request = husker_api::ExecRequest {
            command: "true".into(),
            args: Vec::new(),
            working_dir: None,
            env: std::collections::HashMap::new(),
            secret_env: std::collections::HashMap::new(),
            connect_timeout_secs: None,
            timeout_secs: None,
        };

        let error = client.exec("demo", &request).await.unwrap_err();

        assert!(format!("{error:#}").contains("invalid response for VM 'demo'"));
        task.abort();
    }

    #[tokio::test]
    async fn exec_stream_delivers_capability_and_binary_events_in_order() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/exec/stream",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    let start = socket.recv().await.unwrap().unwrap();
                    let Message::Text(start) = start else {
                        panic!("expected text start event");
                    };
                    let start: WsExecInput = serde_json::from_str(&start).unwrap();
                    assert!(matches!(start, WsExecInput::Start { .. }));

                    for output in [
                        WsExecOutput::Started {
                            streaming: Some(false),
                            guest_protocol_version: Some(3),
                        },
                        WsExecOutput::Stdout {
                            data: husker_agent_proto::base64_encode(&[0, 0xff, b'\n']),
                        },
                        WsExecOutput::Stderr {
                            data: husker_agent_proto::base64_encode(b"warning"),
                        },
                        WsExecOutput::Exit { exit_code: 7 },
                    ] {
                        socket
                            .send(Message::Text(
                                serde_json::to_string(&output).unwrap().into(),
                            ))
                            .await
                            .unwrap();
                    }
                })
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let request = ExecRequest {
            command: "demo".into(),
            args: Vec::new(),
            working_dir: None,
            env: std::collections::HashMap::new(),
            secret_env: std::collections::HashMap::new(),
            connect_timeout_secs: None,
            timeout_secs: Some(30),
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);

        let exit = client
            .exec_stream("demo", &request, false, move |event| {
                captured.lock().unwrap().push(event);
                Ok(())
            })
            .await
            .unwrap();

        assert_eq!(exit, Some(7));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                DaemonExecEvent::Started {
                    streaming: Some(false),
                    guest_protocol_version: Some(3),
                },
                DaemonExecEvent::Stdout(vec![0, 0xff, b'\n']),
                DaemonExecEvent::Stderr(b"warning".to_vec()),
            ]
        );
        task.abort();
    }

    fn must_run_once() -> ExecRequest {
        ExecRequest {
            command: "must-run-once".into(),
            args: Vec::new(),
            working_dir: None,
            env: std::collections::HashMap::new(),
            secret_env: std::collections::HashMap::new(),
            connect_timeout_secs: None,
            timeout_secs: None,
        }
    }

    #[tokio::test]
    async fn missing_exec_stream_route_falls_back_before_command_submission() {
        let app = axum::Router::new();
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let mut delivered = false;

        let exit = client
            .exec_stream("demo", &must_run_once(), false, |_| {
                delivered = true;
                Ok(())
            })
            .await
            .unwrap();

        assert_eq!(exit, None);
        assert!(!delivered);
        task.abort();
    }

    /// A daemon that serves the envelope on every rejection answers a missing
    /// route with `route_not_found`; that is still "no such route", not an
    /// answer about the command, so the buffered fallback remains safe.
    #[tokio::test]
    async fn route_not_found_envelope_on_the_handshake_falls_back() {
        let app = axum::Router::new().fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "kind": "route_not_found",
                    "message": "no route for GET /v1/vms/demo/exec/stream",
                })),
            )
        });
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let exit = client
            .exec_stream("demo", &must_run_once(), false, |_| Ok(()))
            .await
            .unwrap();

        assert_eq!(exit, None);
        task.abort();
    }

    /// A 404 for the VM itself is the daemon's answer, not a missing route.
    /// Falling back would ask the same question over HTTP and get the same
    /// answer; the failure is returned with its kind and exit code intact.
    #[tokio::test]
    async fn refused_handshake_surfaces_the_daemon_failure_without_falling_back() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/exec/stream",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "kind": "vm_not_found",
                        "message": "VM 'demo' not found",
                    })),
                )
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let mut delivered = false;

        let error = client
            .exec_stream("demo", &must_run_once(), false, |_| {
                delivered = true;
                Ok(())
            })
            .await
            .unwrap_err();

        let failure = ApiFailure::from_error(&error);
        assert_eq!(failure.daemon_kind.as_deref(), Some("vm_not_found"));
        assert_eq!(failure.kind, CliErrorKind::NotFound);
        assert_eq!(failure.message, "VM 'demo' not found");
        assert!(!delivered);
        task.abort();
    }

    /// A proxy in front of an old daemon answers the missing route with its
    /// own page; a 404 whose body is not the envelope is still a missing route.
    #[tokio::test]
    async fn classify_handshake_reads_a_non_envelope_404_as_a_missing_route() {
        let response = tungstenite::http::Response::builder()
            .status(404)
            .body(Some(b"<html>not here</html>".to_vec()))
            .unwrap();
        assert!(matches!(
            classify_handshake(response, "VM 'demo'"),
            HandshakeRefusal::RouteMissing
        ));

        let response = tungstenite::http::Response::builder()
            .status(403)
            .body(None)
            .unwrap();
        let HandshakeRefusal::Refused(failure) = classify_handshake(response, "VM 'demo'") else {
            panic!("a 403 is the daemon's answer");
        };
        assert_eq!(failure.kind, CliErrorKind::PermissionDenied);
        assert_eq!(failure.message, "VM 'demo': 403 Forbidden");
    }

    /// The in-band error frame carries the REST envelope for the failure, and
    /// `status` files it under the kind the REST path would have produced.
    #[tokio::test]
    async fn exec_stream_error_frame_keeps_the_daemon_kind_and_status() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/exec/stream",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    let _start = socket.recv().await.unwrap().unwrap();
                    let output = WsExecOutput::Error {
                        kind: Some("invalid_state".into()),
                        message: "VM 'demo' is stopped, expected running".into(),
                        hint: Some("start the VM first".into()),
                        status: Some(409),
                    };
                    socket
                        .send(Message::Text(
                            serde_json::to_string(&output).unwrap().into(),
                        ))
                        .await
                        .unwrap();
                })
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let error = client
            .exec_stream("demo", &must_run_once(), false, |_| Ok(()))
            .await
            .unwrap_err();

        let failure = ApiFailure::from_error(&error);
        assert_eq!(failure.daemon_kind.as_deref(), Some("invalid_state"));
        assert_eq!(failure.kind, CliErrorKind::Conflict);
        assert_eq!(failure.hint.as_deref(), Some("start the VM first"));
        assert_eq!(failure.message, "VM 'demo' is stopped, expected running");
        task.abort();
    }

    /// A frame from a daemon older than the typed contract carries only the
    /// message; it stays a general failure instead of inventing a kind.
    #[test]
    fn from_frame_without_status_is_a_general_failure() {
        let failure = ApiFailure::from_frame(None, "exec failed".into(), None, None);
        assert_eq!(failure.kind, CliErrorKind::Error);
        assert!(failure.daemon_kind.is_none());
        assert_eq!(
            ApiFailure::from_frame(None, "denied".into(), None, Some(403)).kind,
            CliErrorKind::PermissionDenied
        );
        assert_eq!(
            ApiFailure::from_frame(
                Some("invalid_argument".into()),
                "bad".into(),
                None,
                Some(400)
            )
            .kind,
            CliErrorKind::InvalidUsage
        );
    }

    /// A chunked upload is a burst by construction, so the daemon's own rate
    /// limiter is the thing most likely to reject it. The limiter rejects
    /// before the handler runs, so the request never happened and re-sending it
    /// is the correct response: the transfer slows down instead of the job
    /// dying halfway through.
    #[tokio::test]
    async fn a_rate_limited_request_is_re_sent_rather_than_failing_the_command() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        let app = axum::Router::new().route(
            "/v1/vms/demo/files/write",
            axum::routing::post(move || {
                let counted = Arc::clone(&counted);
                async move {
                    let attempt = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if attempt == 0 {
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(axum::http::header::RETRY_AFTER, "0")],
                            Json(json!({
                                "kind": "rate_limited",
                                "message": "too many requests to sensitive endpoint",
                            })),
                        )
                            .into_response();
                    }
                    Json(json!({ "bytes_written": 5 })).into_response()
                }
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let request = WriteFileRequest {
            path: "/tmp/result".into(),
            data: husker_agent_proto::base64_encode(b"hello"),
            mode: None,
            append: false,
            connect_timeout_secs: None,
        };

        let response = client.write_file("demo", &request).await.unwrap();

        assert_eq!(response.bytes_written, 5);
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the rejected attempt is re-sent exactly once"
        );
        task.abort();
    }

    /// Backpressure that never lets up is a real failure, and waiting on it
    /// forever hides that from whoever is watching the job.
    #[tokio::test]
    async fn a_permanently_rate_limited_daemon_is_reported_rather_than_retried_forever() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        let app = axum::Router::new().route(
            "/v1/vms/demo/files/write",
            axum::routing::post(move || {
                let counted = Arc::clone(&counted);
                async move {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(axum::http::header::RETRY_AFTER, "0")],
                        Json(json!({
                            "kind": "rate_limited",
                            "message": "too many requests to sensitive endpoint",
                        })),
                    )
                }
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let request = WriteFileRequest {
            path: "/tmp/result".into(),
            data: husker_agent_proto::base64_encode(b"hello"),
            mode: None,
            append: false,
            connect_timeout_secs: None,
        };

        let error = client.write_file("demo", &request).await.unwrap_err();

        assert!(
            format!("{error:#}").contains("too many requests"),
            "the daemon's own refusal survives the retries: {error:#}"
        );
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            RATE_LIMIT_MAX_ATTEMPTS as usize,
            "retries are bounded"
        );
        task.abort();
    }

    /// A handler's 429 is the daemon's answer about its state (the host
    /// memory reserve, the VM limit, job capacity), not backpressure: it comes
    /// without `Retry-After`, and re-sending it only delays the refusal.
    #[tokio::test]
    async fn a_handler_refusal_is_returned_at_once_rather_than_re_sent() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        let app = axum::Router::new().route(
            "/v1/vms",
            axum::routing::post(move || {
                let counted = Arc::clone(&counted);
                async move {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "kind": "host_memory_reserve",
                            "message": "VMM error: insufficient host memory: 9454 MiB available, \
                                        12032 MiB required including VM commitments and host reserve",
                        })),
                    )
                }
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let started = std::time::Instant::now();
        let response = client
            .send(
                client
                    .post("/v1/vms")
                    .json(&json!({ "name": "big", "mem_size_mib": 8192 })),
            )
            .await
            .unwrap();
        let failure = client.error(response, "VM 'big'").await;

        assert_eq!(failure.daemon_kind.as_deref(), Some("host_memory_reserve"));
        assert!(failure.message.contains("insufficient host memory"));
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the refusal is sent once"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "and reported without a backoff wait: {:?}",
            started.elapsed()
        );
        task.abort();
    }

    #[test]
    fn rate_limit_delay_prefers_the_daemons_own_deadline() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "7".parse().unwrap());

        assert_eq!(rate_limit_delay(&headers, 1), Duration::from_secs(7));
        assert_eq!(
            rate_limit_delay(&headers, 5),
            Duration::from_secs(7),
            "the daemon's deadline does not drift with the attempt count"
        );
    }

    #[test]
    fn rate_limit_delay_backs_off_when_the_deadline_is_unreadable() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "soon".parse().unwrap());

        let first = rate_limit_delay(&headers, 1);
        let second = rate_limit_delay(&headers, 2);
        assert!(
            second > first,
            "an unguided retry backs off: {first:?} then {second:?}"
        );
        assert_eq!(
            rate_limit_delay(&headers, 30),
            RATE_LIMIT_MAX_DELAY,
            "and is capped rather than growing without bound"
        );
    }

    #[test]
    fn rate_limit_delay_never_becomes_a_tight_loop() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "0".parse().unwrap());
        assert_eq!(rate_limit_delay(&headers, 1), RATE_LIMIT_MIN_DELAY);

        headers.insert(
            reqwest::header::RETRY_AFTER,
            "not a number".parse().unwrap(),
        );
        assert!(
            rate_limit_delay(&headers, 1) >= RATE_LIMIT_MIN_DELAY,
            "an unreadable header falls back to the backoff, never to no wait"
        );
    }

    #[tokio::test]
    async fn file_write_rejects_a_partial_success() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/files/write",
            axum::routing::post(|| async { Json(json!({ "bytes_written": 2 })) }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let request = WriteFileRequest {
            path: "/tmp/result".into(),
            data: husker_agent_proto::base64_encode(b"hello"),
            mode: None,
            append: false,
            connect_timeout_secs: None,
        };

        let error = client.write_file("demo", &request).await.unwrap_err();

        assert!(format!("{error:#}").contains("reported writing 2 of 5 bytes"));
        task.abort();
    }

    /// A payload that fits one request takes the direct path, which has to
    /// carry the caller's agent wait like the chunked path does: `cp` relies
    /// on it for every file size.
    #[tokio::test]
    async fn a_single_request_write_carries_the_callers_agent_wait() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&writes);
        let app = axum::Router::new().route(
            "/v1/vms/demo/files/write",
            axum::routing::post(
                move |ExtractJson(request): ExtractJson<serde_json::Value>| {
                    let captured = Arc::clone(&captured);
                    async move {
                        captured.lock().unwrap().push(request);
                        Json(json!({ "bytes_written": 5 }))
                    }
                },
            ),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let bytes = client
            .write_file_bytes(
                "demo",
                "/tmp/hosts",
                bytes::Bytes::from_static(b"hello"),
                Some(0o644),
                Some(5),
            )
            .await
            .unwrap();

        assert_eq!(bytes, 5);
        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1, "a small payload is one request");
        assert_eq!(writes[0]["path"], "/tmp/hosts");
        assert_eq!(writes[0]["append"], false);
        assert_eq!(writes[0]["mode"], 0o644);
        assert_eq!(writes[0]["connect_timeout_secs"], 5);
        task.abort();
    }

    #[tokio::test]
    async fn complete_file_write_chunks_large_payloads_in_order() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&writes);
        let app = axum::Router::new()
            .route(
                "/v1/vms/demo/guest-info",
                get(|| async {
                    Json(json!({
                        "ipv4": [],
                        "protocol_version": husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND,
                    }))
                }),
            )
            .route(
                "/v1/vms/demo/files/write",
                axum::routing::post(
                    move |ExtractJson(request): ExtractJson<serde_json::Value>| {
                        let captured = Arc::clone(&captured);
                        async move {
                            let len = husker_agent_proto::base64_decode(
                                request["data"].as_str().unwrap(),
                            )
                            .unwrap()
                            .len();
                            captured.lock().unwrap().push(request);
                            Json(json!({ "bytes_written": len }))
                        }
                    },
                ),
            );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let data = vec![0x5a; FILE_WRITE_CHUNK_BYTES + 17];

        let bytes = client
            .write_file_bytes(
                "demo",
                "/tmp/archive.tar.gz",
                data.clone().into(),
                Some(0o600),
                Some(9),
            )
            .await
            .unwrap();

        assert_eq!(bytes, data.len() as u64);
        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0]["path"], "/tmp/archive.tar.gz");
        assert_eq!(writes[0]["append"], false);
        assert_eq!(writes[1]["append"], true);
        assert_eq!(writes[0]["mode"], 0o600);
        assert_eq!(
            writes[0]["connect_timeout_secs"], 9,
            "the first chunk carries the caller's agent wait"
        );
        assert_eq!(
            writes[1]["connect_timeout_secs"], 9,
            "a later chunk carries the same agent wait"
        );
        assert_eq!(
            husker_agent_proto::base64_decode(writes[0]["data"].as_str().unwrap())
                .unwrap()
                .len(),
            FILE_WRITE_CHUNK_BYTES
        );
        assert_eq!(
            husker_agent_proto::base64_decode(writes[1]["data"].as_str().unwrap())
                .unwrap()
                .len(),
            17
        );
        task.abort();
    }

    #[tokio::test]
    async fn complete_file_write_refuses_large_payload_for_legacy_agent() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/guest-info",
            get(|| async {
                Json(json!({
                    "ipv4": [],
                    "protocol_version": husker_agent_proto::MIN_PROTOCOL_VERSION_FOR_APPEND - 1,
                }))
            }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);
        let data = vec![0; FILE_WRITE_CHUNK_BYTES + 1];

        let error = client
            .write_file_bytes(
                "demo",
                "/tmp/archive.tar.gz",
                data.clone().into(),
                None,
                None,
            )
            .await
            .unwrap_err();

        let message = format!("{error:#}");
        assert!(message.contains("protocol version"));
        assert!(message.contains("predates append support"));
        task.abort();
    }

    #[tokio::test]
    async fn port_forward_add_rejects_an_incomplete_success_payload() {
        let app = axum::Router::new().route(
            "/v1/vms/demo/ports",
            axum::routing::post(|| async { Json(json!({ "host_port": 49152 })) }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let error = client
            .add_port_forward("demo", 0, 8080, Some("127.0.0.1"))
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("invalid response for VM 'demo'"));
        task.abort();
    }

    #[tokio::test]
    async fn profiles_probe_does_not_disguise_a_malformed_success_as_unavailable() {
        let app = axum::Router::new().route(
            "/v1/profiles",
            get(|| async { Json(json!({ "profiles": "not-an-object" })) }),
        );
        let (base_url, task) = serve(app).await;
        let client = DaemonClient::new(base_url, None);

        let error = client.profiles().await.unwrap_err();

        assert!(format!("{error:#}").contains("invalid response for listing daemon profiles"));
        task.abort();
    }

    #[test]
    fn loopback_proxy_bypass_checks_parsed_host_not_prefix() {
        assert!(is_loopback_http("http://127.0.0.1:7777"));
        assert!(is_loopback_http("http://localhost:7777"));
        assert!(is_loopback_http("http://[::1]:7777"));
        assert!(!is_loopback_http("http://127.0.0.1.evil.com:7777"));
        assert!(!is_loopback_http("http://localhost.evil.com:7777"));
        assert!(!is_loopback_http("https://127.0.0.1:7777"));
    }
}

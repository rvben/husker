#[cfg(test)]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use husker_api::ExecRequest;
use husker_core::CheckStatus;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

mod bundle;
mod cli;
mod cli_contract;
mod config;
mod daemon;
mod daemon_client;
mod daemon_target;
mod desktop;
mod dev;
mod guest_file;
mod job;
mod macos;
mod schema;
mod vm_creation;

use crate::cli::*;
#[cfg(test)]
use crate::cli_contract::command_contract;
use crate::cli_contract::{CliErrorKind, guest_command_status, select_fields, structured_output};
use crate::config::*;
use crate::daemon::*;
use crate::daemon_client::{
    ApiFailure, DaemonClient, DaemonExecEvent, DaemonUnreachable, HandshakeRefusal,
    classify_handshake,
};
use crate::daemon_target::*;
use crate::guest_file::{GuestFile, read_guest_file};
use crate::schema::*;
use crate::vm_creation::{
    VmCreationIntent, VmRequestArgs, fetch_daemon_profiles, plan_vm_creation,
};
#[cfg(test)]
use crate::vm_creation::{apply_profile, daemon_to_profile, profile_to_daemon};

fn resolve_format(fmt: OutputFormat) -> OutputFormat {
    match fmt {
        OutputFormat::Auto => {
            if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                OutputFormat::Text
            } else {
                OutputFormat::Json
            }
        }
        other => other,
    }
}

/// Cut the page `husker list` prints from a daemon's `/v1/vms` response.
///
/// A daemon that pages returns only the requested VMs and reports the fleet
/// size in `X-Total-Count`. An older daemon ignores `limit` and `offset` and
/// returns every VM, so the page is cut here and the body length is the
/// fleet size.
fn vm_page(
    body: Vec<serde_json::Value>,
    fleet_size: Option<usize>,
    offset: usize,
    limit: usize,
) -> (Vec<serde_json::Value>, usize) {
    match fleet_size {
        Some(total) => (body, total),
        None => {
            let total = body.len();
            (body.into_iter().skip(offset).take(limit).collect(), total)
        }
    }
}

/// Commands without a finite JSON document keep text output when `auto` is
/// redirected. This is essential for daemon/service scripts: redirecting logs
/// must not silently turn `husker daemon` into an unsupported JSON invocation.
/// An explicit `--output json` is preserved and rejected by command dispatch.
fn resolve_command_format(format: OutputFormat, command: &Commands) -> OutputFormat {
    if format == OutputFormat::Auto && command_requires_text_output(command) {
        OutputFormat::Text
    } else {
        resolve_format(format)
    }
}

fn command_requires_text_output(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Daemon { .. }
            | Commands::Preview { .. }
            | Commands::Events { follow: true, .. }
            | Commands::Shell { .. }
            | Commands::Logs { follow: true, .. }
            | Commands::Setup { .. }
            | Commands::Completions { .. }
            | Commands::GuestAgent
    )
}

/// Why a command has no JSON document to print, so an explicit
/// `--output json` is refused up front rather than ignored or discovered
/// after a round trip. The hint names the way to get the data the caller
/// was after. Every command listed here is also one that
/// `command_requires_text_output` resolves to text under `auto`, so only an
/// explicit request ever reaches the refusal.
fn json_output_refusal(command: &Commands) -> Option<&'static str> {
    Some(match command {
        Commands::Daemon { .. } => {
            "the daemon serves HTTP and logs to stderr; it prints no document"
        }
        Commands::Shell { .. } => {
            "an interactive shell is a byte stream; use `exec --output json` for a structured result"
        }
        Commands::Setup {
            action: SetupAction::Storage { .. } | SetupAction::StorageConfig { .. },
        } => "storage setup reports its progress as text",
        Commands::Completions { .. } => "completions emit a shell script",
        Commands::GuestAgent => "the guest agent serves the host over vsock and prints nothing",
        Commands::Logs { follow: true, .. } => {
            "use --output text to follow, or drop --follow for a JSON snapshot"
        }
        Commands::Events { follow: true, .. } => {
            "use --output text to follow, or drop --follow and poll JSON pages with --after"
        }
        Commands::Preview { .. } => {
            "the preview prints its local URL and relays bytes until Ctrl-C; use --output text"
        }
        _ => return None,
    })
}

/// Fetch a diagnostics report from the daemon's `GET /v1/diagnostics` endpoint.
async fn fetch_diagnostics(
    daemon: &DaemonClient,
) -> anyhow::Result<husker_core::DiagnosticsReport> {
    daemon
        .execute_json(daemon.get("/v1/diagnostics"), "diagnostics")
        .await
}

/// Commands that act on THIS machine's filesystem rather than on the daemon, and
/// so cannot honour `--context`/`--api-url`. Returns the refusal message when the
/// command is host-local, `None` when it is safe against any target.
///
/// Without this, a host-local command run against a remote context reports success
/// while having written to the local machine, which is indistinguishable from
/// having done the remote work. Refusing is the only honest answer: the flag is
/// unsupported here, not silently ignored.
fn host_local_refusal(command: &Commands) -> Option<String> {
    match command {
        Commands::Setup {
            action: SetupAction::Storage { .. },
        } => Some("setup storage runs on the daemon host; ssh to it and run there".to_string()),
        Commands::Setup {
            action: SetupAction::StorageConfig { .. },
        } => Some(
            "setup storage-config edits THIS machine's config file and cannot target a remote \
             daemon; run it on the daemon host"
                .to_string(),
        ),
        Commands::Macos { .. } => Some(
            "macos commands manage images in THIS machine's husker data dir and cannot target a \
             remote context; run them on the Mac that runs the daemon"
                .to_string(),
        ),
        Commands::Image {
            action: ImageAction::Pull { .. },
        } => {
            let config = load_config(None);
            Some(format!(
                "image pull downloads into THIS machine's husker data dir and cannot target a \
                 remote context; ssh to the daemon host and run it there (destinations: {}, {})",
                config.default_kernel.display(),
                config.default_rootfs.display(),
            ))
        }
        _ => None,
    }
}

/// Map a diagnostics report to a process exit code: 1 on any hard failure,
/// 0 otherwise (warnings are reported but do not fail).
/// The `daemon` object of `husker version -o json`, from the daemon's
/// `/v1/health` answer. `vms_total` and `vms_running` are null when the daemon
/// could not read its state store, which stays distinct from an empty fleet.
/// `agent` is copied only when the daemon reported it: null means the daemon
/// embeds no agent, and a missing key means a daemon too old to say.
fn daemon_version_json(health: &serde_json::Value) -> serde_json::Value {
    let counts = health["vms"]["total"]
        .as_u64()
        .zip(health["vms"]["running"].as_u64());
    let mut daemon = serde_json::json!({
        "version": health["version"].as_str().unwrap_or("unknown"),
        "vms_total": counts.map(|(total, _)| total),
        "vms_running": counts.map(|(_, running)| running),
    });
    if let Some(agent) = health.get("agent") {
        daemon["agent"] = agent.clone();
    }
    daemon
}

/// The text lines `husker version` prints for a daemon object built by
/// [`daemon_version_json`].
fn daemon_version_lines(daemon: &serde_json::Value) -> Vec<String> {
    let version = daemon["version"].as_str().unwrap_or("unknown");
    let mut lines = vec![
        match (daemon["vms_total"].as_u64(), daemon["vms_running"].as_u64()) {
            (Some(total), Some(running)) => {
                format!("daemon {version} ({total} VMs, {running} running)")
            }
            _ => format!("daemon {version} (VM counts unavailable)"),
        },
    ];
    match daemon.get("agent") {
        Some(serde_json::Value::Null) => lines.push("agent  none embedded".into()),
        Some(agent) => lines.push(format!(
            "agent  sha256 {}, protocol {}",
            agent["sha256"].as_str().unwrap_or("unknown"),
            agent["protocol"]
        )),
        None => {}
    }
    lines
}

fn doctor_exit_code(report: &husker_core::DiagnosticsReport) -> i32 {
    if report.has_failure() {
        exit_code::GENERAL
    } else {
        0
    }
}

/// The bracketed tag a text rendering gives a check: a failure stands out in
/// capitals, and every tag has the same width so the names line up.
fn status_tag(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Ok => "ok  ",
        CheckStatus::Warn => "warn",
        CheckStatus::Fail => "FAIL",
    }
}

/// Render a diagnostics report as `[ok/warn/FAIL] name: message` lines (text)
/// or the diagnostics JSON object (JSON format).
fn render_diagnostics(report: &husker_core::DiagnosticsReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        let report =
            structured_output("doctor", report).expect("doctor output must match its CLI contract");
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }
    for c in &report.checks {
        println!("[{}] {}: {}", status_tag(c.status), c.name, c.message);
    }
}

/// Expand a leading `~/` against $HOME (profile ssh_keys convenience).
fn expand_tilde(path: &Path) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

/// Read `KEY=VALUE` lines from each env file into `KEY=VALUE` strings, matching
/// the format of repeated `-e/--env` flags. Blank lines and `#` comments are
/// skipped, a leading `export ` is tolerated, and the key is trimmed. A line
/// without `=` is an error so a malformed file fails loudly rather than silently
/// dropping a secret. Values are taken verbatim (no quote stripping or
/// interpolation), matching `docker --env-file`.
fn load_env_files(paths: &[PathBuf]) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for path in paths {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("reading env file {}", path.display()))?;
        for (idx, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (key, value) = line.split_once('=').ok_or_else(|| {
                anyhow::anyhow!(
                    "{}:{}: expected KEY=VALUE, got `{raw}`",
                    path.display(),
                    idx + 1
                )
            })?;
            let key = key.trim();
            if key.is_empty() {
                anyhow::bail!("{}:{}: empty key in `{raw}`", path.display(), idx + 1);
            }
            out.push(format!("{key}={value}"));
        }
    }
    Ok(out)
}

/// Combine `--env-file` contents with `-e/--env` flags. File entries come first
/// so an explicit `-e` overrides the same key in a file (consumers resolve env
/// last-wins).
fn merge_env(env_files: &[PathBuf], env_flags: Vec<String>) -> anyhow::Result<Vec<String>> {
    let mut merged = load_env_files(env_files)?;
    merged.extend(env_flags);
    Ok(merged)
}

/// Where to look next for a failure of a VM the job has destroyed since.
pub(crate) const JOB_DESTROYED_VM_HINT: &str = "the job destroyed its VM and the full console \
     with it; re-run with --keep to inspect them";

/// What the guest serial console says about a VM that never became ready, so
/// a `job` or `run` that times out waiting for boot is diagnosable without
/// the user knowing to reach for `husker logs`. The console tail is evidence
/// and belongs in the failure message; the remedy is a hint, worded for
/// whether the VM still exists when the user reads it.
#[derive(Debug, Clone)]
pub(crate) struct BootDiagnosis {
    name: String,
    /// The last lines of the guest serial console, when it has any.
    pub(crate) console_tail: Option<String>,
}

impl BootDiagnosis {
    /// The console tail as a block to append to a failure message, empty
    /// when the console had no output.
    pub(crate) fn console_block(&self) -> String {
        self.console_tail
            .as_deref()
            .map(|tail| format!("\n--- guest serial console (tail) ---\n{tail}"))
            .unwrap_or_default()
    }

    /// Where to look next while the VM exists.
    pub(crate) fn hint(&self) -> String {
        let name = &self.name;
        self.with_remedy(match self.console_tail {
            Some(_) => {
                format!("run `husker logs --source serial {name}` for the full guest console")
            }
            None => format!(
                "the guest serial console has no output yet; \
                 run `husker logs --source serial {name}` to inspect it"
            ),
        })
    }

    /// Where to look next once a job has destroyed the VM, whose log went
    /// with it.
    pub(crate) fn hint_after_job_destroyed_vm(&self) -> String {
        self.with_remedy(
            match self.console_tail {
                Some(_) => JOB_DESTROYED_VM_HINT,
                None => {
                    "the guest serial console had no output, and the job destroyed its VM; \
                     re-run with --keep to inspect it"
                }
            }
            .into(),
        )
    }

    /// Append the remedy the console itself names, such as for a kernel
    /// module mismatch.
    fn with_remedy(&self, mut hint: String) -> String {
        if let Some(remedy) = self
            .console_tail
            .as_deref()
            .and_then(husker_core::boot_console_hint)
        {
            hint.push_str("; ");
            hint.push_str(remedy);
        }
        hint
    }
}

/// Best-effort: an unreachable or empty console yields a diagnosis that
/// says so rather than a failure of its own.
pub(crate) async fn boot_diagnosis(daemon: &DaemonClient, name: &str) -> BootDiagnosis {
    let path = format!("/v1/vms/{name}/logs?source=serial&tail=20");
    let body = match daemon.try_send(daemon.get(path)).await {
        Ok(resp) if resp.status().is_success() => resp.text().await.unwrap_or_default(),
        _ => String::new(),
    };
    let tail = body.trim_end();
    BootDiagnosis {
        name: name.to_string(),
        console_tail: (!tail.is_empty()).then(|| tail.to_string()),
    }
}

/// The failure for a VM that did not report ready within `timeout`. The guest
/// may still be booting, so the hint points at a longer wait and the console.
fn ready_timeout(name: &str, timeout: std::time::Duration) -> ApiFailure {
    ApiFailure::with_kind(
        CliErrorKind::Timeout,
        format!(
            "timed out after {}s waiting for VM '{name}' to become ready",
            timeout.as_secs()
        ),
        Some(format!(
            "the guest may still be booting; re-run with a longer --timeout, \
             or inspect `husker logs --source serial {name}`"
        )),
    )
}

/// Parse a `--add-host name:ip` value into `(hostname, ip)`. The split is on the
/// FIRST `:` so IPv6 addresses (which contain colons) work
/// (`db:2001:db8::1` -> `("db", "2001:db8::1")`); the IP must parse.
fn parse_add_host(spec: &str) -> anyhow::Result<(String, String)> {
    let (host, ip) = spec
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("--add-host expects name:ip, got `{spec}`"))?;
    let host = host.trim();
    let ip = ip.trim();
    if host.is_empty() {
        anyhow::bail!("--add-host has an empty hostname in `{spec}`");
    }
    ip.parse::<std::net::IpAddr>()
        .map_err(|_| anyhow::anyhow!("--add-host `{spec}` has an invalid IP `{ip}`"))?;
    Ok((host.to_string(), ip.to_string()))
}

/// Parse a `--secret` value into `(env_var_name, secret_name)`. Accepts bare
/// `NAME` (the secret is exposed under its own name) or `ENVVAR=secret-name`
/// (renamed). The split is on the first `=`.
fn parse_secret_ref(spec: &str) -> anyhow::Result<(String, String)> {
    match spec.split_once('=') {
        Some((env_var, name)) => {
            let env_var = env_var.trim();
            let name = name.trim();
            if env_var.is_empty() || name.is_empty() {
                anyhow::bail!("--secret expects NAME or ENVVAR=secret-name, got `{spec}`");
            }
            Ok((env_var.to_string(), name.to_string()))
        }
        None => {
            let name = spec.trim();
            if name.is_empty() {
                anyhow::bail!("--secret expects a secret name");
            }
            Ok((name.to_string(), name.to_string()))
        }
    }
}

/// Build the `secret_env` request map (env-var name -> stored secret name) from
/// repeated `--secret` flags. The daemon resolves each name to its value; the
/// CLI never sees plaintext.
fn build_secret_env(specs: &[String]) -> anyhow::Result<std::collections::HashMap<String, String>> {
    let mut map = std::collections::HashMap::new();
    for spec in specs {
        let (env_var, name) = parse_secret_ref(spec)?;
        map.insert(env_var, name);
    }
    Ok(map)
}

/// Validate `--dns` values as IP addresses, returning them unchanged.
fn validate_dns(dns: &[String]) -> anyhow::Result<()> {
    for d in dns {
        d.parse::<std::net::IpAddr>()
            .map_err(|_| anyhow::anyhow!("--dns `{d}` is not a valid IP address"))?;
    }
    Ok(())
}

/// `/etc/resolv.conf` contents for the given nameservers (one per line).
fn render_resolv_conf(dns: &[String]) -> String {
    dns.iter().map(|s| format!("nameserver {s}\n")).collect()
}

/// Merge `host -> ip` entries into existing `/etc/hosts` content, appending any
/// pair not already present (idempotent). Returns the new file content.
fn merge_etc_hosts(existing: &str, additions: &[(String, String)]) -> String {
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for (host, ip) in additions {
        let already = existing.lines().any(|l| {
            let mut toks = l.split_whitespace();
            toks.next() == Some(ip.as_str()) && toks.any(|t| t == host)
        });
        if !already {
            out.push_str(&format!("{ip}\t{host}\n"));
        }
    }
    out
}

/// Apply per-VM DNS and host entries by writing `/etc/resolv.conf` (replacing it
/// with `--dns` nameservers) and merging `--add-host` entries into `/etc/hosts`,
/// both via the guest file API. Scoped to this VM only - no daemon-wide change.
pub(crate) async fn apply_dns_hosts(
    daemon: &DaemonClient,
    name: &str,
    dns: &[String],
    add_host: &[(String, String)],
) -> anyhow::Result<()> {
    if !dns.is_empty() {
        write_guest_file(
            daemon,
            name,
            "/etc/resolv.conf",
            render_resolv_conf(dns).as_bytes(),
        )
        .await?;
    }
    if !add_host.is_empty() {
        let existing = read_guest_file_or_empty(daemon, name, "/etc/hosts")
            .await
            .unwrap_or_default();
        let merged = merge_etc_hosts(&existing, add_host);
        write_guest_file(daemon, name, "/etc/hosts", merged.as_bytes()).await?;
    }
    Ok(())
}

/// Poll a VM's `/ready` endpoint until it reports ready or the deadline passes.
/// Returns `Ok(true)` when ready, `Ok(false)` on timeout, and `Err` if the VM is
/// gone or the daemon errors.
pub(crate) async fn wait_for_vm_ready(
    daemon: &DaemonClient,
    name: &str,
    timeout: std::time::Duration,
) -> anyhow::Result<bool> {
    let deadline = std::time::Instant::now() + timeout;
    let mut backoff = std::time::Duration::from_millis(25);
    loop {
        let response = match daemon.ready(name).await {
            Ok(response) => response,
            Err(error) => {
                // A guest that ended its own boot leaves the VM stopped, and
                // the reason is on its console: attach it to the refusal.
                // Other refusals (a suspended VM, say) did not fail a boot.
                let mut failure = ApiFailure::from_error(&error);
                if failure.refused_vm_state() != Some("stopped") {
                    return Err(error);
                }
                failure.attach_boot(boot_diagnosis(daemon, name).await);
                return Err(failure.into());
            }
        };
        if response.ready {
            return Ok(true);
        }
        let now = std::time::Instant::now();
        if now + backoff >= deadline {
            return Ok(false);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(2));
    }
}

/// Write `data` to `path` inside a VM via the guest file API.
async fn write_guest_file(
    daemon: &DaemonClient,
    name: &str,
    path: &str,
    data: &[u8],
) -> anyhow::Result<()> {
    daemon
        .write_file_bytes(name, path, bytes::Bytes::copy_from_slice(data), None, None)
        .await
        .with_context(|| format!("writing {path}"))?;
    Ok(())
}

/// Read `path` from a VM via the guest file API, returning an empty string if the
/// file does not exist yet (so a fresh `/etc/hosts` merges cleanly).
async fn read_guest_file_or_empty(
    daemon: &DaemonClient,
    name: &str,
    path: &str,
) -> anyhow::Result<String> {
    let result = match daemon.read_file(name, path, 0, None, None).await? {
        crate::daemon_client::FileReadOutcome::Read(result) => result,
        crate::daemon_client::FileReadOutcome::Failed { .. } => return Ok(String::new()),
    };
    Ok(String::from_utf8_lossy(&result.bytes).into_owned())
}

/// The token a client sends. A blank `api_token` in the config file or in
/// HUSKER_API_TOKEN is not a credential (the daemon refuses to start with one),
/// so a client holding one sends no header rather than `Bearer` and nothing.
fn resolve_api_token(cli_api_token: Option<String>, config_path: Option<&Path>) -> Option<String> {
    cli_api_token
        .or_else(|| load_config(config_path).api_token)
        .filter(|token| !token.trim().is_empty())
}

#[cfg(test)]
fn render_output<T: Serialize>(format: OutputFormat, value: &T, text: impl AsRef<str>) -> String {
    if resolve_format(format) == OutputFormat::Json {
        serde_json::to_string_pretty(value).expect("json serialization should succeed")
    } else {
        text.as_ref().to_string()
    }
}

fn print_output<T: Serialize>(format: OutputFormat, value: &T, text: impl AsRef<str>) {
    if resolve_format(format) == OutputFormat::Json {
        let value = serde_json::to_value(value).expect("JSON output must serialize");
        let path = command_path_for_output(&value)
            .expect("structured output must identify one CLI command contract");
        let value = structured_output(path, &value).expect("structured output must match clispec");
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("JSON output must serialize")
        );
    } else {
        println!("{}", text.as_ref());
    }
}

fn command_path_for_output(value: &serde_json::Value) -> Option<&'static str> {
    if let Some(action) = value.get("action").and_then(serde_json::Value::as_str) {
        return COMMAND_CONTRACTS
            .iter()
            .find(|contract| contract.path.replace(' ', "-") == action)
            .map(|contract| contract.path);
    }
    if value.get("items").is_some() {
        Some("list")
    } else if value.get("contexts").is_some() {
        Some("context list")
    } else if value.get("current").is_some() {
        Some("context show")
    } else {
        None
    }
}

fn exit_with_error(format: OutputFormat, error: impl Into<ApiFailure>) -> ! {
    let err = error.into();
    // The structured error envelope is always written to stderr as the last line.
    // Human-readable text mode also puts errors on stderr (no stdout pollution).
    let structured = render_error_envelope(err.kind.name(), &err.message, err.hint.as_deref());
    if resolve_format(format) == OutputFormat::Json {
        eprintln!("{structured}");
    } else {
        eprintln!("Error: {}", err.message);
        if let Some(hint) = &err.hint {
            eprintln!("hint: {hint}");
        }
        eprintln!("{structured}");
    }
    std::process::exit(err.kind.exit_code());
}

/// Gate a destructive command on confirmation: a no-op when `yes` is set;
/// otherwise prompt when stdin is a TTY, or refuse (`confirmation_required`)
/// when it is not. A prompt answered anything but yes refuses too
/// (`confirmation_declined`): the command did not run, so it must not exit
/// as if it had. Shared by every destructive command so they behave alike.
fn require_confirmation(prompt: &str, yes: bool, format: OutputFormat) {
    use std::io::IsTerminal;
    if yes {
        return;
    }
    if !std::io::stdin().is_terminal() {
        exit_with_error(format, confirmation_required(prompt));
    }
    eprint!("{prompt} [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).ok();
    // On a terminal the echoed Enter ends the prompt line. A captured stderr
    // sees no echo, so end it here or the error envelope that must be the
    // last line would share it with the prompt.
    if !std::io::stderr().is_terminal() {
        eprintln!();
    }
    if !confirms(&answer) {
        exit_with_error(format, confirmation_declined(prompt));
    }
}

/// Whether a line typed at a `[y/N]` prompt is a yes. Anything else, an empty
/// line and end of input included, keeps the default of no.
fn confirms(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// The refusal for a confirmation gate reached without a terminal to ask on.
fn confirmation_required(prompt: &str) -> ApiFailure {
    ApiFailure::with_kind(
        CliErrorKind::ConfirmationRequired,
        format!("{prompt} requires confirmation"),
        Some("Re-run with --yes to confirm.".into()),
    )
}

/// The refusal for a prompt the operator answered no (or left empty).
fn confirmation_declined(prompt: &str) -> ApiFailure {
    ApiFailure::with_kind(
        CliErrorKind::ConfirmationDeclined,
        format!(
            "{} was not confirmed; nothing was changed",
            prompt.trim_end_matches('?')
        ),
        Some("Answer y at the prompt, or re-run with --yes.".into()),
    )
}

/// Bytes available to a non-privileged writer on the fs backing `path`.
fn available_bytes_for(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Total apparent size of `path` (best-effort recursive sum; 0 if unreadable).
fn dir_usage_bytes(path: &Path) -> u64 {
    fn walk(p: &Path, acc: &mut u64) {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                let Ok(ft) = e.file_type() else { continue };
                if ft.is_dir() {
                    walk(&e.path(), acc);
                } else if let Ok(m) = e.metadata() {
                    *acc += m.len();
                }
            }
        }
    }
    let mut acc = 0;
    walk(path, &mut acc);
    acc
}

/// Whether an executable is on PATH (with an execute bit).
fn which_on_path(name: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|d| {
                let p = d.join(name);
                std::fs::metadata(&p)
                    .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Derive a default catalog image name from an OCI reference: the last path
/// component with its tag, sanitized (e.g. `alpine:3.20` -> `alpine-3.20`,
/// `ghcr.io/o/img:v1` -> `img-v1`).
///
/// An `oci://` prefix yields the same name as the bare reference: the scheme
/// ends in `/`, so the `rsplit` below already drops it. That matters because
/// `image list` reports `source_path` as `oci://<ref>` and users feed it back
/// to `import-oci`; it is enforced by
/// `oci_scheme_does_not_reach_the_default_image_name` rather than left to the
/// reader to re-derive.
fn oci_default_image_name(reference: &str) -> String {
    let last = reference.rsplit('/').next().unwrap_or(reference);
    let name: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    // Cap the slug well under the catalog's 64-char resource-name limit, so a
    // digest reference (`repo@sha256:<64 hex>`) still yields a valid name.
    let capped: String = name.trim_matches('-').chars().take(48).collect();
    let trimmed = capped.trim_matches('-');
    if trimmed.is_empty() {
        "oci-image".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Compatibility helper for focused body tests. Production commands use the
/// complete intent-to-plan seam; this keeps the existing request assertions on
/// the same resolver without recreating its policy in `main.rs`.
#[cfg(test)]
fn build_vm_request_body(
    name: &str,
    args: VmRequestArgs,
    profile: Option<&str>,
    profiles: &std::collections::HashMap<String, Profile>,
    origins: &std::collections::HashMap<String, ProfileOrigin>,
    config: &Config,
    output: OutputFormat,
) -> anyhow::Result<serde_json::Value> {
    let built =
        crate::vm_creation::build_vm_request(name, args, profile, profiles, origins, config)?;
    for diagnostic in &built.diagnostics {
        diagnostic.report(output);
    }
    Ok(serde_json::to_value(built.body)?)
}
#[tokio::main]
async fn main() {
    // Diagnostics go to stderr. Stdout carries the command's result, which
    // under `--output json` is one document the caller parses whole, so a log
    // line ahead of it would break the document. Colour only when stderr is a
    // terminal, so a captured log (a journal, a redirected file) stays plain.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("husker=info".parse().expect("static directive")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    // Use try_parse so clap parse errors go through our structured-error
    // envelope instead of clap's plain-text error printer.
    // Help and version display are let through unchanged (they print and exit 0).
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                // Let clap print help/version normally and exit 0.
                e.exit();
            }
            // For genuine parse errors, emit human-readable text then the
            // structured envelope as the last line of stderr.
            let output = resolve_format(OutputFormat::Auto);
            let msg = e.render().to_string();
            if output == OutputFormat::Json {
                let structured = render_error_envelope("invalid_usage", &msg, None);
                eprintln!("{structured}");
            } else {
                eprint!("{msg}");
                let structured = render_error_envelope("invalid_usage", &msg, None);
                eprintln!("{structured}");
            }
            // Use the exit code clap computed (normally 2 for usage errors).
            std::process::exit(e.exit_code());
        }
    };
    let output = resolve_command_format(cli.output, &cli.command);
    exit_quietly_when_stdout_closes(&cli.command);
    if let Err(e) = run(cli).await {
        // A daemon failure that travelled through `?` keeps its kind and exit
        // code, a connection failure carries the DaemonUnreachable marker, and
        // everything else is a generic client error. Rendered in the requested
        // format so `--output json` callers always get parseable errors.
        exit_with_error(output, ApiFailure::from_error(&e));
    }
}

/// Rust starts every program with SIGPIPE ignored, so a write to a pipe whose
/// reader has gone away fails with EPIPE instead of ending the process, and
/// `println!` turns that failure into a panic. For a client command the
/// failure carries no information: the reader (a `head`, a pager that was
/// closed) chose to stop listening, and the conventional answer is to stop as
/// quietly as `cat` does. Restoring the default disposition does that for
/// every write at once.
///
/// Three commands keep the ignored disposition. The daemon and the guest agent
/// serve sockets and child pipes for as long as they live, so a vanished
/// reader must stay an error on that one stream. A job owns a VM it has
/// promised to destroy, so a broken pipe must reach its cleanup as an error
/// rather than end the process before it.
fn exit_quietly_when_stdout_closes(command: &Commands) {
    if matches!(
        command,
        Commands::Daemon { .. } | Commands::GuestAgent | Commands::Job { .. }
    ) {
        return;
    }
    // SAFETY: SIG_DFL installs no handler, so no code of ours can run in a
    // signal context; the call only changes the process's SIGPIPE disposition.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let Cli {
        config: config_path,
        api_url,
        context,
        api_token: cli_api_token,
        output: raw_output,
        command,
    } = cli;
    // Resolve Auto once, taking commands with streaming/text-only output into
    // account before downstream branches compare the selected format.
    let output = resolve_command_format(raw_output, &command);

    // Context management is local-only; handle it before resolving a daemon URL.
    if let Commands::Bundle { action } = command {
        anyhow::ensure!(
            api_url.is_none() && context.is_none(),
            "bundle commands operate locally; omit --context and --api-url (and their environment variables)"
        );
        return bundle::run(action, output);
    }
    if let Commands::Context { action } = command {
        return context_command(action, output);
    }
    if output == OutputFormat::Json
        && let Some(hint) = json_output_refusal(&command)
    {
        exit_with_error(
            output,
            ApiFailure::with_kind(
                CliErrorKind::InvalidUsage,
                "this command does not support --output json; use text output",
                Some(hint.into()),
            ),
        );
    }
    // Inside a macOS guest this binary is the guest agent; it needs no config,
    // context or daemon.
    if matches!(command, Commands::GuestAgent) {
        return husker_agent::serve::serve().await;
    }

    // These commands are entirely local and must not resolve a saved context,
    // validate a remote URL, or establish an SSH tunnel.
    if let Commands::Config { action } = command {
        return match action {
            ConfigAction::Check => check_config(config_path.as_deref(), output),
        };
    }
    if let Commands::Setup {
        action: SetupAction::StorageConfig { state_dir },
    } = &command
    {
        // A saved default context says nothing about this file, but a daemon
        // named on the command line does.
        if (api_url.is_some() || context.is_some())
            && !ResolvedDaemonTarget::resolve(
                api_url.as_deref(),
                context.as_deref(),
                &load_contexts(),
            )?
            .is_local()
            && let Some(msg) = host_local_refusal(&command)
        {
            exit_with_error(output, msg);
        }
        let config_file = resolve_config_path(config_path.as_deref());
        husker::storage_setup::record_storage_config(&config_file, state_dir)?;
        println!(
            "recorded state_dir and storage_volume in {}",
            config_file.display()
        );
        return Ok(());
    }
    if matches!(command, Commands::Schema) {
        let schema = structured_output("schema", &build_cli_schema())?;
        println!(
            "{}",
            serde_json::to_string_pretty(&schema).expect("schema serializes")
        );
        return Ok(());
    }
    if matches!(command, Commands::Capabilities) {
        let capabilities = serde_json::json!({
            "name": "husker",
            "version": env!("CARGO_PKG_VERSION"),
            "clispec": "0.3",
            "output": ["text", "json"],
            "features": ["schema", "pagination", "field selection", "read-only introspection"],
            "embedded_agent": husker::agent_embedded(),
            "shared_host": cfg!(all(target_os = "linux", feature = "linux-net")),
        });
        if output == OutputFormat::Json {
            println!(
                "{}",
                serde_json::to_string_pretty(&structured_output("capabilities", &capabilities)?)?
            );
        } else {
            println!(
                "husker {} - clispec 0.3; text/json output, pagination, field selection; embedded agent: {}",
                env!("CARGO_PKG_VERSION"),
                if husker::agent_embedded() {
                    "yes"
                } else {
                    "no"
                },
            );
        }
        return Ok(());
    }
    if let Commands::Completions { shell } = command {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let name = cli.get_name().to_string();
        clap_complete::generate(shell, &mut cli, name, &mut std::io::stdout());
        return Ok(());
    }

    // Starting the daemon is host-local and does not consume a client target.
    if let Commands::Daemon {
        listen,
        allow_remote,
    } = command
    {
        let mut config = load_config_strict(config_path.as_deref())?;
        if let Some(token) = cli_api_token {
            config.api_token = Some(token);
        }
        let auth = DaemonAuth::from_config(&config)?;
        validate_daemon_bind(listen, allow_remote, auth.api_token.is_some())?;
        return start_daemon(config, listen, auth).await;
    }

    let resolved_target =
        ResolvedDaemonTarget::resolve(api_url.as_deref(), context.as_deref(), &load_contexts())?;

    // Host-local operations read and write THIS machine's data dir. Refuse a
    // remote/ssh context up front, before we open a tunnel or touch any local
    // path, so the error is clean and nothing is written to the wrong host.
    if !resolved_target.is_local()
        && let Some(msg) = host_local_refusal(&command)
    {
        exit_with_error(output, msg);
    }

    if let Commands::Macos { action } = command {
        let data_dir = load_config_strict(config_path.as_deref())?.data_dir;
        if let Err(e) = macos::command(&data_dir, action, output).await {
            exit_with_error(output, ApiFailure::from_error(&e));
        }
        return Ok(());
    }

    let target = resolved_target
        .connect(resolve_api_token(
            cli_api_token.clone(),
            config_path.as_deref(),
        ))
        .await?;
    match command {
        Commands::Dev { action } => {
            dev::development(&target, config_path.as_deref(), output, action).await
        }
        Commands::Desktop { action } => {
            desktop::desktop(&target, config_path.as_deref(), output, action).await
        }
        Commands::Prompt {
            name,
            prompt,
            agent,
            workdir,
            timeout,
            env_file,
            secret,
        } => {
            let command = dev::agent_command(&agent, prompt);
            dev::start_session(
                target.daemon(),
                &name,
                Some(workdir),
                timeout,
                env_file,
                secret,
                command,
                output,
                "prompt",
            )
            .await
        }
        Commands::Session { name, action } => {
            dev::session(target.daemon(), &name, action, output).await
        }
        Commands::Events {
            name,
            id,
            after,
            follow,
        } => dev::events(target.daemon(), &name, &id, after, follow, output).await,
        Commands::Preview {
            name,
            port,
            local_port,
        } => {
            anyhow::ensure!(
                output != OutputFormat::Json,
                "preview is a long-running tunnel; use --output text"
            );
            dev::preview(target.daemon(), &name, port, local_port).await
        }
        Commands::Daemon { .. } => unreachable!("daemon handled before target connection"),
        Commands::Run {
            rootfs,
            name,
            pool,
            kernel,
            initrd,
            cpus,
            memory,
            userdata,
            env,
            env_file,
            dns,
            add_host,
            vmm,
            cloud_image,
            macos,
            disk_size,
            ssh_key,
            balloon,
            idle,
            idle_timeout,
            suspend_ttl,
            no_auto_resume,
            volume,
            mount,
            net,
            profile,
        } => {
            let config = load_config(config_path.as_deref());

            let name =
                name.unwrap_or_else(|| format!("vm-{}", &uuid::Uuid::new_v4().to_string()[..8]));

            let env = merge_env(&env_file, env)?;
            // Validate DNS/host overrides before creating the VM.
            validate_dns(&dns)?;
            let add_host = add_host
                .iter()
                .map(|s| parse_add_host(s))
                .collect::<anyhow::Result<Vec<_>>>()?;

            let client = target.daemon().clone();
            let userdata_queued = userdata.is_some();
            let mut extra_pool_conflicts = Vec::new();
            if !dns.is_empty() {
                extra_pool_conflicts.push("--dns");
            }
            if !add_host.is_empty() {
                extra_pool_conflicts.push("--add-host");
            }
            let plan = match plan_vm_creation(
                &client,
                &config,
                VmCreationIntent {
                    name: name.clone(),
                    pool,
                    profile,
                    args: VmRequestArgs {
                        rootfs,
                        kernel,
                        initrd,
                        cpus,
                        memory,
                        vmm,
                        cloud_image,
                        macos_image: macos,
                        disk_size,
                        ssh_key,
                        env,
                        balloon,
                        idle,
                        idle_timeout_secs: idle_timeout,
                        suspend_ttl_secs: suspend_ttl,
                        auto_resume: if no_auto_resume { Some(false) } else { None },
                        volume,
                        mount,
                        network: net,
                    },
                    userdata,
                    extra_pool_conflicts,
                },
                target.is_local(),
            )
            .await
            {
                Ok(plan) => plan,
                Err(error) => exit_with_error(output, error.to_string()),
            };
            plan.report_diagnostics(output);
            let plan = plan.prepare(&config).await?;
            let resp = plan.execute(&client).await?;

            if !resp.status().is_success() {
                let mut full = client.error(resp, &format!("VM '{name}'")).await;
                if full.refused_as("vm_already_exists") {
                    full.add_hint(format!(
                        "if it is suspended, resume it with `husker resume {name}`; \
                         otherwise stop or destroy it first with `husker destroy {name}`"
                    ));
                }
                exit_with_error(output, full);
            }

            let vm: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "run",
                        "vm": vm,
                        "userdata_queued": userdata_queued,
                    }),
                    "",
                );
            } else {
                println!("Created VM: {}", vm["name"].as_str().unwrap_or("-"));
                println!("  ID:    {}", vm["id"].as_str().unwrap_or("-"));
                println!("  State: {}", vm["state"].as_str().unwrap_or("-"));
                println!("  CPUs:  {}", vm["vcpu_count"]);
                println!("  RAM:   {} MiB", vm["mem_size_mib"]);
                if let Some(deadline) = vm["expires_at"].as_str() {
                    println!("  Expires: {deadline}");
                }

                if userdata_queued {
                    println!("  Userdata script queued (check status with `husker info {name}`)");
                }
            }

            // Apply per-VM DNS / host overrides once the agent is reachable. Only
            // waits for readiness when these flags are set, so a plain `run` stays
            // non-blocking.
            if !dns.is_empty() || !add_host.is_empty() {
                let boot_mode = vm
                    .get("boot_mode")
                    .and_then(|b| b.as_str())
                    .unwrap_or("direct")
                    .parse::<husker_core::BootKind>()
                    .map_err(|error| anyhow::anyhow!("daemon returned {error}"))?;
                let ready = wait_for_vm_ready(
                    &client,
                    &name,
                    husker_core::default_ready_timeout(boot_mode),
                )
                .await?;
                if !ready {
                    let mut failure = ApiFailure::with_kind(
                        CliErrorKind::Timeout,
                        format!("VM '{name}' did not become ready to apply --dns/--add-host"),
                        None,
                    );
                    failure.attach_boot(boot_diagnosis(&client, &name).await);
                    return Err(failure.into());
                }
                apply_dns_hosts(&client, &name, &dns, &add_host).await?;
                if output == OutputFormat::Text {
                    println!("  Applied per-VM DNS/host overrides");
                }
            }
            Ok(())
        }
        Commands::List {
            limit,
            offset,
            fields,
        } => {
            // Resolve the field selection first so a typo fails before any round trip.
            let fields = fields.as_deref().map(|spec| {
                select_fields("list", spec).unwrap_or_else(|unknown| {
                    exit_with_error(
                        output,
                        ApiFailure::with_kind(
                            CliErrorKind::InvalidUsage,
                            unknown.message(),
                            Some(unknown.hint()),
                        ),
                    )
                })
            });
            let client = target.daemon().clone();
            let url = format!("/v1/vms?limit={limit}&offset={offset}");
            // When the daemon is unreachable, return an empty list so agents and
            // scripts get a valid, paginatable response instead of a hard error.
            // A diagnostic message goes to stderr.
            let resp_result = client.send(client.get(&url)).await;
            let mut daemon_reachable = true;
            let (vms, total): (Vec<serde_json::Value>, usize) = match resp_result {
                Err(ref e) if e.chain().any(|c| c.is::<DaemonUnreachable>()) => {
                    eprintln!(
                        "daemon not reachable; showing empty list (start with `husker daemon`)"
                    );
                    daemon_reachable = false;
                    (vec![], 0)
                }
                Err(e) => return Err(e),
                Ok(resp) => {
                    if !resp.status().is_success() {
                        let msg = client.error(resp, "listing VMs").await;
                        exit_with_error(output, msg);
                    }
                    let fleet_size = resp
                        .headers()
                        .get(husker_api::X_TOTAL_COUNT)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse().ok());
                    let body: Vec<serde_json::Value> = resp.json().await?;
                    vm_page(body, fleet_size, offset as usize, limit as usize)
                }
            };
            let fmt = resolve_format(output);
            if fmt == OutputFormat::Json {
                // Keep only the selected fields when --fields is given.
                let filtered: Vec<serde_json::Value> = match &fields {
                    Some(names) => vms
                        .iter()
                        .map(|vm| {
                            names
                                .iter()
                                .filter_map(|name| {
                                    vm.get(*name)
                                        .map(|value| ((*name).to_string(), value.clone()))
                                })
                                .collect::<serde_json::Map<_, _>>()
                                .into()
                        })
                        .collect(),
                    None => vms.clone(),
                };
                print_output(
                    output,
                    &serde_json::json!({
                        "items": filtered,
                        "total": total,
                        "limit": limit,
                        "offset": offset,
                        // false only when the daemon was unreachable, so callers can
                        // tell an outage (empty list) apart from a genuinely empty fleet.
                        "daemon_reachable": daemon_reachable,
                    }),
                    "",
                );
            } else if vms.is_empty() {
                if total == 0 {
                    println!("No VMs found");
                } else {
                    println!("No VMs at offset {offset}; the fleet has {total}");
                }
            } else {
                println!(
                    "{:<20} {:<12} {:>4}   {:<10} {:<16}",
                    "NAME", "STATE", "CPUS", "MEMORY", "GUEST IP"
                );
                for vm in &vms {
                    println!(
                        "{:<20} {:<12} {:>4}   {:>4} MiB   {:<16}",
                        vm["name"].as_str().unwrap_or("-"),
                        vm["state"].as_str().unwrap_or("-"),
                        vm["vcpu_count"],
                        vm["mem_size_mib"],
                        vm["guest_ip"].as_str().unwrap_or("-"),
                    );
                }
                let shown = offset as usize + vms.len();
                if shown < total {
                    println!(
                        "{} of {total} VMs shown; use --offset {shown} for the next page",
                        vms.len()
                    );
                }
            }
            Ok(())
        }
        Commands::Info { name } => {
            let client = target.daemon().clone();
            let vm = client.vm(&name).await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "info",
                        "vm": vm,
                    }),
                    "",
                );
            } else {
                println!("Name:      {}", vm.name);
                println!("State:     {}", vm.state);
                println!("vCPUs:     {}", vm.vcpu_count);
                println!("Memory:    {} MiB", vm.mem_size_mib);
                if let Some(deadline) = &vm.expires_at {
                    println!("Expires:   {deadline}");
                }
                println!("Backend:   {}", vm.vmm);
                println!("Boot:      {}", vm.boot_mode);
                println!("Network:   {}", vm.network);
                if !vm.kernel_path.is_empty() {
                    println!("Kernel:    {}", vm.kernel_path);
                }
                if !vm.rootfs_path.is_empty() {
                    println!("Rootfs:    {}", vm.rootfs_path);
                }
                if let Some(ip) = &vm.guest_ip {
                    println!("Guest IP:  {ip}");
                }
                if let Some(ip) = &vm.host_ip {
                    println!("Host IP:   {ip}");
                }
                if let Some(status) = &vm.userdata_status {
                    println!("Userdata:  {status}");
                }
                if let Some(vol) = &vm.volume {
                    println!("Volume:    {vol}");
                }
                println!("ID:        {}", vm.id);
            }
            Ok(())
        }
        Commands::Stop { name } => {
            let client = target.daemon().clone();
            let resp = client
                .send(client.post(format!("/v1/vms/{name}/stop")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "stop",
                        "vm": name,
                    }),
                    format!("Stopped VM: {name}"),
                );
            } else {
                // The daemon stops a stopped or suspended VM as a no-op, so a
                // refusal here is a VM still being created or torn down, which
                // no command of the caller's resolves.
                exit_with_error(output, client.error(resp, &format!("VM '{name}'")).await);
            }
            Ok(())
        }
        Commands::Pause { name } => {
            let client = target.daemon().clone();
            let resp = client
                .send(client.post(format!("/v1/vms/{name}/pause")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "pause",
                        "vm": name,
                    }),
                    format!("Paused VM: {name}"),
                );
            } else {
                let mut msg = client.error(resp, &format!("VM '{name}'")).await;
                add_state_remedy(&mut msg, &name);
                exit_with_error(output, msg);
            }
            Ok(())
        }
        Commands::Resume { name } => {
            let client = target.daemon().clone();
            let resp = client
                .send(client.post(format!("/v1/vms/{name}/resume")))
                .await?;

            if resp.status().is_success() {
                let status = resp.status();
                let bytes = resp.bytes().await.unwrap_or_default();
                let reported = match parse_resume_reply(status, &bytes) {
                    Ok(reported) => reported,
                    Err(message) => exit_with_error(output, message),
                };
                let body = resume_body(&name, &reported);
                if let Some(warning) = &reported.warning {
                    eprintln!("warning: {warning}");
                }
                let text = match reported.outcome.as_deref() {
                    Some("cold_booted") => format!("Cold booted VM: {name} (saved state lost)"),
                    Some(_) => format!("Resumed VM: {name}"),
                    None => format!("Resumed VM: {name} (the daemon did not report how)"),
                };
                print_output(output, &body, text);
            } else {
                let mut msg = client.error(resp, &format!("VM '{name}'")).await;
                add_state_remedy(&mut msg, &name);
                exit_with_error(output, msg);
            }
            Ok(())
        }
        Commands::Suspend { name } => {
            let client = target.daemon().clone();
            preflight_capability(&client, "snapshot").await?;
            let resp = client
                .send(client.post(format!("/v1/vms/{name}/suspend")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "suspend",
                        "vm": name,
                    }),
                    format!("Suspended VM: {name}"),
                );
            } else {
                let mut msg = client.error(resp, &format!("VM '{name}'")).await;
                add_state_remedy(&mut msg, &name);
                exit_with_error(output, msg);
            }
            Ok(())
        }
        Commands::Fork {
            source,
            fork_name,
            net,
        } => {
            let client = target.daemon().clone();
            preflight_capability(&client, "fork").await?;
            let restricted = is_restricted_network(net.as_deref());
            let body = if restricted {
                serde_json::json!({ "fork_name": fork_name, "network": net })
            } else {
                serde_json::json!({ "fork_name": fork_name })
            };
            let resp = client
                .send(
                    client
                        .post(restricted_route(
                            format!("/v1/vms/{source}/fork"),
                            restricted,
                        ))
                        .json(&body),
                )
                .await?;

            if resp.status().is_success() {
                let body: serde_json::Value = resp
                    .json()
                    .await
                    .unwrap_or_else(|_| serde_json::json!({ "name": fork_name }));
                verify_requested_network(&client, net.as_deref(), &body, &fork_name).await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "fork",
                        "source": source,
                        "vm": fork_name,
                        "guest_ip": body.get("guest_ip"),
                    }),
                    format!("Forked '{source}' -> '{fork_name}'"),
                );
            } else {
                let subject = format!("VM '{source}'");
                let msg = if restricted {
                    client.restricted_error(resp, &subject).await
                } else {
                    client.error(resp, &subject).await
                };
                exit_with_error(output, msg);
            }
            Ok(())
        }
        Commands::Destroy { name, yes } => {
            require_confirmation(&format!("Destroy VM '{name}'?"), yes, output);

            let client = target.daemon().clone();
            let resp = client
                .send(client.delete(format!("/v1/vms/{name}")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "destroy",
                        "vm": name,
                    }),
                    format!("Destroyed VM: {name}"),
                );
            } else {
                let msg = client.error(resp, &format!("VM '{name}'")).await;
                exit_with_error(output, msg);
            }
            Ok(())
        }
        Commands::Balloon { name, amount_mib } => {
            let client = target.daemon().clone();
            let body = serde_json::json!({ "amount_mib": amount_mib });
            let resp = client
                .send(client.put(format!("/v1/vms/{name}/balloon")).json(&body))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "balloon",
                        "vm": name,
                        "amount_mib": amount_mib,
                    }),
                    format!("Balloon set: {name} -> {amount_mib} MiB"),
                );
            } else {
                let msg = client.error(resp, &format!("VM '{name}'")).await;
                exit_with_error(output, msg);
            }
            Ok(())
        }
        Commands::Exec {
            stdin,
            name,
            workdir,
            env,
            env_file,
            secret,
            connect_timeout,
            timeout,
            command,
        } => {
            let (cmd, args) = command.split_first().context("command required after --")?;
            let env = merge_env(&env_file, env)?;
            let secret_env = build_secret_env(&secret)?;

            let env_map = env
                .iter()
                .filter_map(|s| s.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let request = ExecRequest {
                command: cmd.clone(),
                args: args.to_vec(),
                working_dir: workdir,
                env: env_map,
                secret_env,
                connect_timeout_secs: connect_timeout,
                timeout_secs: timeout,
            };

            if output == OutputFormat::Json {
                let result = target.daemon().exec_json(&name, &request, stdin).await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": guest_command_status(result.exit_code),
                        "action": "exec",
                        "vm": name,
                        "result": result,
                    }),
                    "",
                );
                if result.exit_code != 0 {
                    std::process::exit(result.exit_code);
                }
            } else if let Some(exit_code) = run_exec_ws(&target, &name, &request, stdin).await? {
                if exit_code != 0 {
                    std::process::exit(exit_code);
                }
            } else {
                // Compatibility with daemons that predate the streaming route.
                let result = target.daemon().exec(&name, &request).await?;
                let stdout = &result.stdout;
                let stderr = &result.stderr;
                if !stdout.is_empty() {
                    print!("{stdout}");
                }
                if !stderr.is_empty() {
                    eprint!("{stderr}");
                }
                if result.exit_code != 0 {
                    std::process::exit(result.exit_code);
                }
            }
            Ok(())
        }
        Commands::Job {
            stdin,
            rootfs,
            name,
            pool,
            kernel,
            initrd,
            cpus,
            memory,
            env,
            env_file,
            secret,
            dns,
            add_host,
            vmm,
            cloud_image,
            disk_size,
            ssh_key,
            balloon,
            idle,
            idle_timeout,
            suspend_ttl,
            no_auto_resume,
            volume,
            mount,
            net,
            profile,
            timeout,
            keep,
            sync_cwd,
            out,
            write_back,
            max_output_archive_bytes,
            max_output_bytes,
            command,
        } => {
            let config = load_config(config_path.as_deref());
            let name =
                name.unwrap_or_else(|| format!("job-{}", &uuid::Uuid::new_v4().to_string()[..8]));
            let env = merge_env(&env_file, env)?;
            let secret_env = build_secret_env(&secret)?;
            // Validate DNS/host overrides before booting a VM.
            validate_dns(&dns)?;
            let add_host = add_host
                .iter()
                .map(|s| parse_add_host(s))
                .collect::<anyhow::Result<Vec<_>>>()?;

            let client = target.daemon().clone();
            let plan = match plan_vm_creation(
                &client,
                &config,
                VmCreationIntent {
                    name: name.clone(),
                    pool,
                    profile,
                    args: VmRequestArgs {
                        rootfs,
                        kernel,
                        initrd,
                        cpus,
                        memory,
                        vmm,
                        cloud_image,
                        macos_image: None,
                        disk_size,
                        ssh_key,
                        env: Vec::new(),
                        balloon,
                        idle,
                        idle_timeout_secs: idle_timeout,
                        suspend_ttl_secs: suspend_ttl,
                        auto_resume: if no_auto_resume { Some(false) } else { None },
                        volume,
                        mount,
                        network: net,
                    },
                    userdata: None,
                    extra_pool_conflicts: Vec::new(),
                },
                target.is_local(),
            )
            .await
            {
                Ok(plan) => plan,
                Err(error) => exit_with_error(output, error.to_string()),
            };
            plan.report_diagnostics(output);
            let plan = plan.prepare(&config).await?;

            let termination = job::run_job(job::JobRequest {
                daemon: &client,
                stdin,
                output,
                name: &name,
                creation: plan,
                keep,
                timeout,
                dns: &dns,
                add_host: &add_host,
                sync_cwd,
                write_back,
                out: &out,
                output_limits: husker::archive::OutputLimits {
                    max_archive_bytes: max_output_archive_bytes,
                    max_expanded_bytes: max_output_bytes,
                },
                command: &command,
                env: &env,
                secret_env: &secret_env,
            })
            .await;

            match termination {
                job::JobTermination::Success => Ok(()),
                job::JobTermination::Exit(code) => std::process::exit(code),
                job::JobTermination::Failure(failure) => exit_with_error(output, failure),
            }
        }
        Commands::Cp {
            source,
            dest,
            mode,
            connect_timeout,
        } => {
            let src = parse_cp_path(&source);
            let dst = parse_cp_path(&dest);

            match (src, dst) {
                (CpPath::Local(local), CpPath::Vm { name, path }) => {
                    let data = std::fs::read(&local)
                        .with_context(|| format!("reading {}", local.display()))?;
                    let client = target.daemon().clone();

                    let bytes = client
                        .write_file_bytes(&name, &path, data.into(), mode, connect_timeout)
                        .await?;
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "cp",
                            "direction": "to_vm",
                            "vm": name,
                            "path": path,
                            "bytes": bytes,
                        }),
                        format!("{bytes} bytes copied to {name}:{path}"),
                    );
                }
                (CpPath::Vm { name, path }, CpPath::Local(local)) => {
                    // Reads in chunks when the file is larger than one response
                    // can carry, so the size of an artifact is not a reason it
                    // cannot be copied out.
                    let client = target.daemon().clone();
                    let data = match read_guest_file(&client, &name, &path, connect_timeout).await?
                    {
                        GuestFile::Read(data) => data,
                        GuestFile::Failed(failure) => exit_with_error(output, failure),
                    };
                    std::fs::write(&local, &data)
                        .with_context(|| format!("writing {}", local.display()))?;
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "cp",
                            "direction": "from_vm",
                            "vm": name,
                            "path": path,
                            "bytes": data.len(),
                            "destination": local,
                        }),
                        format!("{} bytes copied from {name}:{path}", data.len()),
                    );
                }
                (CpPath::Local(_), CpPath::Local(_)) => {
                    anyhow::bail!(
                        "both source and destination are local paths; prefix one with vmname:"
                    );
                }
                (CpPath::Vm { .. }, CpPath::Vm { .. }) => {
                    anyhow::bail!("VM-to-VM copy is not supported; copy to local first");
                }
            }
            Ok(())
        }
        Commands::PortForward { name, action } => {
            port_forward(target.daemon(), name, action, output).await
        }
        Commands::HostGroup { action } => host_group_command(target.daemon(), action, output).await,
        Commands::Pool { action } => {
            let config = load_config(config_path.as_deref());
            pool_command(target.daemon(), action, output, config).await
        }
        Commands::Service { action } => {
            let config = load_config(config_path.as_deref());
            service_command(target.daemon(), action, output, config).await
        }
        Commands::Snapshot { action } => snapshot_command(target.daemon(), action, output).await,
        Commands::Image { action } => image_command(target.daemon(), action, output).await,
        Commands::Volume { action } => volume_command(target.daemon(), action, output).await,
        Commands::Secret { action } => secret_command(target.daemon(), action, output).await,
        Commands::Logs {
            name,
            follow,
            tail,
            userdata,
            source,
        } => {
            // Effective source: explicit --source wins; else --userdata maps to
            // "userdata"; else serial. Warn if both --source and --userdata given.
            if source.is_some() && userdata {
                eprintln!("warning: --source overrides --userdata");
            }
            let effective = source.unwrap_or_else(|| {
                if userdata {
                    "userdata".into()
                } else {
                    "serial".into()
                }
            });
            // Only the live serial console is followable.
            let follow = follow && effective == "serial";
            let mut url = format!("/v1/vms/{name}/logs");
            let mut params = Vec::new();
            params.push(format!("source={effective}"));
            if follow {
                params.push("follow=true".to_string());
            }
            if let Some(n) = tail {
                params.push(format!("tail={n}"));
            }
            if !params.is_empty() {
                url.push('?');
                url.push_str(&params.join("&"));
            }

            let client = target.daemon().clone();
            let resp = client.send(client.get(&url)).await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("VM '{name}'")).await;
                exit_with_error(output, msg);
            }

            if follow {
                use tokio::io::AsyncWriteExt;
                let mut stream = resp.bytes_stream();
                let mut stdout = tokio::io::stdout();
                use futures_util::StreamExt;
                while let Some(chunk) = stream.next().await {
                    match chunk {
                        Ok(bytes) => {
                            stdout.write_all(&bytes).await?;
                            stdout.flush().await?;
                        }
                        Err(e) => {
                            exit_with_error(output, format!("error reading stream: {e}"));
                        }
                    }
                }
            } else {
                let body = resp.text().await?;
                if output == OutputFormat::Json {
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "logs",
                            "vm": name,
                            "follow": false,
                            "tail": tail,
                            "logs": body,
                        }),
                        "",
                    );
                } else {
                    print!("{body}");
                }
            }
            Ok(())
        }
        Commands::Wait { name, timeout } => {
            let client = target.daemon().clone();
            let timeout = match timeout {
                Some(t) => std::time::Duration::from_secs(t),
                None => {
                    // Boot-mode-aware default: UEFI/EFI cloud VMs boot much slower
                    // than direct-kernel microVMs.
                    let vm = client.vm(&name).await?;
                    husker_core::default_ready_timeout(vm.boot_mode)
                }
            };
            if !wait_for_vm_ready(&client, &name, timeout).await? {
                exit_with_error(output, ready_timeout(&name, timeout));
            }
            print_output(
                output,
                &serde_json::json!({"status":"ok","action":"wait","vm":name,"ready":true}),
                format!("{name} is ready"),
            );
            Ok(())
        }
        Commands::Shell {
            name,
            command,
            connect_timeout,
        } => run_shell(&target, &name, command.as_deref(), connect_timeout, output).await,
        Commands::Version => {
            let mut daemon: Option<serde_json::Value> = None;
            let client = target.client_with_timeout(std::time::Duration::from_secs(2))?;
            if let Ok(resp) = client.try_send(client.get("/v1/health")).await
                && resp.status().is_success()
                && let Ok(health) = resp.json::<serde_json::Value>().await
            {
                daemon = Some(daemon_version_json(&health));
            }

            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "version",
                        "client_version": env!("CARGO_PKG_VERSION"),
                        "daemon": daemon,
                    }),
                    "",
                );
            } else {
                println!("husker {}", env!("CARGO_PKG_VERSION"));
                for line in daemon.iter().flat_map(daemon_version_lines) {
                    println!("{line}");
                }
            }
            Ok(())
        }
        Commands::Config { .. } => unreachable!("config handled before target resolution"),
        Commands::Profile { action } => match action {
            ProfileAction::List => {
                let config = load_config(config_path.as_deref());
                let client = target.client_with_timeout(std::time::Duration::from_secs(3))?;
                let daemon_result = match fetch_daemon_profiles(&client).await {
                    Ok(o) => o,
                    Err(e) => exit_with_error(output, e.to_string()),
                };
                let daemon_offline = daemon_result.is_none();
                let daemon_profiles = daemon_result.unwrap_or_default();
                let (merged, profile_origins) = merge_profiles(daemon_profiles, &config.profiles);

                if output == OutputFormat::Json {
                    let json_merged: std::collections::HashMap<_, _> = merged
                        .iter()
                        .map(|(name, p)| {
                            let origin = if profile_origins.get(name) == Some(&ProfileOrigin::Local)
                            {
                                "local"
                            } else {
                                "daemon"
                            };
                            (
                                name.clone(),
                                serde_json::json!({
                                    "origin": origin,
                                    "cpus": p.cpus,
                                    "memory": p.memory,
                                    "rootfs": p.rootfs,
                                    "kernel": p.kernel,
                                    "cloud_image": p.cloud_image,
                                }),
                            )
                        })
                        .collect();
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "profile-list",
                            "profiles": json_merged,
                        }),
                        "",
                    );
                } else if merged.is_empty() {
                    println!("No profiles defined (daemon or local).");
                    println!(
                        "Add profiles to ~/.config/husker/config.toml or to the daemon config."
                    );
                } else {
                    let mut names: Vec<&String> = merged.keys().collect();
                    names.sort();
                    for name in names {
                        let p = &merged[name];
                        let origin = if config.profiles.contains_key(name) {
                            "local"
                        } else {
                            "daemon"
                        };
                        let mut parts = vec![format!("[{}]", origin)];
                        if let Some(n) = p.cpus {
                            parts.push(format!("cpus={n}"));
                        }
                        if let Some(m) = p.memory {
                            parts.push(format!("memory={m}MiB"));
                        }
                        if let Some(ref r) = p.rootfs {
                            parts.push(format!("rootfs={}", r.display()));
                        }
                        if let Some(ref c) = p.cloud_image {
                            parts.push(format!("cloud-image={}", c.display()));
                        }
                        println!("{:20}  {}", name, parts.join("  "));
                    }
                    if daemon_offline {
                        println!(
                            "\n(daemon profiles unavailable - offline or daemon does not support GET /v1/profiles)"
                        );
                    }
                }
                Ok(())
            }
        },
        Commands::Setup { action } => match action {
            SetupAction::Storage {
                state_dir,
                image_path,
                size,
                fs,
                persist,
                thin,
                out,
                yes,
            } => {
                use husker::storage_setup as ss;
                // The daemon refuses a config it cannot use, so planning a
                // migration of the default data dir from one would be wrong.
                let config = load_config_strict(config_path.as_deref())?;
                let data_dir = config.data_dir.clone();
                let images_dir = data_dir.join("images");
                let vms_dir = data_dir.join("vms");
                let reflink = husker_storage::probe_reflink(&images_dir, &vms_dir)
                    .unwrap_or(husker_storage::ReflinkStatus::FullCopy);
                let fs_enum = match fs {
                    SetupFsArg::Xfs => ss::SetupFs::Xfs,
                    SetupFsArg::Btrfs => ss::SetupFs::Btrfs,
                };
                let facts = ss::StorageSetupHostFacts {
                    reflink,
                    free_bytes: available_bytes_for(&data_dir).unwrap_or(0),
                    bulk_usage_bytes: dir_usage_bytes(&data_dir),
                    mkfs_available: which_on_path(match fs {
                        SetupFsArg::Xfs => "mkfs.xfs",
                        SetupFsArg::Btrfs => "mkfs.btrfs",
                    }),
                    rsync_available: which_on_path("rsync"),
                    is_local_context: target.is_local(),
                    configured_state_dir: config.state_dir.clone(),
                    husker_bin: std::env::current_exe().context("locating the husker binary")?,
                };
                let opts = ss::StorageSetupOptions {
                    state_dir,
                    image_path,
                    size,
                    fs: fs_enum,
                    persist: match persist {
                        SetupPersistArg::Systemd => ss::SetupPersist::Systemd,
                        SetupPersistArg::Fstab => ss::SetupPersist::Fstab,
                    },
                    thin,
                };
                // Absolute, because the script runs from any directory.
                let config_file = std::path::absolute(resolve_config_path(config_path.as_deref()))
                    .context("resolving the config path")?;
                let api_addr = target
                    .api_url()
                    .strip_prefix("http://")
                    .or_else(|| target.api_url().strip_prefix("https://"))
                    .unwrap_or(target.api_url())
                    .trim_end_matches('/');
                match ss::build_storage_setup_plan(&data_dir, &config_file, api_addr, opts, &facts)
                {
                    Ok(ss::SetupOutcome::AlreadyReflink) => {
                        println!(
                            "data dir already supports reflink (copy-on-write); no migration needed."
                        );
                    }
                    Ok(ss::SetupOutcome::Plan(plan)) => {
                        let script = ss::render_migration_script(&plan);
                        let unit = ss::render_systemd_mount_unit(&plan);
                        if let Some(dir) = out {
                            if let Err(e) = std::fs::create_dir_all(&dir) {
                                exit_with_error(
                                    output,
                                    format!("cannot create {}: {e}", dir.display()),
                                );
                            }
                            let script_path = dir.join("husker-setup-storage.sh");
                            let unit_path = dir.join("husker-storage.mount");
                            if !yes && (script_path.exists() || unit_path.exists()) {
                                require_confirmation(
                                    &format!("overwrite files in {}?", dir.display()),
                                    yes,
                                    output,
                                );
                            }
                            std::fs::write(&script_path, &script).unwrap_or_else(|e| {
                                exit_with_error(
                                    output,
                                    format!("cannot write {}: {e}", script_path.display()),
                                )
                            });
                            std::fs::write(&unit_path, &unit).unwrap_or_else(|e| {
                                exit_with_error(
                                    output,
                                    format!("cannot write {}: {e}", unit_path.display()),
                                )
                            });
                            println!(
                                "wrote {} and {}",
                                script_path.display(),
                                unit_path.display()
                            );
                            println!(
                                "review, then run as root on the daemon host: sudo bash {}",
                                script_path.display()
                            );
                        } else {
                            print!("{script}");
                        }
                    }
                    Err(e) => {
                        exit_with_error(output, e.to_string());
                    }
                }
                Ok(())
            }
            SetupAction::StorageConfig { .. } => {
                unreachable!("setup storage-config handled before target resolution")
            }
        },
        Commands::Doctor => {
            let config = load_config(config_path.as_deref());
            let client = target.client_with_timeout(std::time::Duration::from_secs(3))?;
            let report = match fetch_diagnostics(&client).await {
                Ok(r) => r,
                Err(_) if target.is_local() => {
                    // Daemon is not running locally: run the probe directly on the host.
                    eprintln!("(daemon not reachable; running local host probe)");
                    let storage = husker_storage::StorageConfig {
                        data_dir: config.data_dir.clone(),
                        state_dir: config.effective_state_dir(),
                    };
                    let storage_volume = config.storage_volume;
                    let embedded_agent = husker::EMBEDDED_AGENT;
                    // Resolve "auto" the same way the daemon does so the probe
                    // checks the interface NAT would actually pin.
                    #[cfg(feature = "linux-net")]
                    let host_interface =
                        Some(husker_net::resolve_host_interface(&config.host_interface).effective);
                    #[cfg(not(feature = "linux-net"))]
                    let host_interface: Option<String> = None;
                    match tokio::task::spawn_blocking(move || {
                        let input = husker_core::DiagnosticsInput {
                            storage: &storage,
                            storage_volume,
                            embedded_agent,
                            host_interface: host_interface.as_deref(),
                            resource_limits_requested: config.resource_limits,
                        };
                        husker_core::build_diagnostics(&input)
                    })
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("diagnostics probe failed: {e}");
                            husker_core::DiagnosticsReport { checks: Vec::new() }
                        }
                    }
                }
                Err(e) => exit_with_error(output, ApiFailure::from_error(&e)),
            };
            render_diagnostics(&report, output);
            let code = doctor_exit_code(&report);
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Commands::Context { .. } => {
            unreachable!("Context is handled before daemon-target resolution in run()")
        }
        Commands::Bundle { .. } => unreachable!("bundle handled before daemon resolution"),
        Commands::Schema => unreachable!("schema handled before target resolution"),
        Commands::GuestAgent => unreachable!("guest-agent handled before target resolution"),
        Commands::Macos { .. } => unreachable!("macos handled before target connection"),
        Commands::Capabilities => {
            unreachable!("capabilities handled before target resolution")
        }
        Commands::Completions { .. } => {
            unreachable!("completions handled before target resolution")
        }
    }
}

/// Handle `husker context` subcommands: manage saved daemon targets in
/// `~/.config/husker/contexts.toml`. Purely local; never contacts a daemon.
fn context_command(action: ContextAction, output: OutputFormat) -> Result<()> {
    let mut contexts = load_contexts();
    match action {
        ContextAction::Add { name, url } => {
            validate_context_url(&url)?;
            contexts.contexts.insert(
                name.clone(),
                ContextEntry {
                    api_url: url.clone(),
                },
            );
            // First context added becomes current for convenience.
            if contexts.current.is_none() {
                contexts.current = Some(name.clone());
            }
            save_contexts(&contexts)?;
            print_output(
                output,
                &serde_json::json!({ "status": "ok", "action": "context-add", "name": name, "api_url": url }),
                format!("Added context '{name}' -> {url}"),
            );
        }
        ContextAction::List => {
            let items: Vec<serde_json::Value> = contexts
                .contexts
                .iter()
                .map(|(name, e)| {
                    serde_json::json!({
                        "name": name,
                        "api_url": e.api_url,
                        "current": contexts.current.as_deref() == Some(name.as_str()),
                    })
                })
                .collect();
            if output == OutputFormat::Json {
                print_output(output, &serde_json::json!({ "contexts": items }), "");
            } else if items.is_empty() {
                println!("No contexts. Add one: husker context add <name> <url>");
            } else {
                for (name, e) in &contexts.contexts {
                    let marker = if contexts.current.as_deref() == Some(name.as_str()) {
                        "*"
                    } else {
                        " "
                    };
                    println!("{marker} {name}\t{}", e.api_url);
                }
            }
        }
        ContextAction::Use { name } => {
            if !contexts.contexts.contains_key(&name) {
                exit_with_error(
                    output,
                    ApiFailure::with_kind(
                        CliErrorKind::NotFound,
                        format!("unknown context '{name}' (list with `husker context list`)"),
                        None,
                    ),
                );
            }
            contexts.current = Some(name.clone());
            save_contexts(&contexts)?;
            print_output(
                output,
                &serde_json::json!({ "status": "ok", "action": "context-use", "name": name }),
                format!("Switched to context '{name}'"),
            );
        }
        ContextAction::Remove { name } => {
            if contexts.contexts.remove(&name).is_none() {
                exit_with_error(
                    output,
                    ApiFailure::with_kind(
                        CliErrorKind::NotFound,
                        format!("unknown context '{name}'"),
                        None,
                    ),
                );
            }
            if contexts.current.as_deref() == Some(name.as_str()) {
                contexts.current = None;
            }
            save_contexts(&contexts)?;
            print_output(
                output,
                &serde_json::json!({ "status": "ok", "action": "context-remove", "name": name }),
                format!("Removed context '{name}'"),
            );
        }
        ContextAction::Show => match contexts.current.as_deref() {
            Some(name) => {
                let url = contexts
                    .contexts
                    .get(name)
                    .map(|e| e.api_url.as_str())
                    .unwrap_or("(missing)");
                print_output(
                    output,
                    &serde_json::json!({ "current": name, "api_url": url }),
                    format!("{name}\t{url}"),
                );
            }
            None => {
                print_output(
                    output,
                    &serde_json::json!({ "current": serde_json::Value::Null }),
                    format!("No current context (using {DEFAULT_API_URL})"),
                );
            }
        },
    }
    Ok(())
}

async fn port_forward(
    client: &DaemonClient,
    name: String,
    action: PortForwardAction,
    output: OutputFormat,
) -> Result<()> {
    match action {
        PortForwardAction::Add {
            host_port,
            guest_port,
            bind,
        } => {
            let pf = client
                .add_port_forward(&name, host_port, guest_port, bind.as_deref())
                .await?;
            let bound = pf.host_port;
            let effective_bind = pf.bind_addr.as_deref();
            let target = match effective_bind {
                Some(b) => format!("{b}:{bound}"),
                None => bound.to_string(),
            };
            print_output(
                output,
                &serde_json::json!({
                    "status": "ok",
                    "action": "port-forward-add",
                    "vm": name,
                    "host_port": bound,
                    "guest_port": guest_port,
                    "bind_addr": effective_bind,
                }),
                format!("Port forward added: {target} -> {name}:{guest_port}"),
            );
        }
        PortForwardAction::Remove { host_port } => {
            let resp = client
                .send(client.delete(format!("/v1/vms/{name}/ports/{host_port}")))
                .await?;
            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "port-forward-remove",
                        "vm": name,
                        "host_port": host_port,
                    }),
                    format!("Port forward removed: {host_port}"),
                );
            } else {
                let msg = client
                    .error(resp, &format!("port forward {host_port}"))
                    .await;
                exit_with_error(output, msg);
            }
        }
        PortForwardAction::List => {
            let resp = client
                .send(client.get(format!("/v1/vms/{name}/ports")))
                .await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("VM '{name}'")).await;
                exit_with_error(output, msg);
            }

            let forwards: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "port-forward-list",
                        "vm": name,
                        "forwards": forwards,
                    }),
                    "",
                );
            } else if forwards.is_empty() {
                println!("No port forwards for {name}");
            } else {
                println!(
                    "{:<12} {:<12} {:<10} {:<16}",
                    "HOST PORT", "GUEST PORT", "PROTOCOL", "BIND"
                );
                for pf in &forwards {
                    println!(
                        "{:<12} {:<12} {:<10} {:<16}",
                        pf["host_port"],
                        pf["guest_port"],
                        pf["protocol"].as_str().unwrap_or("tcp"),
                        pf["bind_addr"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
    }
    Ok(())
}

async fn host_group_command(
    client: &DaemonClient,
    action: HostGroupAction,
    output: OutputFormat,
) -> Result<()> {
    match action {
        HostGroupAction::Create { name, description } => {
            let mut body = serde_json::json!({
                "name": &name,
            });
            if let Some(desc) = description.as_deref() {
                body["description"] = serde_json::json!(desc);
            }

            let resp = client
                .send(client.post("/v1/host-groups").json(&body))
                .await?;

            if resp.status().is_success() {
                let group: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "host-group-create",
                        "host_group": group,
                    }),
                    format!(
                        "Created host group: {}",
                        group["name"].as_str().unwrap_or("-")
                    ),
                );
            } else {
                let msg = client.error(resp, &format!("host group '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        HostGroupAction::List => {
            let resp = client.send(client.get("/v1/host-groups")).await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, "listing host groups").await;
                exit_with_error(output, msg);
            }

            let groups: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "host-group-list",
                        "host_groups": groups,
                    }),
                    "",
                );
            } else if groups.is_empty() {
                println!("No host groups found");
            } else {
                println!("{:<24} DESCRIPTION", "NAME");
                for group in &groups {
                    println!(
                        "{:<24} {}",
                        group["name"].as_str().unwrap_or("-"),
                        group["description"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        HostGroupAction::Get { name } => {
            let resp = client
                .send(client.get(format!("/v1/host-groups/{name}")))
                .await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("host group '{name}'")).await;
                exit_with_error(output, msg);
            }

            let group: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "host-group-get",
                        "host_group": group,
                    }),
                    "",
                );
            } else {
                let s = |key: &str| group[key].as_str().unwrap_or("-");
                println!("Name:         {}", s("name"));
                println!(
                    "Description:  {}",
                    group["description"].as_str().unwrap_or("-")
                );
                println!("ID:           {}", s("id"));
                println!("Created:      {}", s("created_at"));
                println!("Updated:      {}", s("updated_at"));
            }
        }
        HostGroupAction::Delete { name, yes } => {
            require_confirmation(&format!("Delete host group '{name}'?"), yes, output);
            let resp = client
                .send(client.delete(format!("/v1/host-groups/{name}")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "host-group-delete",
                        "host_group": &name,
                    }),
                    format!("Deleted host group: {name}"),
                );
            } else {
                let msg = client.error(resp, &format!("host group '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
    }
    Ok(())
}

// Older daemons accept unknown creation fields. Check support before they
// can create a template without running its workload readiness command.
async fn pool_readiness_schema(client: &DaemonClient) -> Result<serde_json::Value> {
    let schema: serde_json::Value = client
        .execute_json(
            client.get("/api-docs/openapi.json"),
            "pool readiness support",
        )
        .await?;
    anyhow::ensure!(
        schema
            .pointer("/components/schemas/CreatePoolRequest/properties/readiness")
            .is_some(),
        "the daemon does not support pool readiness checks, upgrade the daemon"
    );
    Ok(schema)
}

async fn pool_command(
    client: &DaemonClient,
    action: PoolAction,
    output: OutputFormat,
    config: Config,
) -> Result<()> {
    match action {
        PoolAction::Create {
            name,
            rootfs,
            kernel,
            initrd,
            vcpus,
            memory,
            ready_command,
            ready_timeout,
        } => {
            let mut body = serde_json::json!({ "name": &name });
            if !ready_command.is_empty() {
                pool_readiness_schema(client).await?;
                body["readiness"] = serde_json::json!({"argv": ready_command, "timeout_secs": ready_timeout.unwrap_or(30)});
            }
            if let Some(path) = rootfs {
                body["rootfs_path"] =
                    serde_json::json!(husker::resolve_rootfs_arg(path, &config.data_dir));
            }
            if let Some(k) = kernel {
                body["kernel_path"] = serde_json::json!(k);
            }
            if let Some(i) = initrd {
                body["initrd_path"] = serde_json::json!(i);
            }
            if let Some(n) = vcpus {
                body["vcpu_count"] = serde_json::json!(n);
            }
            if let Some(m) = memory {
                body["mem_size_mib"] = serde_json::json!(m);
            }
            let resp = client.send(client.post("/v1/pools").json(&body)).await?;
            if resp.status().is_success() {
                let pool: serde_json::Value = resp.json().await?;
                if output == OutputFormat::Text {
                    println!("Created pool {}", pool["name"].as_str().unwrap_or("-"));
                } else {
                    print_output(
                        output,
                        &serde_json::json!({"status":"ok","action":"pool-create","pool":pool}),
                        "",
                    );
                }
            } else {
                let msg = client.error(resp, &format!("pool '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        PoolAction::List => {
            let resp = client.send(client.get("/v1/pools")).await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, "listing pools").await;
                exit_with_error(output, msg);
            }
            let pools: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({"status":"ok","action":"pool-list","pools":pools}),
                    "",
                );
            } else if pools.is_empty() {
                println!("No pools found");
            } else {
                println!("{:<20} {:<44} {:>8}", "NAME", "ROOTFS", "MEMORY");
                for p in &pools {
                    let mem = p["mem_size_mib"]
                        .as_u64()
                        .map(|m| format!("{m}M"))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<20} {:<44} {:>8}",
                        p["name"].as_str().unwrap_or("-"),
                        p["rootfs_path"].as_str().unwrap_or("-"),
                        mem,
                    );
                }
            }
        }
        PoolAction::Get { name } => {
            let resp = client.send(client.get(format!("/v1/pools/{name}"))).await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("pool '{name}'")).await;
                exit_with_error(output, msg);
            }
            let pool: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({"status":"ok","action":"pool-get","pool":pool}),
                    "",
                );
            } else {
                let s = |key: &str| pool[key].as_str().unwrap_or("-").to_string();
                println!("Name:     {}", s("name"));
                println!("Rootfs:   {}", s("rootfs_path"));
                println!("Kernel:   {}", s("kernel_path"));
                println!("Template: {}", s("template_vm_id"));
                if let Some(m) = pool["mem_size_mib"].as_u64() {
                    println!("Memory:   {m}M");
                }
                if let Some(c) = pool["vcpu_count"].as_u64() {
                    println!("vCPUs:    {c}");
                }
            }
        }
        PoolAction::Checkout { name, vm_name, net } => {
            let restricted = is_restricted_network(net.as_deref());
            let body = if restricted {
                serde_json::json!({ "vm_name": vm_name, "network": net })
            } else {
                serde_json::json!({ "vm_name": vm_name })
            };
            let resp = client
                .send(
                    client
                        .post(restricted_route(
                            format!("/v1/pools/{name}/checkout"),
                            restricted,
                        ))
                        .json(&body),
                )
                .await?;
            if resp.status().is_success() {
                let vm: serde_json::Value = resp.json().await?;
                verify_requested_network(
                    client,
                    net.as_deref(),
                    &vm,
                    vm_name.as_deref().unwrap_or_default(),
                )
                .await?;
                if output == OutputFormat::Text {
                    println!(
                        "Checked out {} from pool {} ({})",
                        vm["name"].as_str().unwrap_or("-"),
                        name,
                        vm["guest_ip"].as_str().unwrap_or("-"),
                    );
                } else {
                    print_output(
                        output,
                        &serde_json::json!({"status":"ok","action":"pool-checkout","vm":vm}),
                        "",
                    );
                }
            } else {
                let subject = format!("pool '{name}'");
                let msg = if restricted {
                    client.restricted_error(resp, &subject).await
                } else {
                    client.error(resp, &subject).await
                };
                exit_with_error(output, msg);
            }
        }
        PoolAction::Delete { name, yes } => {
            require_confirmation(
                &format!("Delete pool '{name}' and its template?"),
                yes,
                output,
            );
            let resp = client
                .send(client.delete(format!("/v1/pools/{name}")))
                .await?;
            if resp.status().is_success() {
                if output == OutputFormat::Text {
                    println!("Deleted pool {name}");
                } else {
                    print_output(
                        output,
                        &serde_json::json!({"status":"ok","action":"pool-delete","name":name}),
                        "",
                    );
                }
            } else {
                let msg = client.error(resp, &format!("pool '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
    }
    Ok(())
}

async fn service_command(
    client: &DaemonClient,
    action: ServiceAction,
    output: OutputFormat,
    config: Config,
) -> Result<()> {
    match action {
        ServiceAction::Create {
            name,
            host_group,
            desired_instances,
            image,
            rootfs,
            kernel,
            initrd,
            vcpus,
            memory,
            userdata,
            env,
            cloud_image,
            disk_size,
            balloon,
            volume,
        } => {
            // Rootfs/kernel resolution:
            //   When --cloud-image is given, rootfs and kernel are omitted from
            //   the request body (the core validates/boots via UEFI).
            //   Otherwise, the existing default-resolution path applies.
            let (rootfs_val, kernel_val) = if cloud_image.is_some() {
                // cloud-image path: kernel and rootfs are not required
                (None, None)
            } else {
                // Only include rootfs/kernel when the user explicitly provided them.
                // Rootfs resolution precedence:
                //   1. --rootfs given: resolve through catalog (same as `husker run`)
                //   2. --image given: treat the value as a rootfs reference (path or
                //      bare image name) and resolve through the same catalog lookup
                //   3. neither: omit; the daemon fills from its own configured default
                let explicit_rootfs = match rootfs {
                    Some(path) => Some(husker::resolve_rootfs_arg(path, &config.data_dir)),
                    None => image.as_ref().map(|img| {
                        husker::resolve_rootfs_arg(PathBuf::from(img), &config.data_dir)
                    }),
                };
                // kernel: use explicit if given, otherwise omit (daemon resolves)
                let explicit_kernel = kernel;
                (explicit_rootfs, explicit_kernel)
            };

            let env_pairs: Vec<(String, String)> = env
                .iter()
                .filter_map(|s| {
                    let (k, v) = s.split_once('=')?;
                    Some((k.to_string(), v.to_string()))
                })
                .collect();

            let mut body = serde_json::json!({
                "name": &name,
                "desired_instances": desired_instances,
                "env": env_pairs,
            });
            if let Some(ref rootfs) = rootfs_val {
                body["rootfs_path"] = serde_json::json!(rootfs);
            }
            if let Some(ref kernel) = kernel_val {
                body["kernel_path"] = serde_json::json!(kernel);
            }
            if let Some(group) = host_group.as_deref() {
                body["host_group"] = serde_json::json!(group);
            }
            if let Some(image_ref) = image.as_deref() {
                body["image"] = serde_json::json!(image_ref);
            }
            if let Some(ref initrd_path) = initrd {
                body["initrd_path"] = serde_json::json!(initrd_path);
            }
            // Initrd default is resolved by the daemon from its own config; omit here.
            if let Some(n) = vcpus {
                body["vcpu_count"] = serde_json::json!(n);
            }
            if let Some(m) = memory {
                body["mem_size_mib"] = serde_json::json!(m);
            }
            if let Some(ref userdata_path) = userdata {
                let script = std::fs::read_to_string(userdata_path).with_context(|| {
                    format!("reading userdata script {}", userdata_path.display())
                })?;
                body["userdata"] = serde_json::json!(script);
            }
            if let Some(ref ci) = cloud_image {
                body["cloud_image"] = serde_json::json!(ci);
            }
            // Applies to cloud images (grown by cloud-init on first boot) and
            // plain rootfs images (resized offline by the daemon) alike.
            if let Some(ref size) = disk_size {
                let bytes = husker::parse_disk_size(size)
                    .map_err(|e| anyhow::anyhow!("--disk-size: {e}"))?;
                body["disk_size"] = serde_json::json!(bytes);
            }
            if balloon {
                body["balloon"] = serde_json::json!(true);
            }
            if let Some(ref vol) = volume {
                body["volume"] = serde_json::json!(vol);
            }

            let resp = client.send(client.post("/v1/services").json(&body)).await?;

            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await?;
                let svc = &body["service"];
                if output == OutputFormat::Text {
                    println!(
                        "Created service {} ({}/{})",
                        svc["name"].as_str().unwrap_or("-"),
                        svc["current_instances"],
                        svc["desired_instances"]
                    );
                    if let Some(created) = body["outcome"]["created"].as_array()
                        && !created.is_empty()
                    {
                        let names: Vec<&str> = created.iter().filter_map(|v| v.as_str()).collect();
                        println!("  created: {}", names.join(", "));
                    }
                    if let Some(failed) = body["outcome"]["failed"].as_array()
                        && !failed.is_empty()
                    {
                        for f in failed {
                            eprintln!(
                                "  failed {}: {}",
                                f["instance"].as_str().unwrap_or("?"),
                                f["error"].as_str().unwrap_or("unknown error")
                            );
                        }
                    }
                } else {
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "service-create",
                            "service": svc,
                            "outcome": body["outcome"],
                        }),
                        "",
                    );
                }
            } else {
                let msg = client.error(resp, &format!("service '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        ServiceAction::List => {
            let resp = client.send(client.get("/v1/services")).await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, "listing services").await;
                exit_with_error(output, msg);
            }

            let services: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "service-list",
                        "services": services,
                    }),
                    "",
                );
            } else if services.is_empty() {
                println!("No services found");
            } else {
                println!(
                    "{:<20} {:>14}   {:<30} {:<36}",
                    "NAME", "RUNNING/DESIRED", "IMAGE", "HOST GROUP ID"
                );
                for service in &services {
                    let current = service["current_instances"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    let desired = service["desired_instances"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<20} {:>14}   {:<30} {:<36}",
                        service["name"].as_str().unwrap_or("-"),
                        format!("{current}/{desired}"),
                        service["image"].as_str().unwrap_or("-"),
                        service["host_group_id"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        ServiceAction::Get { name } => {
            let resp = client
                .send(client.get(format!("/v1/services/{name}")))
                .await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("service '{name}'")).await;
                exit_with_error(output, msg);
            }

            let service: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "service-get",
                        "service": service,
                    }),
                    "",
                );
            } else {
                let s = |key: &str| service[key].as_str().unwrap_or("-");
                println!("Name:              {}", s("name"));
                println!("Desired instances: {}", service["desired_instances"]);
                println!("Current instances: {}", service["current_instances"]);
                println!(
                    "Image:             {}",
                    service["image"].as_str().unwrap_or("-")
                );
                if let Some(ci) = service["cloud_image"].as_str() {
                    println!("Cloud image:       {ci}");
                }
                if let Some(ds) = service["disk_size"].as_u64() {
                    println!("Disk size:         {ds}");
                }
                if service["balloon"].as_bool().unwrap_or(false) {
                    println!("Balloon:           true");
                }
                if let Some(vol) = service["volume"].as_str() {
                    println!("Volume:            {vol}");
                }
                println!(
                    "Host group ID:     {}",
                    service["host_group_id"].as_str().unwrap_or("-")
                );
                println!("ID:                {}", s("id"));
                println!("Created:           {}", s("created_at"));
                println!("Updated:           {}", s("updated_at"));
                if let Some(instances) = service["instances"].as_array()
                    && !instances.is_empty()
                {
                    println!("Instances:");
                    println!("  {:<24} {:>7}  STATE", "NAME", "ORDINAL");
                    for inst in instances {
                        println!(
                            "  {:<24} {:>7}  {}",
                            inst["name"].as_str().unwrap_or("-"),
                            inst["ordinal"],
                            inst["state"].as_str().unwrap_or("-"),
                        );
                    }
                }
            }
        }
        ServiceAction::Scale {
            name,
            desired_instances,
        } => {
            let resp =
                client
                    .send(client.post(format!("/v1/services/{name}/scale")).json(
                        &serde_json::json!({
                            "desired_instances": desired_instances,
                        }),
                    ))
                    .await?;

            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await?;
                let svc = &body["service"];
                if output == OutputFormat::Text {
                    println!(
                        "Scaled service {} to {} (current {})",
                        svc["name"].as_str().unwrap_or("-"),
                        svc["desired_instances"],
                        svc["current_instances"]
                    );
                    let created_count = body["outcome"]["created"]
                        .as_array()
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let destroyed_count = body["outcome"]["destroyed"]
                        .as_array()
                        .map(|a| a.len())
                        .unwrap_or(0);
                    if created_count > 0 || destroyed_count > 0 {
                        println!("  +{created_count} created, -{destroyed_count} destroyed");
                    }
                    if let Some(failed) = body["outcome"]["failed"].as_array()
                        && !failed.is_empty()
                    {
                        for f in failed {
                            eprintln!(
                                "  failed {}: {}",
                                f["instance"].as_str().unwrap_or("?"),
                                f["error"].as_str().unwrap_or("unknown error")
                            );
                        }
                    }
                } else {
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "service-scale",
                            "service": svc,
                            "outcome": body["outcome"],
                        }),
                        "",
                    );
                }
            } else {
                let msg = client.error(resp, &format!("service '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        ServiceAction::Delete { name, yes } => {
            require_confirmation(&format!("Delete service '{name}'?"), yes, output);
            let resp = client
                .send(client.delete(format!("/v1/services/{name}")))
                .await?;

            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await?;
                if output == OutputFormat::Text {
                    println!("Deleted service {name}");
                    if let Some(destroyed) = body["outcome"]["destroyed"].as_array()
                        && !destroyed.is_empty()
                    {
                        let names: Vec<&str> =
                            destroyed.iter().filter_map(|v| v.as_str()).collect();
                        println!("  destroyed: {}", names.join(", "));
                    }
                } else {
                    print_output(
                        output,
                        &serde_json::json!({
                            "status": "ok",
                            "action": "service-delete",
                            "name": &name,
                            "outcome": body["outcome"],
                        }),
                        "",
                    );
                }
            } else {
                let msg = client.error(resp, &format!("service '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
    }
    Ok(())
}

async fn snapshot_command(
    client: &DaemonClient,
    action: SnapshotAction,
    output: OutputFormat,
) -> Result<()> {
    match action {
        SnapshotAction::Create { name, vm } => {
            let resp = client
                .send(client.post("/v1/snapshots").json(&serde_json::json!({
                    "name": &name,
                    "vm": &vm,
                })))
                .await?;

            if resp.status().is_success() {
                let snapshot: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "snapshot-create",
                        "snapshot": snapshot,
                    }),
                    format!(
                        "Created snapshot {} from VM {}",
                        snapshot["name"].as_str().unwrap_or("-"),
                        snapshot["source_vm_name"].as_str().unwrap_or("-")
                    ),
                );
            } else {
                let msg = client.error(resp, &format!("snapshot '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        SnapshotAction::List => {
            let resp = client.send(client.get("/v1/snapshots")).await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, "listing snapshots").await;
                exit_with_error(output, msg);
            }

            let snapshots: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "snapshot-list",
                        "snapshots": snapshots,
                    }),
                    "",
                );
            } else if snapshots.is_empty() {
                println!("No snapshots found");
            } else {
                println!("{:<20} {:<20} FILE", "NAME", "SOURCE VM");
                for snapshot in &snapshots {
                    println!(
                        "{:<20} {:<20} {}",
                        snapshot["name"].as_str().unwrap_or("-"),
                        snapshot["source_vm_name"].as_str().unwrap_or("-"),
                        snapshot["file_path"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        SnapshotAction::Get { name } => {
            let resp = client
                .send(client.get(format!("/v1/snapshots/{name}")))
                .await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("snapshot '{name}'")).await;
                exit_with_error(output, msg);
            }

            let snapshot: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "snapshot-get",
                        "snapshot": snapshot,
                    }),
                    "",
                );
            } else {
                println!("Name:       {}", snapshot["name"].as_str().unwrap_or("-"));
                println!(
                    "Source VM:  {}",
                    snapshot["source_vm_name"].as_str().unwrap_or("-")
                );
                println!(
                    "File:       {}",
                    snapshot["file_path"].as_str().unwrap_or("-")
                );
                println!(
                    "Created:    {}",
                    snapshot["created_at"].as_str().unwrap_or("-")
                );
            }
        }
        SnapshotAction::Restore {
            snapshot,
            name,
            kernel,
            initrd,
            cpus,
            memory,
        } => {
            let mut body = serde_json::json!({
                "name": &name,
                "kernel_path": &kernel,
                "vcpu_count": cpus,
                "mem_size_mib": memory,
            });
            if let Some(initrd_path) = initrd.as_ref() {
                body["initrd_path"] = serde_json::json!(initrd_path);
            }

            let resp = client
                .send(
                    client
                        .post(format!("/v1/snapshots/{snapshot}/restore"))
                        .json(&body),
                )
                .await?;

            if resp.status().is_success() {
                let vm: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "snapshot-restore",
                        "snapshot": snapshot,
                        "vm": vm,
                    }),
                    format!(
                        "Restored snapshot {} into VM {}",
                        snapshot,
                        vm["name"].as_str().unwrap_or("-")
                    ),
                );
            } else {
                let msg = client.error(resp, &format!("snapshot '{snapshot}'")).await;
                exit_with_error(output, msg);
            }
        }
        SnapshotAction::Delete { name, yes } => {
            require_confirmation(&format!("Delete snapshot '{name}'?"), yes, output);
            let resp = client
                .send(client.delete(format!("/v1/snapshots/{name}")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "snapshot-delete",
                        "snapshot": &name,
                    }),
                    format!("Deleted snapshot: {name}"),
                );
            } else {
                let msg = client.error(resp, &format!("snapshot '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
    }
    Ok(())
}

async fn image_command(
    client: &DaemonClient,
    action: ImageAction,
    output: OutputFormat,
) -> Result<()> {
    match action {
        ImageAction::Import {
            name,
            source,
            format,
            kind,
        } => {
            let mut body = serde_json::json!({
                "name": &name,
                "source_path": &source,
            });
            if let Some(image_format) = format.as_deref() {
                body["format"] = serde_json::json!(image_format);
            }
            if let Some(image_kind) = kind.as_deref() {
                body["kind"] = serde_json::json!(image_kind);
            }

            let resp = client.send(client.post("/v1/images").json(&body)).await?;

            if resp.status().is_success() {
                let image: husker_api::ImageResponse = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "image-import",
                        "image": image,
                    }),
                    format!("Imported image: {}", image.name),
                );
            } else {
                let msg = client.error(resp, &format!("image '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        ImageAction::ImportOci { reference, name } => {
            preflight_capability(client, "oci_import").await?;
            let name = name.unwrap_or_else(|| oci_default_image_name(&reference));
            let resp = client
                .send(
                    client
                        .post("/v1/images/import-oci")
                        .json(&serde_json::json!({ "name": &name, "reference": &reference })),
                )
                .await?;

            if resp.status().is_success() {
                let image: husker_api::ImageResponse = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "image-import-oci",
                        "image": image,
                    }),
                    format!("Imported OCI image '{reference}' as '{}'", image.name),
                );
            } else {
                let msg = client.error(resp, &format!("image '{reference}'")).await;
                exit_with_error(output, msg);
            }
        }
        ImageAction::List => {
            let resp = client.send(client.get("/v1/images/catalog")).await?;
            let images: Vec<husker_api::ImageResponse> = if resp.status().is_success() {
                let value: serde_json::Value = resp.json().await?;
                match serde_json::from_value::<Vec<husker_api::ImageResponse>>(value) {
                    Ok(images) => images,
                    Err(_) => {
                        // An older daemon may answer /v1/images/<name> for a
                        // catalog image literally named "catalog"; use its
                        // legacy catalog listing route in that case.
                        let resp = client.send(client.get("/v1/images")).await?;
                        if !resp.status().is_success() {
                            let msg = client.error(resp, "listing images").await;
                            exit_with_error(output, msg);
                        }
                        resp.json().await?
                    }
                }
            } else if resp.status() == reqwest::StatusCode::NOT_FOUND {
                // New CLI against an older daemon that predates /catalog.
                let resp = client.send(client.get("/v1/images")).await?;
                if !resp.status().is_success() {
                    let msg = client.error(resp, "listing images").await;
                    exit_with_error(output, msg);
                }
                resp.json().await?
            } else {
                let msg = client.error(resp, "listing images").await;
                exit_with_error(output, msg);
            };
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "image-list",
                        "images": images,
                    }),
                    "",
                );
            } else if images.is_empty() {
                println!("No images found");
            } else {
                println!(
                    "{:<20} {:<12} {:<8} {:>10}   FILE",
                    "NAME", "KIND", "FORMAT", "SIZE"
                );
                for image in &images {
                    println!(
                        "{:<20} {:<12} {:<8} {:>10}   {}",
                        image.name, image.kind, image.format, image.size_bytes, image.file_path,
                    );
                }
            }
        }
        ImageAction::Get { name } => {
            let resp = client
                .send(client.get(format!("/v1/images/{name}")))
                .await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("image '{name}'")).await;
                exit_with_error(output, msg);
            }

            let image: husker_api::ImageResponse = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "image-get",
                        "image": image,
                    }),
                    "",
                );
            } else {
                println!("Name:        {}", image.name);
                println!("Kind:        {}", image.kind);
                println!("Format:      {}", image.format);
                println!("Size bytes:  {}", image.size_bytes);
                println!("Source path: {}", image.source_path);
                println!("File path:   {}", image.file_path);
                println!("Created:     {}", image.created_at);
            }
        }
        ImageAction::Export { name, destination } => {
            let resp =
                client
                    .send(client.post(format!("/v1/images/{name}/export")).json(
                        &serde_json::json!({
                            "destination_path": &destination,
                        }),
                    ))
                    .await?;

            if resp.status().is_success() {
                let exported: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "image-export",
                        "image": name,
                        "export": exported,
                    }),
                    format!(
                        "Exported image {} to {}",
                        name,
                        exported["destination_path"].as_str().unwrap_or("-")
                    ),
                );
            } else {
                let msg = client.error(resp, &format!("image '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        ImageAction::Delete { name, yes } => {
            require_confirmation(&format!("Delete image '{name}'?"), yes, output);
            let resp = client
                .send(client.delete(format!("/v1/images/{name}")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "image-delete",
                        "image": &name,
                    }),
                    format!("Deleted image: {name}"),
                );
            } else {
                let msg = client.error(resp, &format!("image '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        ImageAction::Pull { from, force } => {
            use husker::images::{AssetState, PullStage};

            let config = load_config(None);
            let timeouts = husker::http::HttpTimeouts::default();
            let configured = from.unwrap_or(config.images_base_url.clone());
            let base_url = husker::images::resolve_download_base(&configured, timeouts)
                .await
                .context("resolving images release URL")?;
            if base_url != configured {
                eprintln!("Resolved {configured} -> {base_url}");
            }
            let manifest = husker::images::fetch_manifest(&base_url, timeouts)
                .await
                .context("fetching SHA256SUMS manifest")?;

            let targets = config.image_pull_targets(std::env::consts::ARCH);
            let specs = husker::images::release_specs(&base_url, &manifest, &targets)?;

            // The kernel and initramfs must come from the SAME image release: a
            // stale kernel paired with a freshly downloaded initramfs fails module
            // loading, so the asset set is pulled as one unit. When every
            // destination already exists the files are compared with the release
            // instead of replaced: one that differs may be an operator's
            // customised image, and only --force overwrites it.
            let all_present = specs.iter().all(|spec| spec.dest.exists());
            let (assets, summary) = if all_present && !force {
                let assets = husker::images::compare_installed(&specs).await?;
                let differing: Vec<&str> = assets
                    .iter()
                    .filter(|asset| asset.state == AssetState::Differs)
                    .map(|asset| asset.name.as_str())
                    .collect();
                let summary = if differing.is_empty() {
                    "All default images already present and match the release (pass --force \
                     to re-download)."
                        .to_string()
                } else {
                    format!(
                        "All default images already present; {} differ from the release: {} \
                         (pass --force to replace them).",
                        differing.len(),
                        differing.join(", ")
                    )
                };
                (assets, summary)
            } else {
                let assets =
                    husker::images::pull_image_set(&specs, timeouts, |spec, stage| match stage {
                        PullStage::Downloading => {
                            eprintln!("Downloading {} -> {}", spec.url, spec.dest.display())
                        }
                        PullStage::Verified => eprintln!("Verified {}", spec.dest.display()),
                    })
                    .await?;
                let summary = format!("Installed {} images.", assets.len());
                (assets, summary)
            };

            print_output(
                output,
                &serde_json::json!({
                    "status": "ok",
                    "action": "image-pull",
                    "source": base_url,
                    "kernel": config.default_kernel,
                    "rootfs": config.default_rootfs,
                    "initrd": config.default_initrd,
                    "assets": assets,
                }),
                summary,
            );
        }
    }
    Ok(())
}

async fn volume_command(
    client: &DaemonClient,
    action: VolumeAction,
    output: OutputFormat,
) -> Result<()> {
    match action {
        VolumeAction::Create { name, size } => {
            let size_bytes =
                husker::parse_disk_size(&size).map_err(|e| anyhow::anyhow!("--size: {e}"))?;
            let body = serde_json::json!({
                "name": &name,
                "size_bytes": size_bytes,
            });

            let resp = client.send(client.post("/v1/volumes").json(&body)).await?;

            if resp.status().is_success() {
                let volume: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "volume-create",
                        "volume": volume,
                    }),
                    format!("Created volume: {}", volume["name"].as_str().unwrap_or("-")),
                );
            } else {
                let msg = client.error(resp, &format!("volume '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        VolumeAction::List => {
            let resp = client.send(client.get("/v1/volumes")).await?;

            if !resp.status().is_success() {
                let msg = client.error(resp, "listing volumes").await;
                exit_with_error(output, msg);
            }

            let volumes: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "volume-list",
                        "volumes": volumes,
                    }),
                    "",
                );
            } else if volumes.is_empty() {
                println!("No volumes found");
            } else {
                println!("{:<20} {:>12}   FILE", "NAME", "SIZE");
                for vol in &volumes {
                    println!(
                        "{:<20} {:>12}   {}",
                        vol["name"].as_str().unwrap_or("-"),
                        vol["size_bytes"].as_u64().unwrap_or(0),
                        vol["file_path"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        VolumeAction::Get { name } => {
            let resp = client
                .send(client.get(format!("/v1/volumes/{name}")))
                .await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("volume '{name}'")).await;
                exit_with_error(output, msg);
            }

            let volume: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "volume-get",
                        "volume": volume,
                    }),
                    "",
                );
            } else {
                println!("Name:     {}", volume["name"].as_str().unwrap_or("-"));
                println!("Size:     {}", volume["size_bytes"].as_u64().unwrap_or(0));
                println!("File:     {}", volume["file_path"].as_str().unwrap_or("-"));
                println!("Created:  {}", volume["created_at"].as_str().unwrap_or("-"));
            }
        }
        VolumeAction::Delete { name, yes } => {
            require_confirmation(
                &format!("Delete volume '{name}'? This destroys its persistent data."),
                yes,
                output,
            );
            let resp = client
                .send(client.delete(format!("/v1/volumes/{name}")))
                .await?;

            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "volume-delete",
                        "name": &name,
                    }),
                    format!("Deleted volume: {name}"),
                );
            } else {
                let msg = client.error(resp, &format!("volume '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
    }
    Ok(())
}

async fn secret_command(
    client: &DaemonClient,
    action: SecretAction,
    output: OutputFormat,
) -> Result<()> {
    match action {
        SecretAction::Create { name, value } => {
            let resp = client
                .send(client.post("/v1/secrets").json(&serde_json::json!({
                    "name": &name,
                    "value": &value,
                })))
                .await?;

            if resp.status().is_success() {
                let secret: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "secret-create",
                        "secret": secret,
                    }),
                    format!("Created secret: {}", secret["name"].as_str().unwrap_or("-")),
                );
            } else {
                let msg = client.error(resp, &format!("secret '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        SecretAction::List => {
            let resp = client.send(client.get("/v1/secrets")).await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, "listing secrets").await;
                exit_with_error(output, msg);
            }

            let secrets: Vec<serde_json::Value> = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "secret-list",
                        "secrets": secrets,
                    }),
                    "",
                );
            } else if secrets.is_empty() {
                println!("No secrets found");
            } else {
                println!("{:<24} UPDATED", "NAME");
                for secret in &secrets {
                    println!(
                        "{:<24} {}",
                        secret["name"].as_str().unwrap_or("-"),
                        secret["updated_at"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        SecretAction::Get { name } => {
            let resp = client
                .send(client.get(format!("/v1/secrets/{name}")))
                .await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("secret '{name}'")).await;
                exit_with_error(output, msg);
            }

            let secret: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "secret-get",
                        "secret": secret,
                    }),
                    "",
                );
            } else {
                println!("Name:     {}", secret["name"].as_str().unwrap_or("-"));
                println!("Created:  {}", secret["created_at"].as_str().unwrap_or("-"));
                println!("Updated:  {}", secret["updated_at"].as_str().unwrap_or("-"));
            }
        }
        SecretAction::Reveal { name } => {
            let resp = client
                .send(client.get(format!("/v1/secrets/{name}/reveal")))
                .await?;
            if !resp.status().is_success() {
                let msg = client.error(resp, &format!("secret '{name}'")).await;
                exit_with_error(output, msg);
            }

            let revealed: serde_json::Value = resp.json().await?;
            if output == OutputFormat::Json {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "secret-reveal",
                        "secret": revealed,
                    }),
                    "",
                );
            } else {
                println!("{}", revealed["value"].as_str().unwrap_or(""));
            }
        }
        SecretAction::Rotate { name, value } => {
            let resp =
                client
                    .send(client.post(format!("/v1/secrets/{name}/rotate")).json(
                        &serde_json::json!({
                            "value": &value,
                        }),
                    ))
                    .await?;
            if resp.status().is_success() {
                let secret: serde_json::Value = resp.json().await?;
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "secret-rotate",
                        "secret": secret,
                    }),
                    format!("Rotated secret: {}", secret["name"].as_str().unwrap_or("-")),
                );
            } else {
                let msg = client.error(resp, &format!("secret '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
        SecretAction::Delete { name, yes } => {
            require_confirmation(&format!("Delete secret '{name}'?"), yes, output);
            let resp = client
                .send(client.delete(format!("/v1/secrets/{name}")))
                .await?;
            if resp.status().is_success() {
                print_output(
                    output,
                    &serde_json::json!({
                        "status": "ok",
                        "action": "secret-delete",
                        "secret": &name,
                    }),
                    format!("Deleted secret: {name}"),
                );
            } else {
                let msg = client.error(resp, &format!("secret '{name}'")).await;
                exit_with_error(output, msg);
            }
        }
    }
    Ok(())
}

use husker_api::{WsShellInput, WsShellOutput};

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Stream one non-interactive command over the daemon WebSocket. `None` means
/// the selected daemon predates the route and the caller should use buffered
/// exec. Errors after a successful upgrade are never retried, preventing an
/// interrupted command from being executed twice.
async fn run_exec_ws(
    target: &DaemonTarget,
    name: &str,
    request: &ExecRequest,
    stdin: bool,
) -> Result<Option<i32>> {
    target
        .daemon()
        .exec_stream(name, request, stdin, render_text_exec_event)
        .await
}

fn render_text_exec_event(event: DaemonExecEvent) -> Result<()> {
    use std::io::Write;

    if let Some(warning) = event.compatibility_warning() {
        eprintln!("warning: {warning}");
    }
    match event {
        DaemonExecEvent::Started { .. } => {}
        DaemonExecEvent::Stdout(bytes) => {
            std::io::stdout().write_all(&bytes)?;
            std::io::stdout().flush()?;
        }
        DaemonExecEvent::Stderr(bytes) => {
            std::io::stderr().write_all(&bytes)?;
            std::io::stderr().flush()?;
        }
    }
    Ok(())
}

/// The refusal `husker shell` makes before opening a session, with its
/// remedy, or `None` when the daemon takes the session.
///
/// Mirrors the daemon's rule: a `running` VM takes the session, and a
/// `suspended` VM is resumed on connect unless it opted out of `auto_resume`
/// (the daemon reports that field only for VMs with an idle policy; every
/// other VM resumes on connect). Any other state is refused here, so the
/// WebSocket is never opened for a VM the daemon would turn away and the
/// remedy is named.
fn shell_refusal(name: &str, state: &str, auto_resume: Option<bool>) -> Option<ApiFailure> {
    match state {
        "running" => return None,
        "suspended" if auto_resume != Some(false) => return None,
        _ => {}
    }
    Some(ApiFailure::with_kind(
        CliErrorKind::VmNotRunning,
        format!("VM '{name}' is {state}, expected running"),
        state_remedy(name, state),
    ))
}

/// The command that brings a VM in `state` to running, for the states the
/// caller can act on. A VM still being created, failed, or in the middle of a
/// suspend has no such command, so the daemon's message stands alone.
fn state_remedy(name: &str, state: &str) -> Option<String> {
    match state {
        "stopped" => Some("start the VM first with `husker run`".to_string()),
        "paused" | "suspended" => Some(format!("resume the VM first with `husker resume {name}`")),
        _ => None,
    }
}

/// The JSON the CLI prints for a successful resume. `outcome` is `null` for a
/// legacy daemon that does not report one.
fn resume_body(name: &str, report: &ResumeReport) -> serde_json::Value {
    let mut body = serde_json::json!({
        "status": "ok",
        "action": "resume",
        "vm": name,
        "outcome": report.outcome,
    });
    if let Some(warning) = &report.warning {
        body["warning"] = warning.as_str().into();
    }
    body
}

/// The outcomes a daemon reports for a successful resume.
const RESUME_OUTCOMES: [&str; 4] = ["already_running", "unpaused", "restored", "cold_booted"];

/// What a successful resume answer says. `outcome` is `None` only for the
/// legacy 204 of a daemon that predates the report: the resume succeeded but
/// how is not known.
#[derive(Debug, PartialEq, Eq)]
struct ResumeReport {
    outcome: Option<String>,
    warning: Option<String>,
}

/// Read the answer to a successful resume. A daemon that predates the outcome
/// report answers 204 with no body. Every other success must name one of
/// [`RESUME_OUTCOMES`], because an unreadable or unrecognized 200 does not say
/// whether the guest woke or was rebuilt from a cold boot.
fn parse_resume_reply(status: reqwest::StatusCode, body: &[u8]) -> Result<ResumeReport, String> {
    if status == reqwest::StatusCode::NO_CONTENT {
        return Ok(ResumeReport {
            outcome: None,
            warning: None,
        });
    }
    let unknown = |why: String| {
        format!(
            "the daemon accepted the resume but its answer ({status}) {why}; the outcome is unknown, check the VM with `husker get`"
        )
    };
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| unknown(format!("could not be read ({error})")))?;
    let outcome = value
        .get("outcome")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| unknown("carries no outcome".into()))?;
    if !RESUME_OUTCOMES.contains(&outcome) {
        return Err(unknown(format!("reports the unknown outcome '{outcome}'")));
    }
    Ok(ResumeReport {
        outcome: Some(outcome.to_owned()),
        warning: value
            .get("warning")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

/// Add the remedy for a lifecycle command the daemon refused because of the
/// VM's state. The state comes from the refusal's details, never from the
/// words of its message, so a VM whose name mentions a state gets no wrong
/// advice and a refusal for another reason gets none at all.
fn add_state_remedy(failure: &mut ApiFailure, name: &str) {
    if let Some(hint) = failure
        .refused_vm_state()
        .and_then(|state| state_remedy(name, state))
    {
        failure.add_hint(hint);
    }
}

/// Run an interactive shell session inside a VM.
///
/// Every shell goes through the daemon's WebSocket route, on every host, so
/// the session guard, audit log, metrics and agent readiness wait apply to it
/// like to any other guest access. `connect_timeout_secs` bounds that wait;
/// `None` leaves it to the daemon's boot-mode default.
async fn run_shell(
    target: &DaemonTarget,
    name: &str,
    command: Option<&str>,
    connect_timeout_secs: Option<u64>,
    output: OutputFormat,
) -> Result<()> {
    // A shell bridges the terminal's raw stdin, so a pipe cannot drive it.
    // Refuse before any request: the daemon must never start a session that
    // could not have been used.
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        exit_with_error(
            output,
            ApiFailure::with_kind(
                CliErrorKind::InvalidUsage,
                "`husker shell` needs an interactive terminal: stdin is not a TTY",
                Some(
                    "run it from a terminal, or use `husker exec` for a non-interactive command"
                        .into(),
                ),
            ),
        );
    }

    // A VM the daemon would refuse is reported with its remedy before the
    // WebSocket is opened.
    let client = target.daemon();
    let vm = client.vm(name).await?;
    if let Some(failure) = shell_refusal(name, &vm.state, vm.auto_resume) {
        exit_with_error(output, failure);
    }

    let ws_url = target
        .api_url()
        .replacen("http://", "ws://", 1)
        .replacen("https://", "wss://", 1);
    let url = format!("{ws_url}/v1/vms/{name}/shell");

    let mut ws_request = url
        .into_client_request()
        .context("building websocket request")?;
    if let Some(token) = target.api_token() {
        let value = format!("Bearer {token}");
        let header = tungstenite::http::HeaderValue::from_str(&value)
            .context("invalid API token for websocket auth header")?;
        ws_request
            .headers_mut()
            .insert(tungstenite::http::header::AUTHORIZATION, header);
    }

    let (ws_stream, _) = match tokio_tungstenite::connect_async(ws_request).await {
        Ok(value) => value,
        Err(tungstenite::Error::Http(response)) => {
            match classify_handshake(*response, &format!("VM '{name}'")) {
                HandshakeRefusal::RouteMissing => exit_with_error(
                    output,
                    ApiFailure::with_kind(
                        CliErrorKind::NotFound,
                        "the daemon does not serve the interactive shell route",
                        Some(
                            "upgrade the daemon; GET /api-docs/openapi.json lists the routes it serves"
                                .into(),
                        ),
                    ),
                ),
                HandshakeRefusal::Refused(failure) => exit_with_error(output, failure),
            }
        }
        Err(error) => return Err(error).context("connecting to daemon WebSocket"),
    };

    let (mut ws_sink, mut ws_recv) = ws_stream.split();

    let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));

    let start_msg = serde_json::to_string(&WsShellInput::Start {
        command: command.map(String::from),
        cols,
        rows,
        connect_timeout_secs,
    })?;
    ws_sink
        .send(tungstenite::Message::Text(start_msg.into()))
        .await
        .context("sending start message")?;

    // Wait for Started response.
    let started = ws_recv.next().await.context("no response from server")?;
    match started {
        Ok(tungstenite::Message::Text(text)) => {
            let msg: WsShellOutput =
                serde_json::from_str(&text).context("invalid server message")?;
            match msg {
                WsShellOutput::Started => {}
                WsShellOutput::Error {
                    kind,
                    message,
                    hint,
                    status,
                } => exit_with_error(output, ApiFailure::from_frame(kind, message, hint, status)),
                _ => exit_with_error(output, "unexpected response from server"),
            }
        }
        Ok(_) => anyhow::bail!("unexpected message type from server"),
        Err(e) => anyhow::bail!("WebSocket error: {e}"),
    }

    crossterm::terminal::enable_raw_mode().context("enabling raw mode")?;

    let result = run_shell_ws_bridge(&mut ws_sink, &mut ws_recv).await;

    crossterm::terminal::disable_raw_mode().ok();
    println!();

    // Exit immediately — tokio's stdin reader holds a blocking thread that
    // prevents clean runtime shutdown. process::exit() is the standard pattern
    // for interactive CLI tools that use raw stdin.
    match result {
        Ok(exit_code) => std::process::exit(exit_code),
        Err(e) => exit_with_error(output, ApiFailure::from_error(&e)),
    }
}

/// Bridge raw stdin/stdout to a WebSocket shell session.
///
/// Reads raw stdin bytes directly (preserving escape sequences as-is) and
/// detects terminal resizes via SIGWINCH. Handles SIGHUP for graceful shutdown.
async fn run_shell_ws_bridge(
    ws_sink: &mut futures_util::stream::SplitSink<WsStream, tungstenite::Message>,
    ws_recv: &mut futures_util::stream::SplitStream<WsStream>,
) -> Result<i32> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut stdin = tokio::io::stdin();
    let mut stdin_buf = vec![0u8; 1024];
    let mut sigwinch = signal(SignalKind::window_change()).context("registering SIGWINCH")?;
    let mut sighup = signal(SignalKind::hangup()).context("registering SIGHUP")?;

    loop {
        tokio::select! {
            result = stdin.read(&mut stdin_buf) => {
                match result {
                    Ok(0) => return Ok(0),
                    Ok(n) => {
                        let encoded = husker_agent_proto::base64_encode(&stdin_buf[..n]);
                        let msg = serde_json::to_string(&WsShellInput::Data { data: encoded })?;
                        ws_sink.send(tungstenite::Message::Text(msg.into())).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            _ = sigwinch.recv() => {
                if let Ok((cols, rows)) = crossterm::terminal::size() {
                    let msg = serde_json::to_string(&WsShellInput::Resize { cols, rows })?;
                    ws_sink.send(tungstenite::Message::Text(msg.into())).await?;
                }
            }
            _ = sighup.recv() => {
                let _ = ws_sink.send(tungstenite::Message::Close(None)).await;
                return Ok(0);
            }
            ws_msg = ws_recv.next() => {
                match ws_msg {
                    Some(Ok(tungstenite::Message::Text(text))) => {
                        let msg: WsShellOutput = serde_json::from_str(&text)?;
                        match msg {
                            WsShellOutput::Data { data } => {
                                let bytes = husker_agent_proto::base64_decode(&data)
                                    .map_err(|e| anyhow::anyhow!("base64 decode: {e}"))?;
                                use std::io::Write;
                                std::io::stdout().write_all(&bytes)?;
                                std::io::stdout().flush()?;
                            }
                            WsShellOutput::Exit { exit_code } => {
                                return Ok(exit_code);
                            }
                            WsShellOutput::Error { kind, message, hint, status } => {
                                return Err(ApiFailure::from_frame(kind, message, hint, status).into());
                            }
                            WsShellOutput::Started => {}
                        }
                    }
                    Some(Ok(tungstenite::Message::Close(_))) | None => return Ok(0),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(anyhow::anyhow!("WebSocket error: {e}")),
                }
            }
        }
    }
}

enum CpPath {
    Local(PathBuf),
    Vm { name: String, path: String },
}

fn parse_octal_mode(s: &str) -> Result<u32, String> {
    u32::from_str_radix(s, 8).map_err(|e| format!("invalid octal mode: {e}"))
}

fn parse_cp_path(s: &str) -> CpPath {
    if let Some(colon_pos) = s.find(':') {
        let name = &s[..colon_pos];
        let path = &s[colon_pos + 1..];
        if !name.is_empty() && !path.is_empty() {
            return CpPath::Vm {
                name: name.to_string(),
                path: path.to_string(),
            };
        }
    }
    CpPath::Local(PathBuf::from(s))
}

/// One validated setting of the effective configuration. `env_override` names
/// the `HUSKER_*` variable whose value was checked in place of the file's, so
/// a reader knows which source to edit.
#[derive(Serialize)]
struct ConfigCheckItem {
    name: String,
    status: CheckStatus,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    env_override: Option<&'static str>,
}

/// The outcome of `config check`: one list of checks that both the JSON
/// document and the text rendering are produced from, so the two never
/// disagree on a status, a message or the order of checks.
#[derive(Serialize)]
struct ConfigCheckReport {
    status: &'static str,
    config_file: Option<String>,
    source: &'static str,
    checks: Vec<ConfigCheckItem>,
}

impl ConfigCheckReport {
    fn push(
        &mut self,
        name: impl Into<String>,
        status: CheckStatus,
        message: impl Into<String>,
        env_override: Option<&'static str>,
    ) {
        self.checks.push(ConfigCheckItem {
            name: name.into(),
            status,
            message: message.into(),
            env_override,
        });
    }

    /// True when a check found something the daemon would fail on; warnings
    /// do not count.
    fn has_failure(&self) -> bool {
        self.checks
            .iter()
            .any(|check| check.status == CheckStatus::Fail)
    }

    fn finish(&mut self) {
        self.status = if self.has_failure() { "error" } else { "ok" };
    }
}

/// The variable named when it is set: `apply_env_overrides` copies every
/// string and path variable verbatim, so set means in effect.
fn env_override(var: &'static str) -> Option<&'static str> {
    std::env::var(var).is_ok().then_some(var)
}

/// A numeric override is in effect only when it parses; the daemon keeps the
/// file's value otherwise, so the check must not credit the variable.
fn numeric_env_override(var: &'static str) -> Option<&'static str> {
    std::env::var(var)
        .ok()
        .filter(|value| value.parse::<u64>().is_ok())
        .map(|_| var)
}

/// The variable that moved a default image path: its own override, or
/// `HUSKER_DATA_DIR` when the path followed the data directory.
fn image_path_override(
    config: &Config,
    var: &'static str,
    path: &Path,
    derive: fn(&Path) -> PathBuf,
) -> Option<&'static str> {
    env_override(var).or_else(|| {
        env_override("HUSKER_DATA_DIR").filter(|_| config.is_derived_path(path, derive))
    })
}

/// True when the initrd path is one husker derived for itself rather than one
/// the operator named. A derived path only exists once a kernel has been
/// downloaded, and the boot path drops a missing initrd and starts the VM
/// without one, so its absence is not a broken configuration.
fn is_derived_initrd(config: &Config, initrd: &Path) -> bool {
    config.is_derived_path(initrd, husker::default_initrd_path_for)
}

/// A path that must name an existing regular file.
fn regular_file_check(path: &Path) -> (CheckStatus, String) {
    let shown = path.display();
    if path.is_file() {
        (CheckStatus::Ok, shown.to_string())
    } else if path.exists() {
        (CheckStatus::Fail, format!("{shown}: not a regular file"))
    } else {
        (CheckStatus::Fail, format!("{shown}: not found"))
    }
}

/// Status of the configured data directory without creating it. `config check`
/// is a read-only command: the daemon creates its data directory on first
/// start, so a directory that does not exist yet is a warning, while a path
/// that exists and is not a directory is a failure the daemon would hit.
fn data_dir_check(path: &Path) -> (CheckStatus, String) {
    let shown = path.display();
    if path.is_dir() {
        (CheckStatus::Ok, shown.to_string())
    } else if path.exists() {
        (CheckStatus::Fail, format!("{shown}: not a directory"))
    } else {
        (
            CheckStatus::Warn,
            format!("{shown}: not created yet; the daemon creates it on first start"),
        )
    }
}

/// A program the daemon starts: the configured path, or a name resolved
/// against PATH the way the daemon resolves it.
#[cfg(all(feature = "linux-net", target_os = "linux"))]
fn program_check(configured: &Path) -> (CheckStatus, String) {
    match find_in_path(configured) {
        Some(resolved) if resolved == configured => {
            (CheckStatus::Ok, resolved.display().to_string())
        }
        Some(resolved) => (
            CheckStatus::Ok,
            format!("{} -> {}", configured.display(), resolved.display()),
        ),
        None if configured.is_file() => (
            CheckStatus::Fail,
            format!("{}: not executable", configured.display()),
        ),
        None => (
            CheckStatus::Fail,
            format!("{}: not found", configured.display()),
        ),
    }
}

/// The Firecracker the daemon would run. Its version is not read: that takes
/// running it, and this command only reads. The daemon reports it at startup.
#[cfg(all(feature = "linux-net", target_os = "linux"))]
fn firecracker_check(config: &Config) -> (CheckStatus, String) {
    let configured = &config.firecracker_bin;
    match daemon::resolve_firecracker(config) {
        Some(resolved) if resolved == *configured => {
            (CheckStatus::Ok, resolved.display().to_string())
        }
        Some(resolved) => (
            CheckStatus::Ok,
            format!("{} -> {}", configured.display(), resolved.display()),
        ),
        None => program_check(configured),
    }
}

/// A host tool one feature needs but the daemon starts without: absent is a
/// warning that names what stops working. Found by the same PATH lookup the
/// daemon uses, not by running the tool, whose version flags differ.
#[cfg(any(all(feature = "linux-net", target_os = "linux"), target_os = "macos"))]
fn tool_check(name: &str, consequence: &str) -> (CheckStatus, String) {
    match find_in_path(Path::new(name)) {
        Some(resolved) => (CheckStatus::Ok, resolved.display().to_string()),
        None => (CheckStatus::Warn, format!("not found; {consequence}")),
    }
}

/// A firmware file cloud-image boot needs: absent is a warning, as the daemon
/// serves every other VM kind without it.
#[cfg(all(feature = "linux-net", target_os = "linux"))]
fn optional_file_check(path: &Path, consequence: &str) -> (CheckStatus, String) {
    let shown = path.display();
    if path.exists() {
        (CheckStatus::Ok, shown.to_string())
    } else {
        (
            CheckStatus::Warn,
            format!("{shown}: not found; {consequence}"),
        )
    }
}

/// Load the configuration the way the daemon does and validate every
/// effective value, environment overrides included. Nothing here prints or
/// exits: a file that cannot be read or parsed is the report's one failing
/// check, and the caller renders the report and chooses the exit code.
fn build_config_check_report(explicit_path: Option<&Path>) -> ConfigCheckReport {
    let path = resolve_config_path(explicit_path);
    let mut report = ConfigCheckReport {
        status: "ok",
        config_file: Some(path.display().to_string()),
        source: "file",
        checks: Vec::new(),
    };
    let loaded = match std::fs::read_to_string(&path) {
        Ok(contents) => match toml::from_str::<Config>(&contents) {
            Ok(config) => {
                report.push("config_file", CheckStatus::Ok, "parsed successfully", None);
                Some(config)
            }
            Err(error) => {
                report.push(
                    "config_file",
                    CheckStatus::Fail,
                    format!("parse error: {error}"),
                    None,
                );
                None
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && explicit_path.is_none() => {
            report.config_file = None;
            report.source = "defaults";
            report.push(
                "config_file",
                CheckStatus::Ok,
                "using defaults; no config file found",
                None,
            );
            Some(Config::default())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.push("config_file", CheckStatus::Fail, "not found", None);
            None
        }
        Err(error) => {
            report.push("config_file", CheckStatus::Fail, error.to_string(), None);
            None
        }
    };
    if let Some(mut config) = loaded {
        apply_env_overrides(&mut config);
        check_effective_config(&config, &mut report);
    }
    report.finish();
    report
}

/// Every check of a loaded configuration, in the order both renderings show
/// them.
fn check_effective_config(config: &Config, report: &mut ConfigCheckReport) {
    let (status, message) = data_dir_check(&config.data_dir);
    report.push("data_dir", status, message, env_override("HUSKER_DATA_DIR"));

    let (status, message) = regular_file_check(&config.default_kernel);
    report.push(
        "default_kernel",
        status,
        message,
        image_path_override(
            config,
            "HUSKER_DEFAULT_KERNEL",
            &config.default_kernel,
            husker::default_kernel_path_for,
        ),
    );
    let (status, message) = regular_file_check(&config.default_rootfs);
    report.push(
        "default_rootfs",
        status,
        message,
        image_path_override(
            config,
            "HUSKER_DEFAULT_ROOTFS",
            &config.default_rootfs,
            husker::default_rootfs_path_for,
        ),
    );
    if let Some(initrd) = &config.default_initrd {
        let (status, message) = if !initrd.exists() && is_derived_initrd(config, initrd) {
            (
                CheckStatus::Warn,
                format!(
                    "{}: not downloaded yet; VMs boot without an initrd",
                    initrd.display()
                ),
            )
        } else {
            regular_file_check(initrd)
        };
        report.push(
            "default_initrd",
            status,
            message,
            image_path_override(
                config,
                "HUSKER_DEFAULT_INITRD",
                initrd,
                husker::default_initrd_path_for,
            ),
        );
    }

    let (status, message) = match reqwest::Url::parse(&config.images_base_url) {
        Ok(_) => (CheckStatus::Ok, config.images_base_url.clone()),
        Err(error) => (
            CheckStatus::Fail,
            format!("{}: {error}", config.images_base_url),
        ),
    };
    report.push(
        "images_base_url",
        status,
        message,
        env_override("HUSKER_IMAGES_BASE_URL"),
    );

    #[cfg(all(feature = "linux-net", target_os = "linux"))]
    check_host_backend(config, report);
    #[cfg(target_os = "macos")]
    {
        let (status, message) = tool_check("qemu-img", "cloud images need it: brew install qemu");
        report.push("qemu-img", status, message, None);
    }

    if let Some(size) = &config.default_disk_size {
        let (status, message) = match husker::parse_disk_size(size) {
            Ok(_) => (CheckStatus::Ok, size.clone()),
            Err(error) => (CheckStatus::Fail, error.to_string()),
        };
        report.push(
            "default_disk_size",
            status,
            message,
            env_override("HUSKER_DEFAULT_DISK_SIZE"),
        );
    }
    let (status, message) = if config.exec_timeout_max_secs < config.exec_timeout_secs {
        (
            CheckStatus::Fail,
            format!(
                "{}: must be >= exec_timeout_secs ({})",
                config.exec_timeout_max_secs, config.exec_timeout_secs
            ),
        )
    } else {
        (CheckStatus::Ok, config.exec_timeout_max_secs.to_string())
    };
    report.push(
        "exec_timeout_max_secs",
        status,
        message,
        numeric_env_override("HUSKER_EXEC_TIMEOUT_MAX_SECS"),
    );

    let mut profile_names: Vec<&String> = config.profiles.keys().collect();
    profile_names.sort();
    for name in profile_names {
        let (status, message) = profile_check(&config.profiles[name.as_str()], &config.data_dir);
        report.push(format!("profile.{name}"), status, message, None);
    }
}

/// A profile is valid when every value it sets is well-formed and every file
/// it names exists. A `rootfs` is judged the way `run --profile` resolves it:
/// an existing path or a pulled image under `<data_dir>/images` is a file
/// check; a path-shaped value that does not exist is a failure; any other
/// name is a catalog image or an OCI reference the daemon resolves, which the
/// check reports rather than verifying, since the catalog lives in the daemon.
fn profile_check(profile: &Profile, data_dir: &Path) -> (CheckStatus, String) {
    let rootfs = profile_rootfs(profile, data_dir);
    let problems = profile_problems(profile, rootfs.as_ref());
    if !problems.is_empty() {
        return (CheckStatus::Fail, problems.join("; "));
    }
    let mut message = "valid".to_string();
    if let Some(ProfileRootfs::DaemonResolved(name)) = &rootfs {
        message.push_str(&format!(
            "; rootfs {name} is a catalog image or OCI reference, resolved by the daemon"
        ));
    }
    (CheckStatus::Ok, message)
}

/// How `run --profile` treats a profile's `rootfs`.
enum ProfileRootfs {
    /// An existing path, as given or under `<data_dir>/images`.
    File,
    /// A path-shaped value that does not exist.
    Missing(PathBuf),
    /// A catalog image name or OCI reference the daemon resolves.
    DaemonResolved(String),
}

fn profile_rootfs(profile: &Profile, data_dir: &Path) -> Option<ProfileRootfs> {
    let resolved = husker::resolve_rootfs_arg(profile.rootfs.clone()?, data_dir);
    if resolved.exists() {
        return Some(ProfileRootfs::File);
    }
    let name = resolved.to_string_lossy().into_owned();
    Some(if husker_core::looks_like_path(&name) {
        ProfileRootfs::Missing(resolved)
    } else {
        ProfileRootfs::DaemonResolved(name)
    })
}

/// The Linux host side: the selected backend and its binaries, the network
/// uplink, and the tools behind cloud images and volumes.
#[cfg(all(feature = "linux-net", target_os = "linux"))]
fn check_host_backend(config: &Config, report: &mut ConfigCheckReport) {
    // `apply_env_overrides` keeps the file's backend when HUSKER_VMM names an
    // unknown one, so the override is reported here rather than credited.
    let vmm_from_env = std::env::var("HUSKER_VMM").ok();
    let ignored_override = vmm_from_env.as_deref().and_then(|value| {
        value
            .parse::<husker_vmm::VmmKind>()
            .err()
            .map(|error| format!("HUSKER_VMM={value} is ignored: {error}"))
    });
    match ignored_override {
        Some(reason) => report.push(
            "vmm",
            CheckStatus::Warn,
            format!("{}; {reason}", config.vmm),
            None,
        ),
        None => report.push(
            "vmm",
            CheckStatus::Ok,
            config.vmm.to_string(),
            vmm_from_env.map(|_| "HUSKER_VMM"),
        ),
    }

    let (status, message) = firecracker_check(config);
    report.push(
        "firecracker_bin",
        status,
        message,
        env_override("HUSKER_FIRECRACKER_BIN"),
    );
    if config.vmm == husker_vmm::VmmKind::Qemu {
        let (status, message) = program_check(&config.qemu_bin);
        report.push("qemu_bin", status, message, env_override("HUSKER_QEMU_BIN"));
        // QEMU needs hardware acceleration and the vsock host device.
        for (device, remedy) in [
            ("/dev/kvm", ""),
            ("/dev/vhost-vsock", "; load the vhost_vsock kernel module"),
        ] {
            let (status, message) = if Path::new(device).exists() {
                (CheckStatus::Ok, "present".to_string())
            } else {
                (CheckStatus::Fail, format!("missing{remedy}"))
            };
            report.push(device, status, message, None);
        }
    }

    // The uplink resolves exactly like the daemon's ("auto" follows the
    // default route), and anything that breaks guest egress is a failure.
    let uplink = husker_net::resolve_host_interface(&config.host_interface);
    let shown = if uplink.source == husker_net::HostInterfaceSource::Configured {
        uplink.effective.clone()
    } else {
        format!("{} -> {}", config.host_interface, uplink.effective)
    };
    let (status, message) = if uplink.warnings.is_empty() {
        (CheckStatus::Ok, shown)
    } else {
        (
            CheckStatus::Fail,
            format!("{shown}: {}", uplink.warnings.join("; ")),
        )
    };
    report.push(
        "host_interface",
        status,
        message,
        env_override("HUSKER_HOST_INTERFACE"),
    );
    let (status, message) = match parse_cidr(&config.bridge_subnet) {
        Ok(_) => (CheckStatus::Ok, config.bridge_subnet.clone()),
        Err(error) => (
            CheckStatus::Fail,
            format!("{}: {error}", config.bridge_subnet),
        ),
    };
    report.push(
        "bridge_subnet",
        status,
        message,
        env_override("HUSKER_BRIDGE_SUBNET"),
    );
    // A configured LAN bridge is pre-created by the administrator, so it has
    // to exist already.
    if let Some(bridge) = &config.lan_bridge {
        let found = std::process::Command::new("ip")
            .args(["link", "show", bridge])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        let (status, message) = if found {
            (CheckStatus::Ok, bridge.clone())
        } else {
            (CheckStatus::Fail, format!("{bridge}: not found"))
        };
        report.push(
            "lan_bridge",
            status,
            message,
            env_override("HUSKER_LAN_BRIDGE"),
        );
    }

    let (status, message) = optional_file_check(&config.ovmf_code, "cloud-image boot unavailable");
    report.push(
        "ovmf_code",
        status,
        message,
        env_override("HUSKER_OVMF_CODE"),
    );
    let (status, message) = optional_file_check(&config.ovmf_vars, "cloud-image boot unavailable");
    report.push(
        "ovmf_vars",
        status,
        message,
        env_override("HUSKER_OVMF_VARS"),
    );
    let (status, message) = tool_check("qemu-img", "cloud-image disk resize unavailable");
    report.push("qemu-img", status, message, None);
    let (status, message) = tool_check("mkfs.ext4", "volumes unavailable");
    report.push("mkfs.ext4", status, message, None);
}

/// Everything wrong with a profile, in the order its keys are checked.
fn profile_problems(profile: &Profile, rootfs: Option<&ProfileRootfs>) -> Vec<String> {
    let mut problems = Vec::new();
    for key in &profile.ssh_keys {
        let path = expand_tilde(key);
        if !path.exists() {
            problems.push(format!("ssh key {} not found", path.display()));
        }
    }
    if let Some(ProfileRootfs::Missing(path)) = rootfs {
        problems.push(format!("rootfs {} not found", path.display()));
    }
    for path in [&profile.kernel, &profile.initrd].into_iter().flatten() {
        if !path.exists() {
            problems.push(format!("{} not found", path.display()));
        }
    }
    if let Some(size) = &profile.disk_size
        && let Err(error) = husker::parse_disk_size(size)
    {
        problems.push(format!("disk_size: {error}"));
    }
    if let Some(vmm) = &profile.vmm
        && let Err(error) = vmm.parse::<husker_vmm::VmmKind>()
    {
        problems.push(format!("vmm: {error}"));
    }
    for entry in &profile.env {
        if !entry.contains('=') {
            problems.push(format!("env entry '{entry}' is not KEY=VALUE"));
        }
    }
    problems
}

/// The text rendering of a report: where the configuration came from, then
/// one `[ok  /warn/FAIL] name: message` line per check in the report's order
/// and words, naming the variable an environment override came from.
fn render_config_check_text(report: &ConfigCheckReport) -> String {
    let mut lines = vec![match &report.config_file {
        Some(path) => format!("Config: {path}"),
        None => "Config: defaults (no config file found)".to_string(),
    }];
    for check in &report.checks {
        let mut line = format!(
            "[{}] {}: {}",
            status_tag(check.status),
            check.name,
            check.message
        );
        if let Some(var) = check.env_override {
            line.push_str(&format!(" (from {var})"));
        }
        lines.push(line);
    }
    lines.join("\n") + "\n"
}

/// Validate the configuration and report it in the requested format. One
/// report feeds both renderings, and the exit code follows its status.
fn check_config(explicit_path: Option<&Path>, output: OutputFormat) -> Result<()> {
    let report = build_config_check_report(explicit_path);
    if output == OutputFormat::Json {
        let value = structured_output("config check", &report)?;
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print!("{}", render_config_check_text(&report));
    }
    if report.has_failure() {
        std::process::exit(exit_code::GENERAL);
    }
    Ok(())
}

/// Default guest path the working-tree archive is uploaded to for `--sync-cwd`.
pub(crate) const SYNC_ARCHIVE_GUEST_PATH: &str = "/tmp/.husker-sync.tgz";
/// Default guest directory the working tree is extracted into for `--sync-cwd`.
pub(crate) const SYNC_WORKDIR: &str = "/work";
/// Guest path the retrieval archive (`--out`/`--write-back`) is built at.
pub(crate) const SYNC_OUTPUT_GUEST_PATH: &str = "/tmp/.husker-out.tgz";
/// Guest path the retrieval manifest is written to: one line per requested
/// pattern that matched nothing, as its 1-based position in the request. The
/// file is created before any matching happens and truncated first, so the host
/// can tell "every pattern matched" (present and empty) from "the wrapper never
/// got this far" (absent) - two facts an absent archive alone conflates, and the
/// conflation is why an unretrievable artifact used to be reported as one the
/// command never produced. Positions rather than the patterns themselves because
/// a position is always digits: no quoting, no separator that a path could
/// contain.
pub(crate) const SYNC_MANIFEST_GUEST_PATH: &str = "/tmp/.husker-out.manifest";

/// Whether `dir` sits inside a git working tree, according to git itself.
///
/// The presence of a `.git` entry is not the test. A linked worktree keeps a pointer
/// *file* there, and a subdirectory of a repository has no entry at all; both are inside
/// the repository and both are still governed by its ignore rules. `git` being absent or
/// failing answers "no", so an unusual environment falls back to a plain walk instead of
/// failing the job.
fn is_inside_git_work_tree(dir: &Path) -> bool {
    std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.starts_with(b"true"))
}

/// Collect the set of files to sync into a `--sync-cwd` sandbox, relative to `dir`.
///
/// Inside a git repository the list is git-aware: tracked plus untracked-but-not-ignored
/// files (so gitignored build dirs like `target/` and secrets like `.env` are excluded
/// by construction, and a broken index fails closed instead of falling back to a plain
/// walk). Outside a git repository it walks every regular file under `dir`, skipping `.git`.
pub(crate) fn collect_sync_paths(dir: &Path) -> Result<Vec<PathBuf>> {
    if is_inside_git_work_tree(dir) {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ])
            .output()
            .context("running git ls-files for --sync-cwd")?;
        if !out.status.success() {
            anyhow::bail!(
                "git ls-files failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let mut paths: Vec<PathBuf> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| PathBuf::from(String::from_utf8_lossy(s).into_owned()))
            .collect();
        paths.sort();
        paths.dedup();
        Ok(paths)
    } else {
        let mut paths = Vec::new();
        collect_walk(dir, dir, &mut paths)?;
        paths.sort();
        Ok(paths)
    }
}

/// Recursively collect regular files under `dir` (relative to `root`), skipping `.git`.
///
/// `.git` is skipped whether it is a directory or a worktree's pointer file: the pointer
/// names a gitdir on the host that does not exist in the guest, so syncing it leaves the
/// guest looking at a repository it cannot read.
fn collect_walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        if entry.file_name() == ".git" {
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_walk(root, &entry.path(), out)?;
        } else if file_type.is_file()
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// A packed `--sync-cwd` working tree, and what went into it.
///
/// The counts travel with the bytes so the job can say what it is about to
/// upload. A sync is normally a few megabytes; when it is not, the cause is a
/// directory nobody meant to send, and the only moment that is cheap to notice
/// is before the upload starts.
pub(crate) struct SyncArchive {
    /// The gzip-compressed tar, as it goes over the wire.
    pub(crate) bytes: Vec<u8>,
    /// Relative paths packed into the archive (reused by `--write-back` without
    /// running `collect_sync_paths` a second time).
    pub(crate) paths: Vec<PathBuf>,
    /// How many files it holds.
    pub(crate) file_count: usize,
    /// Their combined size on disk, before compression.
    pub(crate) source_bytes: u64,
}

impl SyncArchive {
    /// One line naming what is being sent, both unpacked and on the wire.
    pub(crate) fn summary(&self) -> String {
        let files = if self.file_count == 1 {
            "file"
        } else {
            "files"
        };
        format!(
            "{} {files}, {} ({} compressed)",
            self.file_count,
            sync_bytes(self.source_bytes),
            sync_bytes(self.bytes.len() as u64)
        )
    }
}

/// Render a byte count for someone reading a progress line.
///
/// The unit carries the alarm: a runaway sync has to look different from a
/// normal one at a glance, which it does not when both are printed in bytes.
fn sync_bytes(bytes: u64) -> String {
    const SCALES: [(u64, &str); 3] = [(1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")];
    for (scale, unit) in SCALES {
        if bytes >= scale {
            return format!("{:.1} {unit}", bytes as f64 / scale as f64);
        }
    }
    format!("{bytes} B")
}

/// Build a gzip-compressed tar archive of the `--sync-cwd` file set rooted at `dir`.
pub(crate) fn build_sync_archive(dir: &Path) -> Result<SyncArchive> {
    let paths = collect_sync_paths(dir)?;
    // Ephemeral local/vsock sync archives are CPU-bound; level 1 (`fast`) is
    // 3-5x faster than level 6 with negligible wire-size increase.
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(enc);
    let mut source_bytes = 0u64;
    for rel in &paths {
        let source = dir.join(rel);
        builder
            .append_path_with_name(&source, rel)
            .with_context(|| format!("adding {} to sync archive", rel.display()))?;
        source_bytes += std::fs::metadata(&source)
            .with_context(|| format!("sizing {} for the sync archive", rel.display()))?
            .len();
    }
    let enc = builder.into_inner().context("finalizing sync tar")?;
    let file_count = paths.len();
    Ok(SyncArchive {
        bytes: enc.finish().context("finalizing sync gzip")?,
        paths,
        file_count,
        source_bytes,
    })
}

/// Single-quote a string for safe inclusion in a POSIX shell script, so a path
/// can never be reinterpreted as shell syntax (`'` becomes `'\''`).
fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Wrap a user command so the guest first extracts the uploaded archive into `workdir`
/// and runs the command there. Returns the `(command, args)` for the exec request.
///
/// The archive path and workdir are husker-controlled constants; the user command is
/// passed as argv (never interpolated into the shell script) so it cannot be reparsed.
///
/// When `retrieve_paths` is non-empty, the command is run (not `exec`-ed) so that
/// afterwards the named paths are packed into `output_path` for the host to pull
/// back; the user command's exit code is preserved. Packing is best-effort (paths
/// the command did not produce are skipped). Each path may be a glob: patterns
/// are single-quoted (so `--out` values cannot inject shell) and then expanded
/// guest-side via unquoted word expansion - pathname expansion only, never
/// shell re-parsing - so they match files the command created. busybox-safe:
/// no arrays, no `tar -T`/`--null`.
///
/// Alongside the archive the guest writes `manifest_path`, listing the 1-based
/// position of every pattern that matched nothing. Which patterns went unmatched
/// is knowable only on the guest, where the expansion happens, and without it the
/// host can only observe that the archive is missing - true both when nothing
/// matched and when everything matched but the archive could not be transferred.
pub(crate) fn wrap_sync_command(
    archive_guest_path: &str,
    workdir: &str,
    command: &[String],
    output_path: &str,
    manifest_path: &str,
    retrieve_paths: &[PathBuf],
) -> (String, Vec<String>) {
    let setup = format!(
        "set -e; mkdir -p {workdir}; tar -xzf {archive_guest_path} -C {workdir}; \
         rm -f {archive_guest_path}; cd {workdir}; "
    );
    let script = if retrieve_paths.is_empty() {
        format!("{setup}exec \"$@\"")
    } else {
        // `./`-prefix each pattern so a leading `-` can never look like a tar
        // option, and single-quote so `--out` values cannot inject shell. The
        // guest loop re-expands each pattern UNQUOTED, which performs pathname
        // expansion (globbing) but never shell re-parsing; a pattern with no
        // matches stays literal and is dropped by the `-e` test. Matches
        // accumulate in the positional parameters (the user command has
        // already run, so `$@` is free to reuse), while `__i` counts patterns
        // and `__n` records whether the current one matched anything.
        //
        // `IFS` is emptied for that expansion, which disables field splitting
        // and leaves only globbing. Otherwise a pattern containing a space
        // ("build output/*.tgz") would be split into two words before it was
        // expanded, and both would fail to match a file that exists.
        let quoted = retrieve_paths
            .iter()
            .map(|p| shell_single_quote(&format!("./{}", p.to_string_lossy())))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "{setup}set +e; \"$@\"; __rc=$?; \
             set --; __i=0; : > {manifest_path}; __oifs=$IFS; IFS=; \
             for __p in {quoted}; do __i=$((__i+1)); __n=0; \
             for __m in $__p; do \
             if [ -e \"$__m\" ]; then set -- \"$@\" \"$__m\"; __n=1; fi; done; \
             if [ $__n -eq 0 ]; then printf '%s\\n' \"$__i\" >> {manifest_path}; fi; done; \
             IFS=$__oifs; \
             if [ $# -gt 0 ]; then \
             __tar_opts=; if tar --version 2>/dev/null | grep -q bsdtar; then \
             __tar_opts='--no-xattrs --no-acls --no-fflags'; fi; \
             TAR_OPTIONS= COPYFILE_DISABLE=1 tar $__tar_opts -czf {output_path} \"$@\" 2>/dev/null || true; fi; \
             exit $__rc"
        )
    };
    let mut args = vec!["-c".to_string(), script, "husker-sync".to_string()];
    args.extend(command.iter().cloned());
    ("sh".to_string(), args)
}

/// Extract guest outputs with strict tar decoding and confined filesystem writes.
pub(crate) async fn extract_archive_over(
    bytes: Vec<u8>,
    dst: &Path,
    limits: husker::archive::OutputLimits,
) -> Result<Vec<String>> {
    husker::archive::extract_outputs_with_limits(bytes, dst.to_path_buf(), limits).await
}

/// Human-facing phrase describing what backend a capability requires.
fn capability_requirement(cap: &str) -> &'static str {
    match cap {
        "fork" => "a Firecracker backend (Linux)",
        "snapshot" => "a Firecracker or Apple VZ backend",
        "oci_import" => "a Linux daemon",
        "port_forward" => {
            "a daemon with port forwarding (nftables on Linux, or the userspace proxy on macOS)"
        }
        "bridged_net" => "a Linux daemon with bridged networking (linux-net build)",
        _ => "a different backend",
    }
}

/// Decide whether a command requiring capability `cap` can run against the daemon
/// described by its `/v1/health` JSON. Returns an actionable error when the daemon
/// advertises that it lacks the capability. Stays permissive (Ok) when the daemon
/// is too old to advertise capabilities, so old daemons fall through to the
/// server's own rejection instead of being blocked by the client.
fn capability_gate(health: &serde_json::Value, cap: &str) -> Result<(), String> {
    let Some(caps) = health.get("capabilities") else {
        return Ok(());
    };
    match caps.get(cap).and_then(|v| v.as_bool()) {
        Some(false) => {
            let backend = health
                .get("backend")
                .and_then(|b| b.as_str())
                .unwrap_or("unknown");
            let need = capability_requirement(cap);
            Err(format!(
                "this operation needs {need}; the daemon at the current --api-url is '{backend}', \
                 which does not support it. Point --api-url at {need}, e.g. ssh://user@linux-host."
            ))
        }
        _ => Ok(()),
    }
}

/// Fetch `/v1/health` and fail fast if the daemon advertises that it lacks the
/// capability `cap`. Best-effort: an unreachable or unparseable health response,
/// or a daemon too old to advertise capabilities, falls through so the command
/// proceeds (and the server rejects it if truly unsupported).
async fn preflight_capability(daemon: &DaemonClient, cap: &str) -> Result<()> {
    let Ok(resp) = daemon
        .try_send(
            daemon
                .get("/v1/health")
                .timeout(std::time::Duration::from_secs(5)),
        )
        .await
    else {
        return Ok(());
    };
    if !resp.status().is_success() {
        return Ok(());
    }
    let Ok(health) = resp.json::<serde_json::Value>().await else {
        return Ok(());
    };
    if let Err(msg) = capability_gate(&health, cap) {
        anyhow::bail!("{msg}");
    }
    Ok(())
}

/// Why a fork record does not show the network that was requested, or `None`
/// when it does. Only `none` is checkable: a daemon that ignored the field
/// answers with a NAT record (`network` other than `none`, a `guest_ip`),
/// whereas the record carries no egress policy to compare a `filtered` request
/// against. A record that does not say its network at all is a mismatch.
fn network_mismatch(requested: Option<&str>, record: &serde_json::Value) -> Option<String> {
    if requested != Some("none") {
        return None;
    }
    let network = record.get("network").and_then(|v| v.as_str());
    let guest_ip = record.get("guest_ip").filter(|v| !v.is_null());
    match (network, guest_ip) {
        (Some("none"), None) => None,
        (network, guest_ip) => Some(format!(
            "requested network 'none' but the daemon returned network {} and guest_ip {}",
            network.unwrap_or("(missing)"),
            guest_ip.map_or("null".to_owned(), |ip| ip.to_string()),
        )),
    }
}

/// A network mode other than the default NAT is a restriction the daemon must
/// apply before the guest runs. The same goes for every other field an older
/// daemon would drop from a fork or checkout body (a lifetime, an owner, egress
/// rules). The plain route already provides `nat` without a network field.
fn is_restricted_network(net: Option<&str>) -> bool {
    net.is_some_and(|n| n != "nat")
}

/// The route for a fork or checkout. A restricted request goes to the
/// `-restricted` twin, which a daemon that predates `network` does not have:
/// it answers 404 before it creates anything, whereas the plain route would
/// accept the request and ignore the field. Nothing is probed beforehand, so
/// there is no window between a check and the request.
fn restricted_route(path: String, restricted: bool) -> String {
    if restricted {
        format!("{path}-restricted")
    } else {
        path
    }
}

/// Defence in depth behind the restricted routes: when a fork or checkout
/// record still does not show the requested network, destroy that exact VM
/// (by the id the daemon returned, so a replacement created under the same
/// name is never touched) and fail.
async fn verify_requested_network(
    daemon: &DaemonClient,
    requested: Option<&str>,
    record: &serde_json::Value,
    fallback_name: &str,
) -> Result<()> {
    let Some(mismatch) = network_mismatch(requested, record) else {
        return Ok(());
    };
    reject_mismatched_vm(daemon, record, fallback_name, &mismatch).await
}

async fn reject_mismatched_vm(
    daemon: &DaemonClient,
    record: &serde_json::Value,
    fallback_name: &str,
    mismatch: &str,
) -> Result<()> {
    let name = record
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback_name);
    let cleanup = match record.get("id").and_then(|v| v.as_str()) {
        None => {
            format!("the record carries no id, so VM '{name}' was left alone; destroy it manually")
        }
        Some(id) => match daemon
            .send(daemon.delete(format!("/v1/vms/{name}/generation/{id}")))
            .await
        {
            Ok(resp) if resp.status().is_success() => format!("VM '{name}' was destroyed"),
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                if daemon.answers_route_missing(resp).await {
                    format!(
                        "the daemon has no guarded delete, so VM '{name}' ({id}) was left alone; \
                         destroy it manually"
                    )
                } else {
                    format!("VM '{name}' ({id}) no longer exists")
                }
            }
            Ok(resp) => format!(
                "destroying VM '{name}' failed with {}; destroy it manually",
                resp.status()
            ),
            Err(error) => {
                format!("destroying VM '{name}' failed ({error:#}); destroy it manually")
            }
        },
    };
    anyhow::bail!("{mismatch}; {cleanup}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};

    #[test]
    fn version_passes_the_daemon_agent_through_only_when_reported() {
        use serde_json::json;
        let sha = "27871e16a190afea67d957d2fa366e22b067148fff24d9dcbe2422b2b934b8ec";
        let base = json!({"version": "0.5.3", "vms": {"total": 3, "running": 1}});

        let mut with = base.clone();
        with["agent"] = json!({"sha256": sha, "protocol": 8});
        let daemon = daemon_version_json(&with);
        assert_eq!(
            daemon,
            json!({"version": "0.5.3", "vms_total": 3, "vms_running": 1,
                   "agent": {"sha256": sha, "protocol": 8}})
        );
        assert_eq!(
            daemon_version_lines(&daemon),
            [
                "daemon 0.5.3 (3 VMs, 1 running)".to_string(),
                format!("agent  sha256 {sha}, protocol 8"),
            ]
        );

        let mut none = base.clone();
        none["agent"] = serde_json::Value::Null;
        let daemon = daemon_version_json(&none);
        assert!(daemon["agent"].is_null());
        assert!(daemon.as_object().unwrap().contains_key("agent"));
        assert_eq!(daemon_version_lines(&daemon)[1], "agent  none embedded");

        // A daemon older than the field: no key, no line, never a fake null.
        let daemon = daemon_version_json(&base);
        assert!(
            !daemon.as_object().unwrap().contains_key("agent"),
            "{daemon}"
        );
        assert_eq!(daemon_version_lines(&daemon).len(), 1);

        let unreadable = json!({"version": "0.5.3", "vms": null});
        let daemon = daemon_version_json(&unreadable);
        assert!(daemon["vms_total"].is_null() && daemon["vms_running"].is_null());
        assert_eq!(
            daemon_version_lines(&daemon),
            ["daemon 0.5.3 (VM counts unavailable)"]
        );
    }

    #[test]
    fn a_none_request_needs_a_record_that_says_none_without_an_address() {
        use serde_json::json;
        assert_eq!(
            network_mismatch(Some("none"), &json!({"network": "none", "guest_ip": null})),
            None
        );
        for record in [
            json!({"network": "nat", "guest_ip": "10.0.0.2"}),
            json!({"network": "none", "guest_ip": "10.0.0.2"}),
            json!({"network": "nat", "guest_ip": null}),
            json!({"guest_ip": null}),
            json!({}),
        ] {
            assert!(
                network_mismatch(Some("none"), &record).is_some(),
                "{record}"
            );
        }
        // Other modes are not checkable from the record.
        for requested in [None, Some("nat"), Some("filtered")] {
            assert_eq!(
                network_mismatch(
                    requested,
                    &json!({"network": "nat", "guest_ip": "10.0.0.2"})
                ),
                None
            );
        }
    }

    #[test]
    fn resume_output_of_a_legacy_daemon_satisfies_the_json_contract() {
        let legacy = ResumeReport {
            outcome: None,
            warning: None,
        };
        let body = resume_body("dev", &legacy);
        assert_eq!(command_path_for_output(&body), Some("resume"));
        structured_output("resume", &body).expect("a null outcome is part of the contract");
        let reported = ResumeReport {
            outcome: Some("cold_booted".into()),
            warning: Some("lost".into()),
        };
        structured_output("resume", &resume_body("dev", &reported)).unwrap();
    }

    #[test]
    fn resume_accepts_an_empty_body_only_on_204() {
        use reqwest::StatusCode;
        let legacy = parse_resume_reply(StatusCode::NO_CONTENT, b"").unwrap();
        assert_eq!(legacy.outcome, None, "a legacy 204 invents no outcome");
        let reported = parse_resume_reply(
            StatusCode::OK,
            br#"{"outcome":"cold_booted","warning":"lost"}"#,
        )
        .unwrap();
        assert_eq!(reported.outcome.as_deref(), Some("cold_booted"));
        assert_eq!(reported.warning.as_deref(), Some("lost"));
        for outcome in RESUME_OUTCOMES {
            let body = format!(r#"{{"outcome":"{outcome}"}}"#);
            assert!(parse_resume_reply(StatusCode::OK, body.as_bytes()).is_ok());
        }
        for body in [
            &b""[..],
            b"<html>",
            b"{\"outcome\":",
            b"{}",
            b"null",
            br#"{"outcome":null}"#,
            br#"{"outcome":3}"#,
            br#"{"outcome":"resumed"}"#,
            br#"{"outcome":""}"#,
        ] {
            let error = parse_resume_reply(StatusCode::OK, body).unwrap_err();
            assert!(error.contains("outcome is unknown"), "{body:?}: {error}");
        }
    }

    #[test]
    fn a_prompt_is_confirmed_only_by_an_explicit_yes() {
        for yes in ["y", "Y", "yes", "YES\n", "  Yes  "] {
            assert!(confirms(yes), "{yes:?} should confirm");
        }
        for no in ["", "\n", "n", "N", "no", "ye", "yes please"] {
            assert!(!confirms(no), "{no:?} must not confirm");
        }
    }

    #[test]
    fn a_shell_is_refused_only_for_vms_the_daemon_would_turn_away() {
        assert!(shell_refusal("vm", "running", None).is_none());
        // The daemon resumes a suspended VM on connect unless it opted out.
        assert!(shell_refusal("vm", "suspended", None).is_none());
        assert!(shell_refusal("vm", "suspended", Some(true)).is_none());

        let stopped = shell_refusal("vm", "stopped", None).unwrap();
        assert_eq!(stopped.kind, CliErrorKind::VmNotRunning);
        assert_eq!(stopped.message, "VM 'vm' is stopped, expected running");
        assert_eq!(
            stopped.hint.as_deref(),
            Some("start the VM first with `husker run`")
        );

        let resume_hint = Some("resume the VM first with `husker resume vm`");
        let paused = shell_refusal("vm", "paused", None).unwrap();
        assert_eq!(paused.hint.as_deref(), resume_hint);
        let opted_out = shell_refusal("vm", "suspended", Some(false)).unwrap();
        assert_eq!(opted_out.message, "VM 'vm' is suspended, expected running");
        assert_eq!(opted_out.hint.as_deref(), resume_hint);

        let creating = shell_refusal("vm", "creating", None).unwrap();
        assert_eq!(creating.kind, CliErrorKind::VmNotRunning);
        assert!(creating.hint.is_none());
    }

    /// A daemon refusal for a VM in the wrong state names the state in its
    /// details; the remedy follows that state and nothing else.
    #[test]
    fn a_state_remedy_follows_the_refused_state_in_the_details() {
        let refusal = |kind: Option<&str>, details: Option<serde_json::Value>| ApiFailure {
            message: "VM 'stopped-worker' is creating, expected running".into(),
            kind: CliErrorKind::Conflict,
            daemon_kind: kind.map(str::to_string),
            details,
            hint: Some("from the daemon".into()),
            boot: None,
        };
        let details = |actual: &str| {
            Some(serde_json::json!({
                "vm": "stopped-worker",
                "actual": actual,
                "expected": "running",
            }))
        };

        let mut stopped = refusal(Some("invalid_state"), details("stopped"));
        add_state_remedy(&mut stopped, "stopped-worker");
        assert_eq!(
            stopped.hint.as_deref(),
            Some("from the daemon; start the VM first with `husker run`")
        );

        let mut suspended = refusal(Some("invalid_state"), details("suspended"));
        add_state_remedy(&mut suspended, "stopped-worker");
        assert_eq!(
            suspended.hint.as_deref(),
            Some("from the daemon; resume the VM first with `husker resume stopped-worker`")
        );

        // A state without a command of the caller's, a refusal without
        // details (the message mentions a state only through the VM's name),
        // and a refusal under another kind all leave the daemon's hint alone.
        for mut unchanged in [
            refusal(Some("invalid_state"), details("creating")),
            refusal(Some("invalid_state"), None),
            refusal(Some("vm_already_exists"), details("stopped")),
            refusal(None, details("stopped")),
        ] {
            add_state_remedy(&mut unchanged, "stopped-worker");
            assert_eq!(unchanged.hint.as_deref(), Some("from the daemon"));
        }
    }

    #[test]
    fn a_declined_prompt_is_a_refusal_distinct_from_a_missing_terminal() {
        let declined = confirmation_declined("Destroy VM 'web'?");
        assert_eq!(declined.kind, CliErrorKind::ConfirmationDeclined);
        assert_eq!(
            declined.message,
            "Destroy VM 'web' was not confirmed; nothing was changed"
        );
        assert!(declined.hint.as_deref().unwrap().contains("--yes"));

        let required = confirmation_required("Destroy VM 'web'?");
        assert_eq!(required.kind, CliErrorKind::ConfirmationRequired);
        assert_eq!(required.message, "Destroy VM 'web'? requires confirmation");
        assert!(required.hint.as_deref().unwrap().contains("--yes"));
    }

    #[test]
    fn vm_page_trusts_a_paging_daemon_and_cuts_a_whole_fleet_response() {
        let fleet: Vec<serde_json::Value> = (0..3)
            .map(|i| serde_json::json!({"name": format!("vm-{i}")}))
            .collect();

        // A daemon that paged already applied limit and offset; its header
        // is the fleet size even though the body is one page.
        let (items, total) = vm_page(fleet[1..2].to_vec(), Some(3), 1, 1);
        assert_eq!(items, fleet[1..2].to_vec());
        assert_eq!(total, 3);

        // A daemon without the header returned the whole fleet.
        let (items, total) = vm_page(fleet.clone(), None, 1, 1);
        assert_eq!(items, fleet[1..2].to_vec());
        assert_eq!(total, 3);

        let (items, total) = vm_page(fleet.clone(), None, 3, 10);
        assert!(items.is_empty());
        assert_eq!(total, 3);
    }

    #[test]
    fn env_file_parses_pairs_skips_comments_and_blanks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        std::fs::write(
            &path,
            "# a comment\n\nFOO=bar\n  export BAZ=qux \nTOKEN=a=b=c\n  # indented comment\nPADDED_KEY =value\n",
        )
        .unwrap();

        let pairs = load_env_files(std::slice::from_ref(&path)).unwrap();
        assert_eq!(
            pairs,
            vec![
                "FOO=bar".to_string(),
                // `export ` prefix stripped, key trimmed; value verbatim.
                "BAZ=qux".to_string(),
                // value keeps its own `=` signs.
                "TOKEN=a=b=c".to_string(),
                // key whitespace is trimmed; the value after `=` is taken as-is.
                "PADDED_KEY=value".to_string(),
            ]
        );
    }

    #[test]
    fn env_file_rejects_a_line_without_equals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        std::fs::write(&path, "FOO=bar\nNOPE\n").unwrap();
        let err = load_env_files(std::slice::from_ref(&path)).unwrap_err();
        assert!(
            err.to_string().contains("expected KEY=VALUE"),
            "malformed line must fail loudly, got: {err}"
        );
    }

    #[test]
    fn merge_env_lets_explicit_flags_override_file_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        std::fs::write(&path, "SHARED=from_file\nONLY_FILE=1\n").unwrap();
        // File entries come first so a later `-e` of the same key wins in a
        // last-wins consumer.
        let merged = merge_env(
            std::slice::from_ref(&path),
            vec!["SHARED=from_flag".to_string(), "ONLY_FLAG=2".to_string()],
        )
        .unwrap();
        assert_eq!(
            merged,
            vec![
                "SHARED=from_file".to_string(),
                "ONLY_FILE=1".to_string(),
                "SHARED=from_flag".to_string(),
                "ONLY_FLAG=2".to_string(),
            ]
        );
        // The effective value in a last-wins map is the flag's.
        let map: std::collections::HashMap<_, _> =
            merged.iter().filter_map(|s| s.split_once('=')).collect();
        assert_eq!(map["SHARED"], "from_flag");
    }

    #[test]
    fn parse_secret_ref_accepts_bare_name_and_rename() {
        // Bare NAME -> env var of the same name.
        assert_eq!(
            parse_secret_ref("api_token").unwrap(),
            ("api_token".to_string(), "api_token".to_string())
        );
        // ENVVAR=secret-name -> renamed; whitespace trimmed.
        assert_eq!(
            parse_secret_ref(" API_TOKEN = gh-pat ").unwrap(),
            ("API_TOKEN".to_string(), "gh-pat".to_string())
        );
        // Errors: empty value, empty side of the rename.
        assert!(parse_secret_ref("").is_err());
        assert!(parse_secret_ref("=gh-pat").is_err());
        assert!(parse_secret_ref("API_TOKEN=").is_err());
    }

    #[test]
    fn build_secret_env_maps_envvar_to_secret_name() {
        let map =
            build_secret_env(&["TOKEN".to_string(), "DB_PASS=db-password".to_string()]).unwrap();
        assert_eq!(map.get("TOKEN").unwrap(), "TOKEN");
        assert_eq!(map.get("DB_PASS").unwrap(), "db-password");
        // The map carries only names, never values.
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn parse_add_host_splits_on_first_colon_and_validates_ip() {
        assert_eq!(
            parse_add_host("registry.local:192.0.2.10").unwrap(),
            ("registry.local".to_string(), "192.0.2.10".to_string())
        );
        // IPv6 values contain colons; the split is on the first colon only.
        assert_eq!(
            parse_add_host("db:2001:db8::1").unwrap(),
            ("db".to_string(), "2001:db8::1".to_string())
        );
        // Surrounding whitespace is trimmed.
        assert_eq!(
            parse_add_host(" host : 192.0.2.1 ").unwrap(),
            ("host".to_string(), "192.0.2.1".to_string())
        );
        // Errors: no colon, empty host, non-IP value.
        assert!(parse_add_host("noip").is_err());
        assert!(parse_add_host(":192.0.2.1").is_err());
        assert!(parse_add_host("host:not-an-ip").is_err());
    }

    #[test]
    fn validate_dns_rejects_non_ip() {
        assert!(validate_dns(&["192.0.2.1".into(), "2001:db8::1".into()]).is_ok());
        assert!(validate_dns(&["not-an-ip".into()]).is_err());
    }

    #[test]
    fn render_resolv_conf_one_nameserver_per_line() {
        assert_eq!(
            render_resolv_conf(&["192.0.2.1".into(), "192.0.2.2".into()]),
            "nameserver 192.0.2.1\nnameserver 192.0.2.2\n"
        );
        assert_eq!(render_resolv_conf(&[]), "");
    }

    #[test]
    fn merge_etc_hosts_appends_idempotently() {
        let existing = "127.0.0.1\tlocalhost\n";
        let merged = merge_etc_hosts(existing, &[("registry.local".into(), "192.0.2.10".into())]);
        assert_eq!(merged, "127.0.0.1\tlocalhost\n192.0.2.10\tregistry.local\n");

        // Re-applying the same entry does not duplicate it.
        let again = merge_etc_hosts(&merged, &[("registry.local".into(), "192.0.2.10".into())]);
        assert_eq!(again, merged);

        // A file without a trailing newline gets one before the appended entry.
        let no_newline = "127.0.0.1\tlocalhost";
        let merged = merge_etc_hosts(no_newline, &[("h".into(), "192.0.2.5".into())]);
        assert_eq!(merged, "127.0.0.1\tlocalhost\n192.0.2.5\th\n");
    }

    #[test]
    fn port_forward_add_has_bind_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let pf = cmd
            .find_subcommand("port-forward")
            .expect("port-forward subcommand");
        let add = pf.find_subcommand("add").expect("add subcommand");
        assert!(
            add.get_arguments().any(|a| a.get_id() == "bind"),
            "port-forward add must expose a --bind flag"
        );
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("git must be available for sync-cwd tests");
        assert!(status.success(), "git {args:?} failed");
    }

    fn init_repo(root: &Path) {
        run_git(root, &["init", "-q"]);
        run_git(root, &["config", "user.email", "t@example.com"]);
        run_git(root, &["config", "user.name", "t"]);
    }

    /// The sync set for `dir` as slash-separated strings, for assertions.
    fn collected(dir: &Path) -> std::collections::HashSet<String> {
        collect_sync_paths(dir)
            .unwrap()
            .iter()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect()
    }

    #[test]
    fn collect_sync_paths_is_git_aware() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main(){}").unwrap();
        std::fs::write(root.join("Cargo.toml"), "name=\"x\"").unwrap();
        std::fs::write(root.join(".gitignore"), "target/\n").unwrap();
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::write(root.join("target/junk.bin"), "x".repeat(1024)).unwrap();
        run_git(root, &["add", "src/main.rs", "Cargo.toml", ".gitignore"]);
        // an untracked-but-not-ignored file (dirty working tree)
        std::fs::write(root.join("notes.txt"), "hi").unwrap();

        let paths = collect_sync_paths(root).unwrap();
        let set: std::collections::HashSet<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();

        assert!(set.contains("src/main.rs"), "tracked file synced: {set:?}");
        assert!(set.contains("Cargo.toml"), "tracked file synced: {set:?}");
        assert!(
            set.contains("notes.txt"),
            "untracked-not-ignored file synced: {set:?}"
        );
        assert!(
            !set.iter().any(|p| p.starts_with("target/")),
            "gitignored build dir excluded: {set:?}"
        );
    }

    /// A linked worktree keeps its `.git` as a *file* pointing at the real
    /// gitdir. Detecting a repository by looking for a `.git` directory misses
    /// that, and the fallback then uploads the gitignored build output the
    /// git-aware path exists to exclude.
    #[test]
    fn collect_sync_paths_is_git_aware_in_a_linked_worktree() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("main");
        std::fs::create_dir_all(&main).unwrap();
        init_repo(&main);
        std::fs::write(main.join("Cargo.toml"), "name=\"x\"").unwrap();
        std::fs::write(main.join(".gitignore"), "target/\n").unwrap();
        run_git(&main, &["add", "Cargo.toml", ".gitignore"]);
        run_git(&main, &["commit", "-qm", "init"]);

        let tree = dir.path().join("wt");
        run_git(&main, &["worktree", "add", "-q", tree.to_str().unwrap()]);
        assert!(
            tree.join(".git").is_file(),
            "fixture must reproduce a worktree's .git file"
        );
        std::fs::create_dir_all(tree.join("target")).unwrap();
        std::fs::write(tree.join("target/junk.bin"), "x".repeat(1024)).unwrap();

        let set = collected(&tree);
        assert!(set.contains("Cargo.toml"), "tracked file synced: {set:?}");
        assert!(
            !set.iter().any(|p| p.starts_with("target/")),
            "gitignored build dir excluded inside a worktree: {set:?}"
        );
        assert!(
            !set.contains(".git"),
            "the worktree's .git pointer file is never synced: {set:?}"
        );
    }

    /// Syncing a subdirectory of a repository is still inside that repository,
    /// so its ignore rules still apply. The paths that come back stay relative
    /// to the synced directory, not to the repository root.
    #[test]
    fn collect_sync_paths_is_git_aware_in_a_subdirectory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);
        std::fs::write(root.join(".gitignore"), "target/\n").unwrap();
        std::fs::create_dir_all(root.join("sub/src")).unwrap();
        std::fs::write(root.join("sub/src/lib.rs"), "pub fn f() {}").unwrap();
        run_git(root, &["add", ".gitignore", "sub/src/lib.rs"]);
        std::fs::create_dir_all(root.join("sub/target")).unwrap();
        std::fs::write(root.join("sub/target/junk.bin"), "x".repeat(1024)).unwrap();

        let set = collected(&root.join("sub"));
        assert!(
            set.contains("src/lib.rs"),
            "paths stay relative to the synced directory: {set:?}"
        );
        assert!(
            !set.iter().any(|p| p.starts_with("target/")),
            "the repository's ignore rules still apply: {set:?}"
        );
    }

    /// Outside a repository a stray `.git` file is still git's, not the user's
    /// source: syncing it points the guest at a gitdir that does not exist.
    #[test]
    fn collect_sync_paths_skips_a_dot_git_file_outside_a_repo() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("top.txt"), "y").unwrap();
        std::fs::write(root.join(".git"), "gitdir: /nowhere\n").unwrap();

        let set = collected(root);
        assert!(set.contains("top.txt"), "real file collected: {set:?}");
        assert!(
            !set.contains(".git"),
            "the .git pointer is skipped: {set:?}"
        );
    }

    #[test]
    fn collect_sync_paths_fails_closed_on_corrupt_git_index() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);
        std::fs::write(root.join(".gitignore"), ".env\n").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1\n").unwrap();
        std::fs::write(root.join("tracked.txt"), "ok\n").unwrap();
        run_git(root, &["add", ".gitignore", "tracked.txt"]);
        // Corrupt the git index so `git ls-files` fails while `rev-parse` still
        // recognizes the directory as a git work tree.
        std::fs::write(root.join(".git/index"), b"not-a-valid-git-index").unwrap();

        let err = collect_sync_paths(root)
            .expect_err("corrupt git index must fail closed instead of falling back to plain walk");
        assert!(
            err.to_string().contains("git ls-files"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn collect_sync_paths_walks_non_git_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(root.join("a/b.txt"), "x").unwrap();
        std::fs::write(root.join("top.txt"), "y").unwrap();

        let paths = collect_sync_paths(root).unwrap();
        let set: std::collections::HashSet<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(set.contains("a/b.txt"), "nested file collected: {set:?}");
        assert!(set.contains("top.txt"), "top-level file collected: {set:?}");
    }

    #[test]
    fn build_sync_archive_excludes_gitignored() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);
        std::fs::write(root.join("a.txt"), "hello").unwrap();
        std::fs::write(root.join(".gitignore"), "ignored.txt\n").unwrap();
        std::fs::write(root.join("ignored.txt"), "secret").unwrap();
        run_git(root, &["add", "a.txt", ".gitignore"]);

        let archive = build_sync_archive(root).unwrap();
        assert!(!archive.bytes.is_empty(), "archive must not be empty");
        let gz = flate2::read::GzDecoder::new(&archive.bytes[..]);
        let mut ar = tar::Archive::new(gz);
        let names: Vec<String> = ar
            .entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_string()
            })
            .collect();
        assert!(
            names.iter().any(|n| n == "a.txt"),
            "archive contains tracked file: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n == "ignored.txt"),
            "archive excludes gitignored file: {names:?}"
        );
    }

    /// An unnoticed 2 GB sync is what turned a working tree upload into an hour
    /// of stalled uploads, so the archive has to say how big it is.
    #[test]
    fn a_sync_archive_reports_what_it_contains() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a.txt"), "x".repeat(2048)).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/b.txt"), "y".repeat(1024)).unwrap();

        let archive = build_sync_archive(root).unwrap();

        assert_eq!(archive.file_count, 2, "both files counted");
        assert_eq!(
            archive.source_bytes, 3072,
            "unpacked size is the file bytes"
        );
        assert!(!archive.bytes.is_empty(), "archive must not be empty");

        let summary = archive.summary();
        assert!(
            summary.starts_with("2 files, 3.0 KiB"),
            "the summary leads with what is being sent: {summary}"
        );
        assert!(
            summary.contains("compressed"),
            "and says what actually goes over the wire: {summary}"
        );
    }

    /// The report exists to make a runaway sync obvious at a glance, so a
    /// gigabyte must never render in the same unit as a kilobyte.
    #[test]
    fn sync_bytes_is_readable_at_every_scale() {
        assert_eq!(sync_bytes(0), "0 B");
        assert_eq!(sync_bytes(999), "999 B");
        assert_eq!(sync_bytes(1536), "1.5 KiB");
        assert_eq!(sync_bytes(4_823_449), "4.6 MiB");
        assert_eq!(sync_bytes(2_469_606_195), "2.3 GiB");
    }

    #[test]
    fn wrap_sync_command_untars_and_execs_in_workdir() {
        let (cmd, args) = wrap_sync_command(
            "/tmp/.husker-sync.tgz",
            "/work",
            &["cargo".to_string(), "test".to_string()],
            "/tmp/.husker-out.tgz",
            "/tmp/.husker-out.manifest",
            &[],
        );
        assert_eq!(cmd, "sh");
        assert_eq!(args[0], "-c");
        let script = &args[1];
        assert!(
            script.contains("tar -xzf /tmp/.husker-sync.tgz -C /work"),
            "script untars archive into workdir: {script}"
        );
        assert!(
            script.contains("cd /work"),
            "script cds into workdir: {script}"
        );
        assert!(
            script.contains("exec \"$@\""),
            "no retrieval => exec form: {script}"
        );
        // the user command trails after the $0 placeholder, passed as argv (no interpolation)
        assert_eq!(
            &args[args.len() - 2..],
            &["cargo".to_string(), "test".to_string()]
        );
    }

    /// Runs the generated retrieval script through a real `sh`: globs must
    /// expand against files the command CREATED (they did not exist at sync
    /// time), non-matching patterns must be dropped rather than passed to tar
    /// as literals, the manifest must name exactly the pattern that matched
    /// nothing, and the command's exit code must survive.
    #[test]
    fn wrap_sync_command_expands_globs_guest_side() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("work");
        let archive = tmp.path().join("sync.tgz");
        let out = tmp.path().join("out.tgz");
        let manifest = tmp.path().join("out.manifest");

        // Minimal sync archive (one seed file) for the setup step to extract.
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "seed.txt", std::io::empty())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let (cmd, args) = wrap_sync_command(
            archive.to_str().unwrap(),
            workdir.to_str().unwrap(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "mkdir -p results && touch results/a.log results/b.log && exit 3".to_string(),
            ],
            out.to_str().unwrap(),
            manifest.to_str().unwrap(),
            &[PathBuf::from("results/*"), PathBuf::from("nope/*")],
        );
        let status = std::process::Command::new(cmd)
            .args(&args)
            // This script runs inside a Linux guest, whose tar writes only the
            // globbed files. A macOS host's bsdtar also emits a `._name`
            // AppleDouble entry per file to carry extended attributes, which
            // would appear in the archive as extra members. Disable that so the
            // harness archives what the guest would.
            .env("COPYFILE_DISABLE", "1")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(3), "user command exit code preserved");

        let gz = flate2::read::GzDecoder::new(std::fs::File::open(&out).unwrap());
        let mut names: Vec<String> = tar::Archive::new(gz)
            .entries()
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path().unwrap().to_string_lossy().into_owned();
                p.trim_start_matches("./").to_string()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["results/a.log".to_string(), "results/b.log".to_string()],
            "glob matched exactly the created files; 'nope/*' was dropped"
        );

        // Dropping a pattern silently is what made an unretrievable artifact
        // indistinguishable from one the command never wrote. The manifest
        // names the second pattern, and only the second: a manifest that
        // listed both (or neither) would let the host misreport which.
        assert_eq!(
            std::fs::read_to_string(&manifest).unwrap(),
            "2\n",
            "manifest names only the pattern that matched nothing, by position"
        );
    }

    /// A directory name with a space in it is an ordinary thing to build into,
    /// and the pattern naming it is one pattern. Splitting it on the space
    /// before globbing makes both halves match nothing, which now reports a
    /// file that exists as an output the command never wrote, and fails the job
    /// for it.
    #[test]
    fn wrap_sync_command_matches_a_pattern_containing_a_space() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("work");
        let archive = tmp.path().join("sync.tgz");
        let out = tmp.path().join("out.tgz");
        let manifest = tmp.path().join("out.manifest");

        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "seed.txt", std::io::empty())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let (cmd, args) = wrap_sync_command(
            archive.to_str().unwrap(),
            workdir.to_str().unwrap(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "mkdir -p 'build output' && touch 'build output/app.tgz'".to_string(),
            ],
            out.to_str().unwrap(),
            manifest.to_str().unwrap(),
            &[PathBuf::from("build output/*.tgz")],
        );
        let status = std::process::Command::new(cmd)
            .args(&args)
            .env("COPYFILE_DISABLE", "1")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));

        // Asserted before the archive is opened: a split pattern matches
        // nothing, and the manifest says which pattern that was, while a
        // missing archive only says something went unretrieved.
        assert_eq!(
            std::fs::read_to_string(&manifest).unwrap(),
            "",
            "a pattern that matched must not be reported as unmatched"
        );

        let gz = flate2::read::GzDecoder::new(std::fs::File::open(&out).unwrap());
        let names: Vec<String> = tar::Archive::new(gz)
            .entries()
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path().unwrap().to_string_lossy().into_owned();
                p.trim_start_matches("./").to_string()
            })
            .collect();
        assert_eq!(
            names,
            vec!["build output/app.tgz".to_string()],
            "the space belongs to the pattern, not between two patterns"
        );
    }

    /// A retrieval where no pattern matches anything must not create the output
    /// archive, and must say so in the manifest. The manifest is the difference
    /// between "the guest produced nothing" and "the archive did not come back":
    /// without it the host sees only a missing archive and cannot tell which.
    #[test]
    fn wrap_sync_command_no_matches_produces_no_archive_but_a_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("work");
        let archive = tmp.path().join("sync.tgz");
        let out = tmp.path().join("out.tgz");
        let manifest = tmp.path().join("out.manifest");

        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "seed.txt", std::io::empty())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let (cmd, args) = wrap_sync_command(
            archive.to_str().unwrap(),
            workdir.to_str().unwrap(),
            &["true".to_string()],
            out.to_str().unwrap(),
            manifest.to_str().unwrap(),
            &[PathBuf::from("missing/*")],
        );
        let status = std::process::Command::new(cmd)
            .args(&args)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
        assert!(!out.exists(), "no output archive when nothing matched");
        assert_eq!(
            std::fs::read_to_string(&manifest).unwrap(),
            "1\n",
            "the manifest accounts for the pattern that matched nothing"
        );
    }

    /// The manifest exists and is empty when every pattern matched, so its
    /// presence proves the wrapper ran to completion and its emptiness proves
    /// nothing went unmatched. An absent manifest means neither, which is why
    /// it is truncated up front rather than only written when there is
    /// something to say.
    #[test]
    fn wrap_sync_command_writes_an_empty_manifest_when_everything_matched() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("work");
        let archive = tmp.path().join("sync.tgz");
        let out = tmp.path().join("out.tgz");
        let manifest = tmp.path().join("out.manifest");

        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "seed.txt", std::io::empty())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        // Pre-fill the manifest so a wrapper that appended without truncating
        // would leave the stale line behind and fail this test.
        std::fs::write(&manifest, "9\n").unwrap();

        let (cmd, args) = wrap_sync_command(
            archive.to_str().unwrap(),
            workdir.to_str().unwrap(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "touch made.txt".to_string(),
            ],
            out.to_str().unwrap(),
            manifest.to_str().unwrap(),
            &[PathBuf::from("made.txt")],
        );
        let status = std::process::Command::new(cmd)
            .args(&args)
            .env("COPYFILE_DISABLE", "1")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
        assert!(out.exists(), "the matched path is archived");
        assert_eq!(
            std::fs::read_to_string(&manifest).unwrap(),
            "",
            "an empty manifest means every pattern matched"
        );
    }

    #[test]
    fn wrap_sync_command_retrieves_and_preserves_exit_code() {
        let (_cmd, args) = wrap_sync_command(
            "/tmp/.husker-sync.tgz",
            "/work",
            &["cargo".to_string(), "build".to_string()],
            "/tmp/.husker-out.tgz",
            "/tmp/.husker-out.manifest",
            &[PathBuf::from("target/release/app"), PathBuf::from("src")],
        );
        let script = &args[1];
        // The command is run (not exec-ed) so packing can follow it.
        assert!(
            !script.contains("exec \"$@\""),
            "retrieval form runs, not execs: {script}"
        );
        assert!(
            script.contains("\"$@\"; __rc=$?"),
            "captures the command exit code: {script}"
        );
        assert!(
            script.contains("-czf /tmp/.husker-out.tgz "),
            "packs the output archive: {script}"
        );
        assert!(
            script.contains("'./target/release/app'"),
            "quotes the requested path: {script}"
        );
        assert!(
            script.contains("'./src'"),
            "includes every requested path: {script}"
        );
        assert!(
            script.trim_end().ends_with("exit $__rc"),
            "exits with the command's code: {script}"
        );
    }

    #[test]
    fn shell_single_quote_neutralizes_metacharacters() {
        assert_eq!(shell_single_quote("a b"), "'a b'");
        // an embedded single quote is closed, escaped, and reopened
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
        // shell metacharacters stay literal inside single quotes
        assert_eq!(shell_single_quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }

    #[tokio::test]
    async fn extract_archive_over_writes_files_into_nested_dirs() {
        let mut buf = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
            let mut b = tar::Builder::new(enc);
            let data = b"hello";
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "out/app.bin", &data[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let written =
            extract_archive_over(buf, dir.path(), husker::archive::OutputLimits::default())
                .await
                .unwrap();
        assert!(
            written.contains(&"out/app.bin".to_string()),
            "reports the written file: {written:?}"
        );
        let extracted = dir.path().join("out/app.bin");
        assert!(extracted.exists(), "writes nested file into the target dir");
        assert_eq!(std::fs::read(&extracted).unwrap(), b"hello");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn retrieved_bsdtar_outputs_do_not_require_vendor_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let name = "a".repeat(110); // Force pax path records as well as xattrs.
        let file = work.join(&name);
        std::fs::write(&file, b"output").unwrap();
        assert!(
            std::process::Command::new("/usr/bin/xattr")
                .args(["-w", "com.example.husker", "metadata"])
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        let input = dir.path().join("input.tgz");
        let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let builder = tar::Builder::new(enc);
        std::fs::write(&input, builder.into_inner().unwrap().finish().unwrap()).unwrap();
        let output = dir.path().join("output.tgz");
        let manifest = dir.path().join("manifest");
        let (command, args) = wrap_sync_command(
            input.to_str().unwrap(),
            work.to_str().unwrap(),
            &["true".into()],
            output.to_str().unwrap(),
            manifest.to_str().unwrap(),
            &[PathBuf::from(&name)],
        );
        assert!(
            std::process::Command::new(command)
                .args(args)
                // Ambient settings must not turn metadata back on.
                .env("TAR_OPTIONS", "--xattrs")
                .status()
                .unwrap()
                .success()
        );
        let dest = tempfile::tempdir().unwrap();
        let paths = extract_archive_over(
            std::fs::read(output).unwrap(),
            dest.path(),
            husker::archive::OutputLimits::default(),
        )
        .await
        .unwrap();
        assert_eq!(paths.as_slice(), std::slice::from_ref(&name));
        assert_eq!(std::fs::read(dest.path().join(name)).unwrap(), b"output");
    }
    fn env_mutex() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: tests hold env mutex to serialize env mutation.
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(value) = &self.previous {
                // SAFETY: tests hold env mutex to serialize env mutation.
                unsafe { std::env::set_var(self.key, value) };
            } else {
                // SAFETY: tests hold env mutex to serialize env mutation.
                unsafe { std::env::remove_var(self.key) };
            }
        }
    }

    fn temp_test_dir(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("husker-tests-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn parse_cp_path_local() {
        assert!(
            matches!(parse_cp_path("/tmp/file.txt"), CpPath::Local(p) if p == Path::new("/tmp/file.txt"))
        );
        assert!(
            matches!(parse_cp_path("relative.txt"), CpPath::Local(p) if p == Path::new("relative.txt"))
        );
        assert!(
            matches!(parse_cp_path("./dir/file"), CpPath::Local(p) if p == Path::new("./dir/file"))
        );
    }

    #[test]
    fn parse_cp_path_vm() {
        match parse_cp_path("myvm:/tmp/file.txt") {
            CpPath::Vm { name, path } => {
                assert_eq!(name, "myvm");
                assert_eq!(path, "/tmp/file.txt");
            }
            CpPath::Local(_) => panic!("expected Vm"),
        }
    }

    #[test]
    fn parse_cp_path_vm_relative_guest_path() {
        match parse_cp_path("myvm:relative/path") {
            CpPath::Vm { name, path } => {
                assert_eq!(name, "myvm");
                assert_eq!(path, "relative/path");
            }
            CpPath::Local(_) => panic!("expected Vm"),
        }
    }

    #[test]
    fn parse_cp_path_multiple_colons() {
        match parse_cp_path("myvm:/path:with:colons") {
            CpPath::Vm { name, path } => {
                assert_eq!(name, "myvm");
                assert_eq!(path, "/path:with:colons");
            }
            CpPath::Local(_) => panic!("expected Vm"),
        }
    }

    #[test]
    fn parse_cp_path_empty_name_is_local() {
        assert!(matches!(parse_cp_path(":/tmp/file"), CpPath::Local(_)));
    }

    #[test]
    fn parse_cp_path_empty_path_is_local() {
        assert!(matches!(parse_cp_path("vmname:"), CpPath::Local(_)));
    }

    #[test]
    fn octal_mode_parsing() {
        assert_eq!(parse_octal_mode("755").unwrap(), 0o755);
        assert_eq!(parse_octal_mode("644").unwrap(), 0o644);
        assert_eq!(parse_octal_mode("777").unwrap(), 0o777);
        assert_eq!(parse_octal_mode("400").unwrap(), 0o400);
    }

    #[test]
    fn octal_mode_invalid() {
        assert!(parse_octal_mode("999").is_err());
        assert!(parse_octal_mode("abc").is_err());
        assert!(parse_octal_mode("").is_err());
    }

    #[test]
    fn output_flag_defaults_to_auto() {
        let cli = Cli::try_parse_from(["husker", "list"]).expect("cli should parse");
        assert_eq!(cli.output, OutputFormat::Auto);
    }

    #[test]
    fn api_token_flag_refuses_an_empty_value() {
        let kind = Cli::try_parse_from(["husker", "--api-token", "", "list"])
            .map(|_| ())
            .expect_err("an empty --api-token is a usage error")
            .kind();
        assert_eq!(kind, clap::error::ErrorKind::InvalidValue);
        let cli = Cli::try_parse_from(["husker", "--api-token", "t", "list"])
            .expect("a non-empty token parses");
        assert_eq!(cli.api_token.as_deref(), Some("t"));
    }

    #[test]
    fn output_flag_accepts_json() {
        let cli = Cli::try_parse_from(["husker", "--output", "json", "list"])
            .expect("cli should parse with json output");
        assert_eq!(cli.output, OutputFormat::Json);
    }

    #[test]
    fn text_only_commands_keep_auto_text_when_redirected() {
        for args in [
            vec!["husker", "daemon"],
            vec!["husker", "shell", "vm"],
            vec!["husker", "logs", "vm", "--follow"],
            vec!["husker", "setup", "storage"],
            vec!["husker", "setup", "storage-config", "--state-dir", "/s"],
            vec!["husker", "completions", "bash"],
            vec!["husker", "guest-agent"],
        ] {
            let cli = Cli::try_parse_from(args).expect("text-only command should parse");
            assert_eq!(cli.output, OutputFormat::Auto);
            assert_eq!(
                resolve_command_format(cli.output, &cli.command),
                OutputFormat::Text
            );
        }
    }

    #[test]
    fn explicit_json_is_preserved_for_a_text_only_command() {
        let cli = Cli::try_parse_from(["husker", "--output", "json", "daemon"])
            .expect("daemon should parse");
        assert_eq!(
            resolve_command_format(cli.output, &cli.command),
            OutputFormat::Json
        );
    }

    #[test]
    fn the_guest_agent_refuses_json_output_instead_of_serving() {
        let cli = Cli::try_parse_from(["husker", "--output", "json", "guest-agent"])
            .expect("guest-agent should parse");
        assert_eq!(
            resolve_command_format(cli.output, &cli.command),
            OutputFormat::Json
        );
        assert!(json_output_refusal(&cli.command).is_some());
    }

    #[test]
    fn commands_without_a_json_document_refuse_json_with_a_way_out() {
        for args in [
            vec!["husker", "daemon"],
            vec!["husker", "shell", "vm"],
            vec!["husker", "setup", "storage"],
            vec!["husker", "setup", "storage-config", "--state-dir", "/s"],
            vec!["husker", "completions", "bash"],
            vec!["husker", "guest-agent"],
            vec!["husker", "logs", "vm", "--follow"],
            vec!["husker", "logs", "vm", "--follow", "--userdata"],
            vec!["husker", "events", "vm", "sid", "--follow"],
            vec!["husker", "preview", "vm", "8080"],
        ] {
            let cli = Cli::try_parse_from(&args).expect("should parse");
            let hint = json_output_refusal(&cli.command)
                .unwrap_or_else(|| panic!("{args:?} must refuse --output json"));
            assert!(!hint.is_empty(), "{args:?} needs a hint");
            // A refused command must never be steered into JSON by `auto`,
            // or a pipe would hit the refusal without asking for JSON.
            assert!(
                command_requires_text_output(&cli.command),
                "{args:?} refuses JSON but auto would select it when piped"
            );
        }
        for args in [
            vec!["husker", "logs", "vm"],
            vec!["husker", "logs", "vm", "--userdata"],
            vec!["husker", "events", "vm", "sid"],
            vec!["husker", "list"],
            vec!["husker", "exec", "vm", "--", "true"],
        ] {
            let cli = Cli::try_parse_from(&args).expect("should parse");
            assert!(
                json_output_refusal(&cli.command).is_none(),
                "{args:?} has a JSON form and must not be refused"
            );
        }
    }

    #[test]
    fn finite_commands_still_use_tty_aware_auto_output() {
        for args in [
            vec!["husker", "list"],
            vec!["husker", "logs", "vm"],
            vec!["husker", "doctor"],
            // `husker schema` promises a typed report for `config check`, so a
            // pipe gets the JSON document, not the prose rendering.
            vec!["husker", "config", "check"],
        ] {
            let cli = Cli::try_parse_from(args).expect("finite command should parse");
            assert!(!command_requires_text_output(&cli.command));
            assert_eq!(
                resolve_command_format(cli.output, &cli.command),
                resolve_format(OutputFormat::Auto)
            );
        }
    }

    #[test]
    fn parse_host_group_create_command() {
        let cli = Cli::try_parse_from([
            "husker",
            "host-group",
            "create",
            "edge",
            "--description",
            "edge workers",
        ])
        .expect("host-group create should parse");
        match cli.command {
            Commands::HostGroup {
                action: HostGroupAction::Create { name, description },
            } => {
                assert_eq!(name, "edge");
                assert_eq!(description.as_deref(), Some("edge workers"));
            }
            _ => panic!("expected host-group create command"),
        }
    }

    #[test]
    fn parse_service_create_command_with_defaults() {
        let cli =
            Cli::try_parse_from(["husker", "service", "create", "api"]).expect("service parses");
        match cli.command {
            Commands::Service {
                action:
                    ServiceAction::Create {
                        name,
                        host_group,
                        desired_instances,
                        image,
                        rootfs,
                        kernel,
                        initrd,
                        vcpus,
                        memory,
                        userdata,
                        env,
                        cloud_image,
                        disk_size,
                        balloon,
                        volume,
                    },
            } => {
                assert_eq!(name, "api");
                assert!(host_group.is_none());
                assert_eq!(desired_instances, 1);
                assert!(image.is_none());
                assert!(rootfs.is_none());
                assert!(kernel.is_none());
                assert!(initrd.is_none());
                assert!(vcpus.is_none());
                assert!(memory.is_none());
                assert!(userdata.is_none());
                assert!(env.is_empty());
                assert!(cloud_image.is_none());
                assert!(disk_size.is_none());
                assert!(!balloon);
                assert!(volume.is_none());
            }
            _ => panic!("expected service create command"),
        }
    }

    #[test]
    fn parse_service_create_command_with_options() {
        let cli = Cli::try_parse_from([
            "husker",
            "service",
            "create",
            "api",
            "--host-group",
            "default",
            "--desired-instances",
            "3",
            "--image",
            "ghcr.io/acme/api:1.2.3",
        ])
        .expect("service with options parses");
        match cli.command {
            Commands::Service {
                action:
                    ServiceAction::Create {
                        name,
                        host_group,
                        desired_instances,
                        image,
                        rootfs,
                        kernel,
                        initrd,
                        vcpus,
                        memory,
                        userdata,
                        env,
                        cloud_image,
                        disk_size,
                        balloon,
                        volume,
                    },
            } => {
                assert_eq!(name, "api");
                assert_eq!(host_group.as_deref(), Some("default"));
                assert_eq!(desired_instances, 3);
                assert_eq!(image.as_deref(), Some("ghcr.io/acme/api:1.2.3"));
                assert!(rootfs.is_none());
                assert!(cloud_image.is_none());
                assert!(disk_size.is_none());
                assert!(!balloon);
                assert!(volume.is_none());
                assert!(kernel.is_none());
                assert!(initrd.is_none());
                assert!(vcpus.is_none());
                assert!(memory.is_none());
                assert!(userdata.is_none());
                assert!(env.is_empty());
            }
            _ => panic!("expected service create command"),
        }
    }

    #[test]
    fn parse_balloon_command() {
        let cli = Cli::try_parse_from(["husker", "balloon", "myvm", "128"])
            .expect("balloon command parses");
        match cli.command {
            Commands::Balloon { name, amount_mib } => {
                assert_eq!(name, "myvm");
                assert_eq!(amount_mib, 128);
            }
            _ => panic!("expected balloon command"),
        }
    }

    #[test]
    fn parse_run_with_balloon_flag() {
        let cli = Cli::try_parse_from([
            "husker",
            "run",
            "--cloud-image",
            "/tmp/ubuntu.qcow2",
            "--balloon",
        ])
        .expect("run --balloon parses");
        match cli.command {
            Commands::Run { balloon, .. } => {
                assert!(balloon, "balloon flag should be set");
            }
            _ => panic!("expected run command"),
        }
    }

    #[test]
    fn parse_run_without_balloon_flag_defaults_false() {
        let cli = Cli::try_parse_from(["husker", "run"]).expect("run without balloon parses");
        match cli.command {
            Commands::Run { balloon, .. } => {
                assert!(!balloon, "balloon should default to false");
            }
            _ => panic!("expected run command"),
        }
    }

    #[test]
    fn parse_job_with_balloon_flag() {
        let cli = Cli::try_parse_from([
            "husker",
            "job",
            "--cloud-image",
            "/tmp/ubuntu.qcow2",
            "--balloon",
            "--",
            "echo",
            "hi",
        ])
        .expect("job --balloon parses");
        match cli.command {
            Commands::Job { balloon, .. } => {
                assert!(balloon, "balloon flag should be set");
            }
            _ => panic!("expected job command"),
        }
    }

    #[test]
    fn parse_service_create_with_cloud_image_flags() {
        let cli = Cli::try_parse_from([
            "husker",
            "service",
            "create",
            "cloudsvc",
            "--cloud-image",
            "ubuntu-2404",
            "--disk-size",
            "20G",
            "--balloon",
            "--desired-instances",
            "2",
        ])
        .expect("service create with cloud flags parses");
        match cli.command {
            Commands::Service {
                action:
                    ServiceAction::Create {
                        name,
                        cloud_image,
                        disk_size,
                        balloon,
                        desired_instances,
                        ..
                    },
            } => {
                assert_eq!(name, "cloudsvc");
                assert_eq!(cloud_image.as_deref(), Some("ubuntu-2404"));
                assert_eq!(disk_size.as_deref(), Some("20G"));
                assert!(balloon);
                assert_eq!(desired_instances, 2);
            }
            _ => panic!("expected service create command"),
        }
    }

    #[test]
    fn apply_profile_balloon_false_uses_profile_value() {
        let mut args = VmRequestArgs {
            balloon: false,
            ..VmRequestArgs::default()
        };
        let p = Profile {
            balloon: Some(true),
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert!(
            args.balloon,
            "profile balloon=true should fill when CLI is false"
        );
    }

    #[test]
    fn apply_profile_balloon_true_not_overridden_by_profile() {
        let mut args = VmRequestArgs {
            balloon: true,
            ..VmRequestArgs::default()
        };
        let p = Profile {
            balloon: Some(false),
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert!(
            args.balloon,
            "CLI balloon=true should win over profile false"
        );
    }

    #[test]
    fn apply_profile_balloon_none_in_profile_leaves_false() {
        let mut args = VmRequestArgs {
            balloon: false,
            ..VmRequestArgs::default()
        };
        let p = Profile {
            balloon: None,
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert!(!args.balloon, "no profile balloon should leave false");
    }

    #[test]
    fn apply_profile_fills_idle_policy_when_unset() {
        let mut args = VmRequestArgs::default();
        let p = Profile {
            idle_timeout_secs: Some(900),
            suspend_ttl_secs: Some(1800),
            auto_resume: Some(false),
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert_eq!(args.idle_timeout_secs, Some(900));
        assert_eq!(args.suspend_ttl_secs, Some(1800));
        assert_eq!(args.auto_resume, Some(false));

        // Explicit CLI value wins over profile.
        let mut args2 = VmRequestArgs {
            idle_timeout_secs: Some(60),
            ..VmRequestArgs::default()
        };
        apply_profile(&mut args2, &p);
        assert_eq!(args2.idle_timeout_secs, Some(60));
    }

    #[test]
    fn cli_schema_balloon_command_annotated() {
        let schema = build_cli_schema();
        let cmds = schema["commands"]
            .as_array()
            .expect("commands must be an array");
        let balloon =
            find_command_path(cmds, "balloon").expect("balloon command must exist in schema");
        assert!(balloon.is_object());
        assert_eq!(balloon["mutating"], true, "balloon is a mutating command");
        let fields = balloon["output_fields"].as_array().unwrap();
        let field_names: Vec<&str> = fields
            .iter()
            .filter_map(|f| f.get("name").and_then(|n| n.as_str()))
            .collect();
        assert!(field_names.contains(&"status"));
        assert!(field_names.contains(&"amount_mib"));
        assert!(field_names.contains(&"vm"));
    }

    #[test]
    fn parse_service_scale_command() {
        let cli =
            Cli::try_parse_from(["husker", "service", "scale", "api", "7"]).expect("service scale");
        match cli.command {
            Commands::Service {
                action:
                    ServiceAction::Scale {
                        name,
                        desired_instances,
                    },
            } => {
                assert_eq!(name, "api");
                assert_eq!(desired_instances, 7);
            }
            _ => panic!("expected service scale command"),
        }
    }

    #[test]
    fn parse_snapshot_create_command() {
        let cli = Cli::try_parse_from(["husker", "snapshot", "create", "snap-1", "--vm", "vm-a"])
            .expect("snapshot create parses");
        match cli.command {
            Commands::Snapshot {
                action: SnapshotAction::Create { name, vm },
            } => {
                assert_eq!(name, "snap-1");
                assert_eq!(vm, "vm-a");
            }
            _ => panic!("expected snapshot create command"),
        }
    }

    #[test]
    fn parse_snapshot_restore_command() {
        let cli = Cli::try_parse_from([
            "husker",
            "snapshot",
            "restore",
            "snap-1",
            "--name",
            "restored-vm",
            "--kernel",
            "/tmp/vmlinux",
            "--cpus",
            "2",
            "--memory",
            "256",
        ])
        .expect("snapshot restore parses");
        match cli.command {
            Commands::Snapshot {
                action:
                    SnapshotAction::Restore {
                        snapshot,
                        name,
                        kernel,
                        initrd,
                        cpus,
                        memory,
                    },
            } => {
                assert_eq!(snapshot, "snap-1");
                assert_eq!(name, "restored-vm");
                assert_eq!(kernel, PathBuf::from("/tmp/vmlinux"));
                assert!(initrd.is_none());
                assert_eq!(cpus, Some(2));
                assert_eq!(memory, Some(256));
            }
            _ => panic!("expected snapshot restore command"),
        }
    }

    #[test]
    fn parse_snapshot_restore_omits_cpus_memory_when_unspecified() {
        // When --cpus and --memory are absent, the parsed values are None so the
        // serialized body sends null, letting the daemon apply its configured default.
        let cli = Cli::try_parse_from([
            "husker",
            "snapshot",
            "restore",
            "snap-1",
            "--name",
            "restored-vm",
            "--kernel",
            "/tmp/vmlinux",
        ])
        .expect("snapshot restore without cpus/memory parses");
        match cli.command {
            Commands::Snapshot {
                action: SnapshotAction::Restore { cpus, memory, .. },
            } => {
                assert!(
                    cpus.is_none(),
                    "cpus must be None when --cpus is not passed, \
                     so the daemon default applies rather than forcing 1"
                );
                assert!(
                    memory.is_none(),
                    "memory must be None when --memory is not passed, \
                     so the daemon default applies rather than forcing 128 MiB"
                );
            }
            _ => panic!("expected snapshot restore command"),
        }
    }

    #[test]
    fn oci_default_image_name_derivation() {
        assert_eq!(oci_default_image_name("alpine:3.20"), "alpine-3.20");
        assert_eq!(oci_default_image_name("ghcr.io/o/img:v1"), "img-v1");
        assert_eq!(oci_default_image_name("alpine"), "alpine");
        // A digest reference must stay within the 64-char catalog name limit.
        let digest = format!("alpine@sha256:{}", "a".repeat(64));
        let name = oci_default_image_name(&digest);
        assert!(name.len() <= 48, "name too long: {} chars", name.len());
        assert!(name.starts_with("alpine-sha256-a"));
    }

    #[test]
    fn oci_scheme_does_not_reach_the_default_image_name() {
        // `image list` reports `source_path` as `oci://<ref>`, and that value is
        // meant to be usable as-is against `import-oci`. Re-importing a reported
        // path must therefore land on the same catalog name as the bare
        // reference, or the round trip silently creates a second image.
        for bare in ["alpine:3.20", "ghcr.io/o/img:v1", "alpine"] {
            let prefixed = format!("oci://{bare}");
            assert_eq!(
                oci_default_image_name(&prefixed),
                oci_default_image_name(bare),
                "`{prefixed}` must name the same image as `{bare}`"
            );
        }
        // Spelled out, so the assertion above cannot pass by both sides being
        // equally wrong.
        assert_eq!(oci_default_image_name("oci://alpine:3.20"), "alpine-3.20");
    }

    #[test]
    fn parse_image_import_command() {
        let cli = Cli::try_parse_from([
            "husker",
            "image",
            "import",
            "ubuntu-base",
            "--source",
            "/tmp/source.ext4",
            "--format",
            "ext4",
        ])
        .expect("image import parses");
        match cli.command {
            Commands::Image {
                action:
                    ImageAction::Import {
                        name,
                        source,
                        format,
                        kind,
                    },
            } => {
                assert_eq!(name, "ubuntu-base");
                assert_eq!(source, PathBuf::from("/tmp/source.ext4"));
                assert_eq!(format.as_deref(), Some("ext4"));
                assert!(kind.is_none());
            }
            _ => panic!("expected image import command"),
        }
    }

    #[test]
    fn parse_image_export_command() {
        let cli = Cli::try_parse_from([
            "husker",
            "image",
            "export",
            "ubuntu-base",
            "--destination",
            "/tmp/exported.ext4",
        ])
        .expect("image export parses");
        match cli.command {
            Commands::Image {
                action: ImageAction::Export { name, destination },
            } => {
                assert_eq!(name, "ubuntu-base");
                assert_eq!(destination, PathBuf::from("/tmp/exported.ext4"));
            }
            _ => panic!("expected image export command"),
        }
    }

    #[test]
    fn parse_secret_create_command() {
        let cli = Cli::try_parse_from([
            "husker",
            "secret",
            "create",
            "db-password",
            "--value",
            "hunter2",
        ])
        .expect("secret create parses");
        match cli.command {
            Commands::Secret {
                action: SecretAction::Create { name, value },
            } => {
                assert_eq!(name, "db-password");
                assert_eq!(value, "hunter2");
            }
            _ => panic!("expected secret create command"),
        }
    }

    #[test]
    fn parse_secret_rotate_command() {
        let cli = Cli::try_parse_from([
            "husker",
            "secret",
            "rotate",
            "db-password",
            "--value",
            "new-value",
        ])
        .expect("secret rotate parses");
        match cli.command {
            Commands::Secret {
                action: SecretAction::Rotate { name, value },
            } => {
                assert_eq!(name, "db-password");
                assert_eq!(value, "new-value");
            }
            _ => panic!("expected secret rotate command"),
        }
    }

    #[test]
    fn render_output_json_is_machine_readable() {
        let rendered = render_output(
            OutputFormat::Json,
            &serde_json::json!({
                "status": "ok",
                "vm": "test-vm",
            }),
            "ignored",
        );
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["vm"], "test-vm");
    }

    #[test]
    fn render_error_envelope_has_stable_fields() {
        let rendered = render_error_envelope("error", "boom", None);
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["error"]["kind"], "error");
        assert_eq!(parsed["error"]["message"], "boom");
        assert!(parsed["error"].get("hint").is_none());
    }

    #[test]
    fn render_error_envelope_includes_hint_when_present() {
        let rendered = render_error_envelope("not_found", "vm missing", Some("check the name"));
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["error"]["kind"], "not_found");
        assert_eq!(parsed["error"]["message"], "vm missing");
        assert_eq!(parsed["error"]["hint"], "check the name");
    }

    #[test]
    fn render_error_envelope_is_single_line_json() {
        let rendered = render_error_envelope("conflict", "already exists", None);
        assert!(!rendered.contains('\n'), "envelope must be a single line");
        serde_json::from_str::<serde_json::Value>(&rendered).expect("envelope must be valid JSON");
    }

    /// Find a command by its canonical full path so repeated leaf names such as
    /// `list`, `get`, and `delete` cannot make semantic tests ambiguous.
    fn find_command_path<'a>(
        commands: &'a [serde_json::Value],
        path: &str,
    ) -> Option<&'a serde_json::Value> {
        commands
            .iter()
            .find(|command| command.get("name").and_then(|name| name.as_str()) == Some(path))
    }

    #[test]
    fn cli_schema_is_well_formed() {
        let schema = build_cli_schema();
        assert_eq!(schema["name"], "husker");
        assert!(schema["version"].as_str().is_some());

        // Errors are an array; find the not_found entry.
        let errors = schema["errors"]
            .as_array()
            .expect("errors must be an array");
        let not_found = errors
            .iter()
            .find(|e| e.get("kind").and_then(|k| k.as_str()) == Some("not_found"))
            .expect("not_found error entry must exist");
        assert_eq!(not_found["exit_code"], 2);

        // Commands are a flat array of full command paths.
        let cmds = schema["commands"]
            .as_array()
            .expect("commands must be an array");
        assert!(!cmds.is_empty());

        // Leaf commands are derived from clap.
        let run_cmd = find_command_path(cmds, "run").expect("run command must exist");
        assert!(run_cmd.is_object());
        let schema_cmd = find_command_path(cmds, "schema").expect("schema command must exist");
        assert!(schema_cmd.is_object());

        assert!(
            cmds.iter()
                .all(|command| command.get("subcommands").is_none())
        );
        let pull_cmd =
            find_command_path(cmds, "image pull").expect("image pull command must exist");
        assert!(pull_cmd.is_object());

        // Mutating annotations: writes are mutating, getters/lists are not.
        assert_eq!(run_cmd["mutating"], true);
        assert_eq!(pull_cmd["mutating"], true);
        let list_cmd = find_command_path(cmds, "list").expect("list command must exist");
        assert_eq!(list_cmd["mutating"], false);
        assert_eq!(schema_cmd["mutating"], false);

        // Args are derived from clap (run takes a positional rootfs).
        let run_args = run_cmd["args"].as_array().unwrap();
        assert!(run_args.iter().any(|a| a["name"] == "rootfs"));

        // Nested commands inherit their parent's arguments: `port-forward add`
        // requires the parent VM `name` as well as its own ports.
        let pf_add =
            find_command_path(cmds, "port-forward add").expect("port-forward add must exist");
        let pf_args = pf_add["args"].as_array().unwrap();
        assert!(pf_args.iter().any(|a| a["name"] == "name"));
        assert!(pf_args.iter().any(|a| a["name"] == "host_port"));

        // Output fields annotated for core commands.
        let list_fields = list_cmd["output_fields"].as_array().unwrap();
        assert!(list_fields.iter().any(|f| f["name"] == "guest_ip"));
    }

    #[test]
    fn cli_schema_includes_volume_get() {
        let schema = build_cli_schema();
        let cmds = schema["commands"]
            .as_array()
            .expect("commands must be an array");

        let vol_get = find_command_path(cmds, "volume get").expect("volume get leaf must exist");
        assert!(vol_get.is_object());
        assert_eq!(vol_get["mutating"], false);
        let fields = vol_get["output_fields"].as_array().unwrap();
        assert!(fields.iter().any(|f| f["name"] == "volume"));
        let args = vol_get["args"].as_array().unwrap();
        assert!(args.iter().any(|a| a["name"] == "name"));
    }

    /// The schema's `global_args` is derived from clap's global flag, so this
    /// pins the other direction: every root argument is global, and none drops
    /// out of the advertised list by being parseable before the subcommand only.
    #[test]
    fn every_root_argument_is_global_and_listed_in_global_args() {
        use clap::CommandFactory;
        let root = Cli::command();
        let root_flags: Vec<String> = root
            .get_arguments()
            .filter(|arg| !matches!(arg.get_id().as_str(), "help" | "version"))
            .map(|arg| {
                assert!(
                    arg.is_global_set(),
                    "root argument `{}` must be global so it parses after the subcommand",
                    arg.get_id()
                );
                format!(
                    "--{}",
                    arg.get_long().expect("root arguments are long flags")
                )
            })
            .collect();
        let schema = build_cli_schema();
        let listed: Vec<&str> = schema["global_args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg["name"].as_str().unwrap())
            .collect();
        assert_eq!(listed, root_flags);
    }

    #[test]
    fn schema_includes_mutating_suspend() {
        let schema = build_cli_schema();
        let cmds = schema["commands"]
            .as_array()
            .expect("commands must be an array");
        // suspend must be present as a leaf command
        let suspend =
            find_command_path(cmds, "suspend").expect("suspend command must exist in schema");
        assert!(suspend.is_object());
        // suspend is a state-changing operation and must be marked mutating
        assert_eq!(suspend["mutating"], true, "suspend must be mutating");
        // suspend shares the same output_fields shape as pause/resume/stop
        let fields = suspend["output_fields"].as_array().unwrap();
        let field_names: Vec<&str> = fields
            .iter()
            .filter_map(|f| f.get("name").and_then(|n| n.as_str()))
            .collect();
        assert!(field_names.contains(&"status"));
        assert!(field_names.contains(&"action"));
        assert!(field_names.contains(&"vm"));
    }

    #[test]
    fn daemon_bind_loopback_allowed_without_flag() {
        let listen: SocketAddr = "127.0.0.1:7777".parse().unwrap();
        // Loopback needs neither --allow-remote nor a token.
        assert!(validate_daemon_bind(listen, false, false).is_ok());
    }

    #[test]
    fn daemon_bind_non_loopback_requires_allow_remote() {
        let listen: SocketAddr = "0.0.0.0:7777".parse().unwrap();
        // Without --allow-remote, a non-loopback bind is refused regardless of token.
        assert!(validate_daemon_bind(listen, false, true).is_err());
    }

    #[test]
    fn daemon_bind_remote_requires_token() {
        let listen: SocketAddr = "0.0.0.0:7777".parse().unwrap();
        // --allow-remote alone is not enough: a token is mandatory for a remote bind.
        assert!(validate_daemon_bind(listen, true, false).is_err());
        // Remote bind with both the flag and a token is allowed.
        assert!(validate_daemon_bind(listen, true, true).is_ok());
    }

    #[test]
    fn daemon_auth_accepts_configured_tokens_and_absent_ones() {
        let config = Config::default();
        let auth = DaemonAuth::from_config(&config).unwrap();
        assert!(auth.api_token.is_none());
        assert!(auth.metrics_token.is_none());

        let config = Config {
            api_token: Some("api-secret".to_string()),
            metrics_token: Some("metrics-secret".to_string()),
            ..Config::default()
        };
        let auth = DaemonAuth::from_config(&config).unwrap();
        assert!(auth.api_token.is_some());
        assert!(auth.metrics_token.is_some());
    }

    #[test]
    fn daemon_auth_rejects_an_empty_api_token() {
        // A blank token would satisfy the "remote bind needs a token" rule while no
        // client could ever authenticate; it is a misconfiguration, refused up front.
        let config = Config {
            api_token: Some(String::new()),
            ..Config::default()
        };
        let err = DaemonAuth::from_config(&config).unwrap_err().to_string();
        assert!(err.contains("api_token"), "{err}");
        assert!(err.contains("HUSKER_API_TOKEN"), "{err}");
        assert!(err.contains("--api-token"), "{err}");
    }

    #[test]
    fn daemon_auth_rejects_a_whitespace_only_metrics_token() {
        let config = Config {
            metrics_token: Some(" \t".to_string()),
            ..Config::default()
        };
        let err = DaemonAuth::from_config(&config).unwrap_err().to_string();
        assert!(err.contains("metrics_token"), "{err}");
        assert!(err.contains("HUSKER_METRICS_TOKEN"), "{err}");
    }

    #[test]
    fn an_empty_api_token_from_the_environment_is_rejected_by_the_daemon() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_API_TOKEN", "");
        let config = load_config(None);
        assert_eq!(config.api_token.as_deref(), Some(""));
        assert!(DaemonAuth::from_config(&config).is_err());
    }

    #[test]
    fn env_override_data_dir() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_DATA_DIR", "/tmp/husker-env-test");
        let config = load_config(None);
        assert_eq!(config.data_dir, PathBuf::from("/tmp/husker-env-test"));
    }

    #[test]
    fn env_override_data_dir_cascades_to_default_paths() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_DATA_DIR", "/tmp/husker-cascade-test");
        let config = load_config(None);
        assert_eq!(
            config.default_kernel,
            husker::default_kernel_path_for(&PathBuf::from("/tmp/husker-cascade-test"))
        );
        assert_eq!(
            config.default_rootfs,
            husker::default_rootfs_path_for(&PathBuf::from("/tmp/husker-cascade-test"))
        );
        assert_eq!(
            config.default_initrd,
            Some(husker::default_initrd_path_for(&PathBuf::from(
                "/tmp/husker-cascade-test"
            )))
        );
    }

    /// A `data_dir` in the config file does not move the serde defaults for
    /// the image paths, so the cascade must recognise them as derived there
    /// too; only a path the operator named explicitly stays put.
    #[test]
    fn env_override_data_dir_cascades_over_a_data_dir_set_in_the_config_file() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_DATA_DIR", "/tmp/husker-cascade-env");
        let mut config: Config = toml::from_str(
            "data_dir = \"/tmp/husker-cascade-toml\"\ndefault_kernel = \"/custom/vmlinux\"\n",
        )
        .unwrap();
        apply_env_overrides(&mut config);
        let env_dir = PathBuf::from("/tmp/husker-cascade-env");
        assert_eq!(config.data_dir, env_dir);
        assert_eq!(config.default_kernel, PathBuf::from("/custom/vmlinux"));
        assert_eq!(
            config.default_rootfs,
            husker::default_rootfs_path_for(&env_dir)
        );
        assert_eq!(
            config.default_initrd,
            Some(husker::default_initrd_path_for(&env_dir))
        );
    }

    /// `image pull` writes every asset to the path the daemon will read it
    /// from, so a configured rootfs location is the download destination.
    #[test]
    fn image_pull_targets_follow_the_configured_paths() {
        let config = Config {
            default_kernel: PathBuf::from("/srv/husker/kernels/vmlinux"),
            default_rootfs: PathBuf::from("/srv/husker/images/alpine.ext4"),
            default_initrd: Some(PathBuf::from("/srv/husker/images/initramfs.gz")),
            ..Config::default()
        };
        assert_eq!(
            config.image_pull_targets("x86_64"),
            vec![
                (
                    "kernel-x86_64".to_string(),
                    PathBuf::from("/srv/husker/kernels/vmlinux")
                ),
                (
                    "rootfs-x86_64.ext4".to_string(),
                    PathBuf::from("/srv/husker/images/alpine.ext4")
                ),
                (
                    "initramfs-x86_64.gz".to_string(),
                    PathBuf::from("/srv/husker/images/initramfs.gz")
                ),
            ]
        );

        let without_initrd = Config {
            default_initrd: None,
            ..config
        };
        let targets = without_initrd.image_pull_targets("aarch64");
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[1].0, "rootfs-aarch64.ext4");
    }

    /// The text rendering is a projection of the report: the source line, then
    /// one line per check in the report's order, with the failure tag in
    /// capitals and the override's variable named on its own check.
    #[test]
    fn config_check_text_renders_every_check_from_the_report() {
        let mut report = ConfigCheckReport {
            status: "ok",
            config_file: Some("/etc/husker/config.toml".into()),
            source: "file",
            checks: Vec::new(),
        };
        report.push(
            "default_kernel",
            CheckStatus::Ok,
            "/srv/vmlinux",
            Some("HUSKER_DEFAULT_KERNEL"),
        );
        report.push(
            "data_dir",
            CheckStatus::Warn,
            "/srv/data: not created yet",
            None,
        );
        report.push("images_base_url", CheckStatus::Fail, "nope: bad url", None);
        report.finish();
        assert_eq!(report.status, "error");
        assert_eq!(
            render_config_check_text(&report),
            "Config: /etc/husker/config.toml\n\
             [ok  ] default_kernel: /srv/vmlinux (from HUSKER_DEFAULT_KERNEL)\n\
             [warn] data_dir: /srv/data: not created yet\n\
             [FAIL] images_base_url: nope: bad url\n"
        );
    }

    #[test]
    fn config_check_text_names_the_defaults_when_no_file_was_found() {
        let report = ConfigCheckReport {
            status: "ok",
            config_file: None,
            source: "defaults",
            checks: Vec::new(),
        };
        assert_eq!(
            render_config_check_text(&report),
            "Config: defaults (no config file found)\n"
        );
    }

    /// A file that does not parse yields a report whose only check is the
    /// failing file, so neither rendering shows checks of a configuration
    /// that was never loaded.
    #[test]
    fn a_config_file_that_does_not_parse_is_the_report_s_only_check() {
        let dir = temp_test_dir("config-check-parse");
        let path = dir.join("config.toml");
        std::fs::write(&path, "this is = = invalid\n").unwrap();
        let report = build_config_check_report(Some(&path));
        assert_eq!(report.status, "error");
        assert_eq!(report.source, "file");
        assert_eq!(report.config_file.as_deref(), Some(path.to_str().unwrap()));
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].name, "config_file");
        assert_eq!(report.checks[0].status, CheckStatus::Fail);
        assert!(
            report.checks[0].message.starts_with("parse error: "),
            "{}",
            report.checks[0].message
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_explicit_config_path_that_does_not_exist_is_the_report_s_only_check() {
        let dir = temp_test_dir("config-check-missing");
        let path = dir.join("absent.toml");
        let report = build_config_check_report(Some(&path));
        assert_eq!(report.status, "error");
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].name, "config_file");
        assert_eq!(report.checks[0].status, CheckStatus::Fail);
        assert_eq!(report.checks[0].message, "not found");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The daemon ignores a numeric override that does not parse, so the check
    /// credits the variable only when the daemon would have used it.
    #[test]
    fn a_numeric_override_is_credited_only_when_it_parses() {
        let _guard = env_mutex().lock().unwrap();
        {
            let _env = EnvVarGuard::set("HUSKER_EXEC_TIMEOUT_MAX_SECS", "ninety");
            assert_eq!(numeric_env_override("HUSKER_EXEC_TIMEOUT_MAX_SECS"), None);
        }
        let _env = EnvVarGuard::set("HUSKER_EXEC_TIMEOUT_MAX_SECS", "90");
        assert_eq!(
            numeric_env_override("HUSKER_EXEC_TIMEOUT_MAX_SECS"),
            Some("HUSKER_EXEC_TIMEOUT_MAX_SECS")
        );
    }

    /// An image path that followed `HUSKER_DATA_DIR` is attributed to that
    /// variable; one the operator named in the file stays attributed to the
    /// file even while the data directory moved.
    #[test]
    fn an_image_path_moved_by_the_data_dir_override_is_attributed_to_it() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_DATA_DIR", "/tmp/husker-attribution-test");
        let mut config: Config = toml::from_str("default_kernel = \"/custom/vmlinux\"\n").unwrap();
        apply_env_overrides(&mut config);
        assert_eq!(
            image_path_override(
                &config,
                "HUSKER_DEFAULT_KERNEL",
                &config.default_kernel,
                husker::default_kernel_path_for,
            ),
            None
        );
        assert_eq!(
            image_path_override(
                &config,
                "HUSKER_DEFAULT_ROOTFS",
                &config.default_rootfs,
                husker::default_rootfs_path_for,
            ),
            Some("HUSKER_DATA_DIR")
        );
    }

    #[test]
    fn env_override_data_dir_preserves_explicit_default_kernel() {
        let _guard = env_mutex().lock().unwrap();
        let _vars = [
            EnvVarGuard::set("HUSKER_DATA_DIR", "/tmp/husker-cascade-test-2"),
            EnvVarGuard::set("HUSKER_DEFAULT_KERNEL", "/custom/vmlinux"),
        ];
        let config = load_config(None);
        assert_eq!(config.default_kernel, PathBuf::from("/custom/vmlinux"));
        // rootfs still cascades (it wasn't explicitly overridden)
        assert_eq!(
            config.default_rootfs,
            husker::default_rootfs_path_for(&PathBuf::from("/tmp/husker-cascade-test-2"))
        );
    }

    #[test]
    fn env_override_default_kernel() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_DEFAULT_KERNEL", "/tmp/custom-kernel");
        let config = load_config(None);
        assert_eq!(config.default_kernel, PathBuf::from("/tmp/custom-kernel"));
    }

    #[test]
    fn env_override_api_token() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_API_TOKEN", "test-token");
        let config = load_config(None);
        assert_eq!(config.api_token.as_deref(), Some("test-token"));
    }

    #[test]
    fn load_config_strict_rejects_invalid_toml() {
        // A present-but-unparseable config must be fatal for the daemon, not silently
        // replaced with insecure defaults (which would drop a configured api_token).
        let config_dir = temp_test_dir("load-config-strict-invalid");
        let config_path = config_dir.join("config.toml");
        std::fs::write(&config_path, "this is = = not valid toml\n").unwrap();
        let err = load_config_strict(Some(&config_path)).unwrap_err();
        assert!(
            err.to_string().contains("invalid config file"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn load_config_strict_rejects_missing_explicit_path() {
        let config_dir = temp_test_dir("load-config-strict-missing");
        let config_path = config_dir.join("does-not-exist.toml");
        assert!(load_config_strict(Some(&config_path)).is_err());
    }

    #[test]
    fn load_config_strict_accepts_valid_toml() {
        let _guard = env_mutex().lock().unwrap();
        let config_dir = temp_test_dir("load-config-strict-valid");
        let config_path = config_dir.join("config.toml");
        std::fs::write(&config_path, "api_token = \"from-config\"\n").unwrap();
        let config = load_config_strict(Some(&config_path)).expect("valid config parses");
        assert_eq!(config.api_token.as_deref(), Some("from-config"));
    }

    #[test]
    fn remove_orphan_clone_dirs_removes_only_unknown_dirs() {
        let root = temp_test_dir("orphan-clone-dirs");
        let vms_dir = root.join("vms");
        std::fs::create_dir_all(vms_dir.join("keep")).unwrap();
        std::fs::create_dir_all(vms_dir.join("orphan")).unwrap();
        std::fs::write(vms_dir.join("keep").join("rootfs.ext4"), b"x").unwrap();
        std::fs::write(vms_dir.join("orphan").join("rootfs.ext4"), b"x").unwrap();
        // A stray file (not a directory) must be left untouched.
        std::fs::write(vms_dir.join("SHA256SUMS"), b"x").unwrap();

        let mut known = std::collections::HashSet::new();
        known.insert("keep");

        let removed = remove_orphan_clone_dirs(&vms_dir, &known);
        assert_eq!(removed, 1, "exactly the one orphan dir should be removed");
        assert!(vms_dir.join("keep").exists(), "known VM dir must be kept");
        assert!(
            !vms_dir.join("orphan").exists(),
            "orphan clone dir must be removed"
        );
        assert!(
            vms_dir.join("SHA256SUMS").exists(),
            "non-directory entries must be left alone"
        );
    }

    /// Every runtime file of a VM without a record goes, whatever backend wrote
    /// it; a known VM's files, files not named after a VM, and directories stay.
    #[test]
    fn remove_orphan_runtime_files_removes_only_files_of_unknown_vm_ids() {
        let run = temp_test_dir("orphan-runtime-files").join("run");
        std::fs::create_dir_all(&run).unwrap();
        let known = uuid::Uuid::new_v4();
        let orphan = uuid::Uuid::new_v4();
        let touch = |name: String| std::fs::write(run.join(name), b"x").unwrap();
        touch(format!("{known}.sock"));
        touch(format!("{known}.serial.log"));
        let orphan_files = [
            format!("{orphan}.sock"),
            format!("{orphan}.vsock"),
            format!("{orphan}.vsock_52"),
            format!("{orphan}.boot.log"),
            format!("{orphan}.serial.log"),
            format!("{orphan}.userdata.log"),
            format!("{orphan}.qmp"),
            format!("{orphan}.pid"),
            format!("{orphan}.OVMF_VARS.fd"),
            format!("{orphan}-fs0.sock"),
        ];
        for name in &orphan_files {
            touch(name.clone());
        }
        touch("husker.lock".into());
        touch("not-a-uuid-at-all-but-thirty-six-ch.sock".into());
        std::fs::create_dir(run.join(format!("{orphan}.d"))).unwrap();

        let known_ids = std::collections::HashSet::from([known]);
        let removed = remove_orphan_runtime_files(&run, &known_ids);

        assert_eq!(removed, orphan_files.len());
        for name in &orphan_files {
            assert!(!run.join(name).exists(), "{name} must be removed");
        }
        assert!(run.join(format!("{known}.sock")).exists());
        assert!(run.join(format!("{known}.serial.log")).exists());
        assert!(run.join("husker.lock").exists(), "non-VM files stay");
        assert!(
            run.join("not-a-uuid-at-all-but-thirty-six-ch.sock")
                .exists(),
            "a 36-character prefix that is not a UUID is not a VM id"
        );
        assert!(
            run.join(format!("{orphan}.d")).is_dir(),
            "directories are never removed"
        );
    }

    #[test]
    fn runtime_file_vm_id_requires_a_separator_after_the_uuid() {
        let id = uuid::Uuid::new_v4();
        assert_eq!(runtime_file_vm_id(&format!("{id}.sock")), Some(id));
        assert_eq!(runtime_file_vm_id(&format!("{id}-fs1.sock")), Some(id));
        assert_eq!(runtime_file_vm_id(&id.to_string()), None);
        assert_eq!(runtime_file_vm_id(&format!("{id}x.sock")), None);
        assert_eq!(runtime_file_vm_id("short.sock"), None);
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn env_override_dns_servers_comma_separated() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_DNS_SERVERS", "1.1.1.1, 8.8.4.4, 9.9.9.9");
        let config = load_config(None);
        assert_eq!(config.dns_servers, vec!["1.1.1.1", "8.8.4.4", "9.9.9.9"]);
    }

    #[test]
    fn resolve_api_token_prefers_cli_token() {
        let config_dir = temp_test_dir("resolve-api-token-cli");
        let config_path = config_dir.join("config.toml");
        std::fs::write(&config_path, "api_token = \"from-config\"\n").unwrap();

        let resolved = resolve_api_token(Some("from-cli".to_string()), Some(&config_path));
        assert_eq!(resolved.as_deref(), Some("from-cli"));
    }

    #[test]
    fn resolve_api_token_uses_config_when_cli_missing() {
        let config_dir = temp_test_dir("resolve-api-token-config");
        let config_path = config_dir.join("config.toml");
        std::fs::write(&config_path, "api_token = \"from-config\"\n").unwrap();

        let resolved = resolve_api_token(None, Some(&config_path));
        assert_eq!(resolved.as_deref(), Some("from-config"));
    }

    #[test]
    fn resolve_api_token_returns_none_when_not_set() {
        let config_dir = temp_test_dir("resolve-api-token-none");
        let config_path = config_dir.join("config.toml");
        std::fs::write(&config_path, "data_dir = \"/tmp/husker\"\n").unwrap();

        let resolved = resolve_api_token(None, Some(&config_path));
        assert!(resolved.is_none());
    }

    #[test]
    fn resolve_api_token_treats_a_blank_config_token_as_absent() {
        // A blank token is not a credential: the client sends no header instead of
        // `Bearer` followed by nothing, which the daemon would reject anyway.
        let config_dir = temp_test_dir("resolve-api-token-blank");
        let config_path = config_dir.join("config.toml");
        std::fs::write(&config_path, "api_token = \"  \"\n").unwrap();

        let resolved = resolve_api_token(None, Some(&config_path));
        assert!(resolved.is_none());
    }

    #[test]
    fn resolve_config_path_prefers_explicit_path() {
        let explicit = PathBuf::from("/tmp/husker-explicit-config.toml");
        assert_eq!(resolve_config_path(Some(&explicit)), explicit);
    }

    #[test]
    fn resolve_config_path_prefers_home_config_when_present() {
        let _guard = env_mutex().lock().unwrap();
        let home = temp_test_dir("resolve-home");
        let config_path = home.join(".config/husker/config.toml");
        std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        std::fs::write(&config_path, "data_dir = \"/tmp/husker-home\"\n").unwrap();
        let _home_env = EnvVarGuard::set("HOME", home.to_string_lossy().as_ref());

        assert_eq!(resolve_config_path(None), config_path);
    }

    #[test]
    fn resolve_config_path_falls_back_to_system_config() {
        let _guard = env_mutex().lock().unwrap();
        let home = temp_test_dir("resolve-system-fallback");
        let _home_env = EnvVarGuard::set("HOME", home.to_string_lossy().as_ref());
        assert_eq!(
            resolve_config_path(None),
            PathBuf::from("/etc/husker/config.toml")
        );
    }

    #[test]
    fn apply_env_overrides_parses_limits_and_lists() {
        let _guard = env_mutex().lock().unwrap();
        let _vars = [
            EnvVarGuard::set("HUSKER_API_MAX_REQUEST_BYTES", "1000"),
            EnvVarGuard::set("HUSKER_API_MAX_FILE_READ_BYTES", "2000"),
            EnvVarGuard::set("HUSKER_API_MAX_FILE_WRITE_BYTES", "3000"),
            EnvVarGuard::set("HUSKER_API_SENSITIVE_RATE_LIMIT_PER_MINUTE", "17"),
            EnvVarGuard::set("HUSKER_ALLOWED_READ_PATHS", " /etc , /var/log ,,"),
            EnvVarGuard::set("HUSKER_ALLOWED_WRITE_PATHS", "/tmp,/var/tmp"),
            EnvVarGuard::set("HUSKER_EXEC_TIMEOUT_SECS", "45"),
            EnvVarGuard::set("HUSKER_EXEC_TIMEOUT_MAX_SECS", "7200"),
            EnvVarGuard::set("HUSKER_EXEC_ALLOWLIST", "echo,cat"),
            EnvVarGuard::set("HUSKER_EXEC_DENYLIST", "rm,reboot"),
            EnvVarGuard::set("HUSKER_EXEC_ENV_ALLOWLIST", "PATH,TERM"),
        ];
        let mut config = Config::default();
        apply_env_overrides(&mut config);
        assert_eq!(config.api_max_request_bytes, 1000);
        assert_eq!(config.api_max_file_read_bytes, 2000);
        assert_eq!(config.api_max_file_write_bytes, 3000);
        assert_eq!(config.api_sensitive_rate_limit_per_minute, 17);
        assert_eq!(config.allowed_read_paths, vec!["/etc", "/var/log"]);
        assert_eq!(config.allowed_write_paths, vec!["/tmp", "/var/tmp"]);
        assert_eq!(config.exec_timeout_secs, 45);
        assert_eq!(config.exec_timeout_max_secs, 7200);
        assert_eq!(config.exec_allowlist, vec!["echo", "cat"]);
        assert_eq!(config.exec_denylist, vec!["rm", "reboot"]);
        assert_eq!(config.exec_env_allowlist, vec!["PATH", "TERM"]);
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn apply_env_overrides_parses_linux_network_fields() {
        let _guard = env_mutex().lock().unwrap();
        let _vars = [
            EnvVarGuard::set("HUSKER_FIRECRACKER_BIN", "/usr/local/bin/firecracker"),
            EnvVarGuard::set("HUSKER_HOST_INTERFACE", "ens7"),
            EnvVarGuard::set("HUSKER_BRIDGE_NAME", "husker-test"),
            EnvVarGuard::set("HUSKER_BRIDGE_SUBNET", "10.10.0.0/24"),
            EnvVarGuard::set("HUSKER_DNS_SERVERS", "9.9.9.9, 8.8.8.8"),
        ];
        let mut config = Config::default();
        apply_env_overrides(&mut config);
        assert_eq!(
            config.firecracker_bin,
            PathBuf::from("/usr/local/bin/firecracker")
        );
        assert_eq!(config.host_interface, "ens7");
        assert_eq!(config.bridge_name, "husker-test");
        assert_eq!(config.bridge_subnet, "10.10.0.0/24");
        assert_eq!(config.dns_servers, vec!["9.9.9.9", "8.8.8.8"]);
    }

    #[test]
    fn apply_env_overrides_ignores_invalid_numeric_values() {
        let _guard = env_mutex().lock().unwrap();
        let _vars = [
            EnvVarGuard::set("HUSKER_API_MAX_REQUEST_BYTES", "not-a-number"),
            EnvVarGuard::set("HUSKER_EXEC_TIMEOUT_SECS", "oops"),
        ];
        let mut config = Config::default();
        let expected_req = config.api_max_request_bytes;
        let expected_timeout = config.exec_timeout_secs;
        apply_env_overrides(&mut config);
        assert_eq!(config.api_max_request_bytes, expected_req);
        assert_eq!(config.exec_timeout_secs, expected_timeout);
    }

    #[test]
    fn env_overrides_resource_limits() {
        let _guard = env_mutex().lock().unwrap();
        let _vars = [
            EnvVarGuard::set("HUSKER_RESOURCE_LIMITS", "true"),
            EnvVarGuard::set("HUSKER_MEMORY_OVERHEAD_MIB", "512"),
            EnvVarGuard::set("HUSKER_CPU_LIMIT", "true"),
        ];
        let mut cfg = Config::default();
        apply_env_overrides(&mut cfg);
        assert!(cfg.resource_limits);
        assert_eq!(cfg.memory_overhead_mib, 512);
        assert!(cfg.cpu_limit);
    }

    #[test]
    fn service_config_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.service_reconcile_interval_secs, 15);
        assert!(cfg.service_reconcile_enabled);
    }

    #[test]
    fn env_override_service_reconcile_interval() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_SERVICE_RECONCILE_INTERVAL", "60");
        let mut config = Config::default();
        apply_env_overrides(&mut config);
        assert_eq!(config.service_reconcile_interval_secs, 60);
    }

    #[test]
    fn env_override_service_reconcile_enabled_false() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_SERVICE_RECONCILE_ENABLED", "0");
        let mut config = Config::default();
        apply_env_overrides(&mut config);
        assert!(!config.service_reconcile_enabled);
    }

    #[test]
    fn env_override_service_reconcile_enabled_true_variants() {
        let _guard = env_mutex().lock().unwrap();
        for val in &["1", "true", "TRUE", "yes"] {
            let _env = EnvVarGuard::set("HUSKER_SERVICE_RECONCILE_ENABLED", val);
            let mut config = Config::default();
            apply_env_overrides(&mut config);
            assert!(
                config.service_reconcile_enabled,
                "expected enabled=true for HUSKER_SERVICE_RECONCILE_ENABLED={val}"
            );
        }
    }

    #[test]
    fn env_override_service_reconcile_interval_ignores_invalid() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_SERVICE_RECONCILE_INTERVAL", "not-a-number");
        let mut config = Config::default();
        apply_env_overrides(&mut config);
        assert_eq!(config.service_reconcile_interval_secs, 15);
    }

    #[test]
    fn idle_policy_config_parses_from_toml() {
        let toml = r#"
[idle_policy]
poll_interval_secs = 15
default_idle_timeout_secs = 600
default_suspend_ttl_secs = 3600
default_auto_resume = false
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        assert_eq!(cfg.idle_policy.poll_interval_secs, 15);
        assert_eq!(cfg.idle_policy.default_suspend_ttl_secs, 3600);
        assert!(!cfg.idle_policy.default_auto_resume);
    }

    #[test]
    fn idle_policy_env_override_applies() {
        let _guard = env_mutex().lock().unwrap();
        let _env = EnvVarGuard::set("HUSKER_IDLE_POLL_INTERVAL_SECS", "42");
        let mut cfg = Config::default();
        apply_env_overrides(&mut cfg);
        assert_eq!(cfg.idle_policy.poll_interval_secs, 42);
    }

    #[cfg(feature = "linux-net")]
    mod cidr_tests {
        use super::super::parse_cidr;
        use std::net::Ipv4Addr;

        #[test]
        fn valid_cidr() {
            let (base, prefix) = parse_cidr("172.20.0.0/24").unwrap();
            assert_eq!(base, Ipv4Addr::new(172, 20, 0, 0));
            assert_eq!(prefix, 24);
        }

        #[test]
        fn valid_cidr_slash_16() {
            let (base, prefix) = parse_cidr("10.0.0.0/16").unwrap();
            assert_eq!(base, Ipv4Addr::new(10, 0, 0, 0));
            assert_eq!(prefix, 16);
        }

        #[test]
        fn valid_cidr_slash_30() {
            let (base, prefix) = parse_cidr("10.0.0.0/30").unwrap();
            assert_eq!(base, Ipv4Addr::new(10, 0, 0, 0));
            assert_eq!(prefix, 30);
        }

        #[test]
        fn missing_slash() {
            let err = parse_cidr("172.20.0.0").unwrap_err();
            assert!(err.to_string().contains("missing '/'"));
        }

        #[test]
        fn invalid_base_address() {
            assert!(parse_cidr("not.an.ip/24").is_err());
        }

        #[test]
        fn invalid_prefix_not_number() {
            assert!(parse_cidr("172.20.0.0/abc").is_err());
        }

        #[test]
        fn prefix_too_large() {
            let err = parse_cidr("172.20.0.0/31").unwrap_err();
            assert!(err.to_string().contains("1..=30"));
        }

        #[test]
        fn prefix_zero() {
            let err = parse_cidr("0.0.0.0/0").unwrap_err();
            assert!(err.to_string().contains("1..=30"));
        }

        #[test]
        fn base_not_network_aligned() {
            let err = parse_cidr("172.20.0.5/24").unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("not network-aligned"), "got: {msg}");
            // Should suggest the correct network address
            assert!(msg.contains("172.20.0.0/24"), "got: {msg}");
        }

        #[test]
        fn base_not_aligned_slash_16() {
            let err = parse_cidr("10.0.1.0/16").unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("not network-aligned"), "got: {msg}");
            assert!(msg.contains("10.0.0.0/16"), "got: {msg}");
        }
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn apply_env_overrides_parses_husker_vmm_through_the_backend_table() {
        let _guard = env_mutex().lock().unwrap();
        let mut config = Config::default();
        assert_eq!(config.vmm, husker_vmm::VmmKind::Firecracker);
        {
            let _var = EnvVarGuard::set("HUSKER_VMM", "KVM");
            apply_env_overrides(&mut config);
        }
        assert_eq!(
            config.vmm,
            husker_vmm::VmmKind::Qemu,
            "an alias in any case selects its backend"
        );
        {
            let _var = EnvVarGuard::set("HUSKER_VMM", "xen");
            apply_env_overrides(&mut config);
        }
        assert_eq!(
            config.vmm,
            husker_vmm::VmmKind::Qemu,
            "an unknown backend leaves the configured one in place"
        );
    }

    fn sample_profile() -> Profile {
        Profile {
            cloud_image: Some(PathBuf::from("ubuntu-2404")),
            memory: Some(2048),
            cpus: Some(2),
            disk_size: Some("10G".into()),
            ..Profile::default()
        }
    }

    #[test]
    fn profile_fills_unset_flags_only() {
        let mut args = VmRequestArgs {
            memory: Some(4096), // explicit flag wins
            ..VmRequestArgs::default()
        };
        apply_profile(&mut args, &sample_profile());
        assert_eq!(args.memory, Some(4096));
        assert_eq!(args.cpus, Some(2));
        assert_eq!(args.cloud_image, Some(PathBuf::from("ubuntu-2404")));
        assert_eq!(args.disk_size.as_deref(), Some("10G"));
    }

    #[test]
    fn profile_ssh_keys_and_env_used_when_cli_empty() {
        let mut args = VmRequestArgs {
            ssh_key: vec![PathBuf::from("/cli/key.pub")],
            ..VmRequestArgs::default()
        };
        let p = Profile {
            ssh_keys: vec![PathBuf::from("/profile/key.pub")],
            env: vec!["A=1".into()],
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert_eq!(args.ssh_key, vec![PathBuf::from("/cli/key.pub")]); // CLI wins
        assert_eq!(args.env, vec!["A=1".to_string()]); // profile fills empty
    }

    #[test]
    fn profile_parses_from_toml_and_rejects_unknown_keys() {
        let cfg: Config =
            toml::from_str("[profiles.sandbox]\ncloud_image = \"ubuntu-2404\"\nmemory = 2048\n")
                .unwrap();
        assert_eq!(
            cfg.profiles["sandbox"].cloud_image,
            Some(PathBuf::from("ubuntu-2404"))
        );
        assert!(
            toml::from_str::<Config>("[profiles.bad]\nnope = 1\n").is_err(),
            "unknown profile keys must be rejected"
        );
    }

    #[test]
    fn expand_tilde_expands_home_prefix() {
        let home = std::env::var("HOME").unwrap();
        assert_eq!(
            expand_tilde(Path::new("~/x.pub")),
            PathBuf::from(format!("{home}/x.pub"))
        );
        assert_eq!(
            expand_tilde(Path::new("/abs/x.pub")),
            PathBuf::from("/abs/x.pub")
        );
    }

    #[test]
    fn job_command_is_optional_and_captures_trailing_args() {
        // No trailing command parses to an empty command (run the image default).
        let cli = Cli::try_parse_from(["husker", "job", "--cloud-image", "x"])
            .expect("job parses without a trailing command (runs the image default)");
        match cli.command {
            Commands::Job { command, .. } => assert!(
                command.is_empty(),
                "an omitted command is empty, not an error"
            ),
            _ => panic!("expected Job"),
        }

        // A trailing command is captured verbatim.
        let cli = Cli::try_parse_from([
            "husker",
            "job",
            "--cloud-image",
            "x",
            "--",
            "sh",
            "-c",
            "true",
        ])
        .expect("job parses with trailing command");
        match cli.command {
            Commands::Job {
                command,
                timeout,
                keep,
                ..
            } => {
                assert_eq!(command, vec!["sh", "-c", "true"]);
                assert_eq!(timeout, 3600);
                assert!(!keep);
            }
            _ => panic!("expected Job"),
        }
    }

    #[test]
    fn exec_timeout_flag_parses() {
        let cli = Cli::try_parse_from(["husker", "exec", "vm1", "--timeout", "600", "--", "true"])
            .expect("exec parses with --timeout");
        match cli.command {
            Commands::Exec { timeout, .. } => assert_eq!(timeout, Some(600)),
            _ => panic!("expected Exec"),
        }
    }

    /// Parse a command line and report whether it is refused against a remote target.
    fn refusal_for(argv: &[&str]) -> Option<String> {
        let cli = Cli::try_parse_from(argv).expect("argv parses");
        host_local_refusal(&cli.command)
    }

    #[test]
    fn host_local_commands_are_refused_against_a_remote_target() {
        // `image pull` writes the kernel/initramfs/rootfs into the LOCAL data dir
        // with no daemon call at all, so a remote context could only ever produce a
        // successful-looking no-op against the host the user meant to update.
        let pull = refusal_for(&["husker", "image", "pull"]).expect("image pull is host-local");
        assert!(
            pull.contains("cannot target a remote context"),
            "the refusal must say the context is unsupported, not merely unusual: {pull}"
        );
        assert!(
            pull.contains("ssh to the daemon host"),
            "the refusal must name the way to actually do it: {pull}"
        );
        assert!(
            refusal_for(&["husker", "setup", "storage"]).is_some(),
            "setup storage inspects this machine's data dir and stays host-local"
        );

        // `image` carries the visible aliases `images` and `img`, and the
        // not-found hint in build_vm_request_body tells users to run
        // `husker images pull` specifically. A guard that only caught the
        // canonical spelling would leave the spelling husker itself suggests
        // writing to the wrong host.
        for alias in ["image", "images", "img"] {
            assert_eq!(
                refusal_for(&["husker", alias, "pull"]),
                Some(pull.clone()),
                "`husker {alias} pull` must be refused exactly like `image pull`"
            );
        }
    }

    #[test]
    fn daemon_commands_are_not_refused_against_a_remote_target() {
        // The negative control: these are the whole point of --context, so a guard
        // that refused them would be worse than the bug it replaces.
        for argv in [
            vec!["husker", "image", "list"],
            vec!["husker", "image", "import-oci", "python:3.12-alpine"],
            vec!["husker", "list"],
            vec!["husker", "exec", "vm1", "--", "true"],
        ] {
            assert!(
                refusal_for(&argv).is_none(),
                "{argv:?} talks to the daemon and must work against any context"
            );
        }
    }

    #[test]
    fn run_net_nat_parses() {
        let cli = Cli::try_parse_from([
            "husker",
            "run",
            "--cloud-image",
            "ubuntu.qcow2",
            "--net",
            "nat",
        ])
        .expect("run --net nat parses");
        match cli.command {
            Commands::Run { net, .. } => assert_eq!(net.as_deref(), Some("nat")),
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn run_and_job_pool_parses() {
        let run = Cli::try_parse_from(["husker", "run", "--pool", "web", "--name", "r1"])
            .expect("run --pool parses");
        match run.command {
            Commands::Run { pool, name, .. } => {
                assert_eq!(pool.as_deref(), Some("web"));
                assert_eq!(name.as_deref(), Some("r1"));
            }
            _ => panic!("expected Run"),
        }
        let job = Cli::try_parse_from(["husker", "job", "--pool", "web", "--", "echo", "hi"])
            .expect("job --pool parses");
        match job.command {
            Commands::Job { pool, command, .. } => {
                assert_eq!(pool.as_deref(), Some("web"));
                assert_eq!(command, vec!["echo", "hi"]);
            }
            _ => panic!("expected Job"),
        }
    }

    #[test]
    fn run_net_bridged_parses() {
        let cli = Cli::try_parse_from([
            "husker",
            "run",
            "--cloud-image",
            "ubuntu.qcow2",
            "--net",
            "bridged",
        ])
        .expect("run --net bridged parses");
        match cli.command {
            Commands::Run { net, .. } => assert_eq!(net.as_deref(), Some("bridged")),
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn run_net_invalid_is_rejected() {
        assert!(
            Cli::try_parse_from(["husker", "run", "--net", "invalid"]).is_err(),
            "--net with invalid value should be rejected"
        );
    }

    #[test]
    fn capability_gate_blocks_when_unsupported() {
        let health = serde_json::json!({
            "backend": "apple_vz",
            "capabilities": { "fork": false, "snapshot": false }
        });
        let err = capability_gate(&health, "fork").unwrap_err();
        assert!(err.contains("apple_vz"), "names the current backend: {err}");
        assert!(
            err.to_lowercase().contains("firecracker"),
            "names what is needed: {err}"
        );
    }

    #[test]
    fn capability_gate_allows_when_supported() {
        let health = serde_json::json!({
            "backend": "firecracker",
            "capabilities": { "fork": true }
        });
        assert!(capability_gate(&health, "fork").is_ok());
    }

    #[test]
    fn capability_gate_is_graceful_against_old_daemon() {
        // No capabilities field (daemon too old to advertise): do not block.
        let health = serde_json::json!({ "version": "0.4.4" });
        assert!(capability_gate(&health, "fork").is_ok());
    }

    #[test]
    fn context_add_and_use_parse() {
        let cli = Cli::try_parse_from(["husker", "context", "add", "linux", "ssh://ubuntu@host"])
            .expect("context add parses");
        match cli.command {
            Commands::Context {
                action: ContextAction::Add { name, url },
            } => {
                assert_eq!(name, "linux");
                assert_eq!(url, "ssh://ubuntu@host");
            }
            _ => panic!("expected Context::Add"),
        }

        let cli = Cli::try_parse_from(["husker", "-c", "linux", "list"])
            .expect("global --context short flag parses");
        assert_eq!(cli.context.as_deref(), Some("linux"));
    }

    #[test]
    fn job_sync_cwd_flag_parses() {
        let cli = Cli::try_parse_from(["husker", "job", "--sync-cwd", "--", "cargo", "test"])
            .expect("job --sync-cwd parses");
        match cli.command {
            Commands::Job {
                sync_cwd, command, ..
            } => {
                assert!(sync_cwd, "--sync-cwd sets the flag");
                assert_eq!(command, vec!["cargo", "test"]);
            }
            _ => panic!("expected Job"),
        }
    }

    #[test]
    fn job_sync_cwd_defaults_false() {
        let cli = Cli::try_parse_from(["husker", "job", "--", "true"]).expect("job parses");
        match cli.command {
            Commands::Job { sync_cwd, .. } => assert!(!sync_cwd, "sync_cwd defaults off"),
            _ => panic!("expected Job"),
        }
    }

    #[test]
    fn job_net_bridged_parses() {
        let cli = Cli::try_parse_from([
            "husker",
            "job",
            "--cloud-image",
            "ubuntu.qcow2",
            "--net",
            "bridged",
            "--",
            "true",
        ])
        .expect("job --net bridged parses");
        match cli.command {
            Commands::Job { net, .. } => assert_eq!(net.as_deref(), Some("bridged")),
            _ => panic!("expected Job"),
        }
    }

    #[test]
    fn profile_network_fills_when_cli_unset() {
        let mut args = VmRequestArgs::default();
        let p = Profile {
            network: Some("bridged".into()),
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert_eq!(args.network.as_deref(), Some("bridged"));
    }

    #[test]
    fn profile_network_cli_wins_over_profile() {
        let mut args = VmRequestArgs {
            network: Some("nat".into()),
            ..VmRequestArgs::default()
        };
        let p = Profile {
            network: Some("bridged".into()),
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert_eq!(args.network.as_deref(), Some("nat"));
    }

    #[test]
    fn profile_network_parses_from_toml() {
        let cfg: Config = toml::from_str(
            "[profiles.bridged-svc]\ncloud_image = \"ubuntu.qcow2\"\nnetwork = \"bridged\"\n",
        )
        .unwrap();
        assert_eq!(
            cfg.profiles["bridged-svc"].network.as_deref(),
            Some("bridged")
        );
    }

    #[test]
    fn cli_parses_repeatable_mount() {
        let cli = Cli::try_parse_from([
            "husker", "job", "--mount", "/a:/x", "--mount", "/b:/y:ro", "--", "true",
        ])
        .unwrap();
        match cli.command {
            Commands::Job { mount, .. } => {
                assert_eq!(mount, vec!["/a:/x".to_string(), "/b:/y:ro".to_string()])
            }
            _ => panic!("expected Job"),
        }
    }

    #[test]
    fn profile_fills_mounts_when_cli_empty() {
        let mut args = VmRequestArgs {
            mount: vec![],
            ..VmRequestArgs::default()
        };
        let p = Profile {
            mounts: vec!["/a:/x".into()],
            ..Profile::default()
        };
        apply_profile(&mut args, &p);
        assert_eq!(args.mount, vec!["/a:/x".to_string()]);
    }

    #[test]
    fn request_body_includes_mounts() {
        let args = VmRequestArgs {
            mount: vec!["/a:/x".into()],
            ..VmRequestArgs::default()
        };
        let body = build_vm_request_body(
            "vm",
            args,
            None,
            &Default::default(),
            &Default::default(),
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert_eq!(body["mounts"], serde_json::json!(["/a:/x"]));
    }

    #[test]
    fn request_body_serializes_empty_mounts_from_typed_request() {
        let args = VmRequestArgs {
            mount: vec![],
            ..VmRequestArgs::default()
        };
        let body = build_vm_request_body(
            "vm",
            args,
            None,
            &Default::default(),
            &Default::default(),
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert_eq!(body["mounts"], serde_json::json!([]));
    }

    // ── Feature 1: default resource resolution ─────────────────────────

    #[test]
    fn request_body_sends_null_vcpu_and_memory_when_unset() {
        // When no CLI flag or profile sets cpus/memory, the body sends null so the
        // daemon can apply its own defaults (daemon default > built-in 128/1).
        let args = VmRequestArgs::default();
        let body = build_vm_request_body(
            "vm",
            args,
            None,
            &Default::default(),
            &Default::default(),
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert!(
            body["vcpu_count"].is_null(),
            "vcpu_count must be null when unset so the daemon default applies"
        );
        assert!(
            body["mem_size_mib"].is_null(),
            "mem_size_mib must be null when unset so the daemon default applies"
        );
    }

    #[test]
    fn request_body_sends_explicit_cli_cpus_and_memory() {
        // CLI flag wins: explicit values are preserved in the body.
        let args = VmRequestArgs {
            cpus: Some(8),
            memory: Some(4096),
            ..VmRequestArgs::default()
        };
        let body = build_vm_request_body(
            "vm",
            args,
            None,
            &Default::default(),
            &Default::default(),
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert_eq!(body["vcpu_count"], serde_json::json!(8));
        assert_eq!(body["mem_size_mib"], serde_json::json!(4096));
    }

    #[test]
    fn profile_fills_cpus_and_memory_when_cli_unset() {
        // Profile wins over unset CLI: memory/cpus from profile reach the body.
        let mut profiles = std::collections::HashMap::new();
        profiles.insert(
            "rust".into(),
            Profile {
                cpus: Some(4),
                memory: Some(8192),
                ..Profile::default()
            },
        );
        let args = VmRequestArgs::default();
        let body = build_vm_request_body(
            "vm",
            args,
            Some("rust"),
            &profiles,
            &Default::default(),
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert_eq!(body["vcpu_count"], serde_json::json!(4));
        assert_eq!(body["mem_size_mib"], serde_json::json!(8192));
    }

    #[test]
    fn cli_flag_wins_over_profile_cpus_and_memory() {
        // Explicit CLI flag overrides profile: body contains CLI value.
        let mut profiles = std::collections::HashMap::new();
        profiles.insert(
            "rust".into(),
            Profile {
                cpus: Some(4),
                memory: Some(8192),
                ..Profile::default()
            },
        );
        let args = VmRequestArgs {
            cpus: Some(2),
            memory: Some(512),
            ..VmRequestArgs::default()
        };
        let body = build_vm_request_body(
            "vm",
            args,
            Some("rust"),
            &profiles,
            &Default::default(),
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert_eq!(body["vcpu_count"], serde_json::json!(2));
        assert_eq!(body["mem_size_mib"], serde_json::json!(512));
    }

    // ── Feature 2: profile merge logic ────────────────────────────────

    #[test]
    fn merge_profiles_local_wins_on_conflict() {
        let mut daemon = std::collections::HashMap::new();
        daemon.insert(
            "rust".into(),
            Profile {
                cpus: Some(4),
                memory: Some(8192),
                ..Profile::default()
            },
        );
        let mut local = std::collections::HashMap::new();
        local.insert(
            "rust".into(),
            Profile {
                cpus: Some(2),
                memory: Some(1024),
                ..Profile::default()
            },
        );
        let (merged, origins) = merge_profiles(daemon, &local);
        assert_eq!(merged["rust"].cpus, Some(2), "local cpus override daemon");
        assert_eq!(
            merged["rust"].memory,
            Some(1024),
            "local memory overrides daemon"
        );
        assert_eq!(
            origins["rust"],
            ProfileOrigin::Local,
            "local override of same-named daemon profile must be Local-origin"
        );
    }

    #[test]
    fn merge_profiles_daemon_only_profile_is_accessible() {
        let mut daemon = std::collections::HashMap::new();
        daemon.insert(
            "py".into(),
            Profile {
                cpus: Some(2),
                memory: Some(4096),
                ..Profile::default()
            },
        );
        let local: std::collections::HashMap<String, Profile> = Default::default();
        let (merged, origins) = merge_profiles(daemon, &local);
        assert!(
            merged.contains_key("py"),
            "daemon-only profile must be visible"
        );
        assert_eq!(merged["py"].cpus, Some(2));
        assert_eq!(
            origins["py"],
            ProfileOrigin::Daemon,
            "daemon-only profile must be Daemon-origin"
        );
    }

    #[test]
    fn merge_profiles_offline_falls_back_to_local() {
        // Empty daemon map (e.g. offline) merges cleanly; local profiles survive.
        let daemon: std::collections::HashMap<String, Profile> = Default::default();
        let mut local = std::collections::HashMap::new();
        local.insert(
            "dev".into(),
            Profile {
                cpus: Some(1),
                memory: Some(512),
                ..Profile::default()
            },
        );
        let (merged, origins) = merge_profiles(daemon, &local);
        assert!(
            merged.contains_key("dev"),
            "local profile must survive offline daemon"
        );
        assert_eq!(
            origins["dev"],
            ProfileOrigin::Local,
            "local-only profile must be Local-origin"
        );
    }

    // ── Issue 1: daemon profile rootfs path resolution ─────────────────

    #[test]
    fn daemon_profile_rootfs_not_resolved_against_client_data_dir() {
        // A bare rootfs name in a daemon profile (e.g. "alpine-x86_64.ext4") must
        // reach the daemon as-is. resolve_rootfs_arg would expand it to a
        // client-local absolute path the daemon cannot use if the client happens
        // to have a same-named file under its data_dir/images/.
        let mut profiles = std::collections::HashMap::new();
        profiles.insert(
            "py".into(),
            Profile {
                rootfs: Some(PathBuf::from("alpine-x86_64.ext4")),
                ..Profile::default()
            },
        );
        let mut origins = std::collections::HashMap::new();
        origins.insert("py".into(), ProfileOrigin::Daemon);

        let args = VmRequestArgs::default();
        let body = build_vm_request_body(
            "vm",
            args,
            Some("py"),
            &profiles,
            &origins,
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        assert_eq!(
            body["rootfs_path"],
            serde_json::json!("alpine-x86_64.ext4"),
            "daemon profile rootfs must stay opaque and not be resolved against client data_dir"
        );
    }

    #[test]
    fn local_override_of_daemon_profile_rootfs_is_resolved_client_side() {
        // Regression for the name-membership bug: a LOCAL profile that overrides
        // a same-named daemon profile must be treated as Local-origin. Its rootfs
        // must go through resolve_rootfs_arg, not pass through opaque.
        // We use an absolute path so resolve_rootfs_arg returns it unchanged
        // (no data_dir expansion needed) and we can assert it is present.
        let mut profiles = std::collections::HashMap::new();
        profiles.insert(
            "rust".into(),
            Profile {
                rootfs: Some(PathBuf::from("/local/override/rootfs.ext4")),
                cpus: Some(4),
                ..Profile::default()
            },
        );
        // Local wins: origin is Local even though "rust" was also a daemon name.
        let mut origins = std::collections::HashMap::new();
        origins.insert("rust".into(), ProfileOrigin::Local);

        let args = VmRequestArgs::default();
        let body = build_vm_request_body(
            "vm",
            args,
            Some("rust"),
            &profiles,
            &origins,
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        // The local-profile rootfs must appear in the body (resolved client-side).
        assert_eq!(
            body["rootfs_path"],
            serde_json::json!("/local/override/rootfs.ext4"),
            "local-origin profile rootfs must be resolved client-side, not passed through opaque"
        );
    }

    #[test]
    fn cli_explicit_rootfs_is_still_resolved_when_daemon_profile_is_active() {
        // When the user passes --rootfs explicitly on the CLI AND selects a daemon
        // profile, the explicitly-provided rootfs goes through resolve_rootfs_arg as
        // usual (it is a client-side path). Only rootfs values *filled by* a daemon
        // profile skip resolution.
        let mut profiles = std::collections::HashMap::new();
        profiles.insert(
            "py".into(),
            Profile {
                cpus: Some(2),
                ..Profile::default()
            },
        );
        let mut origins = std::collections::HashMap::new();
        origins.insert("py".into(), ProfileOrigin::Daemon);

        // Pass an explicit rootfs that doesn't exist; resolve_rootfs_arg returns it
        // unchanged when neither the path itself nor data_dir/images/<name> exists.
        let args = VmRequestArgs {
            rootfs: Some(PathBuf::from("/explicit/path/rootfs.ext4")),
            ..VmRequestArgs::default()
        };
        let body = build_vm_request_body(
            "vm",
            args,
            Some("py"),
            &profiles,
            &origins,
            &Config::default(),
            OutputFormat::Json,
        )
        .unwrap();
        // The CLI-explicit path should appear in the body (resolve returns it
        // unchanged since the file does not exist locally).
        assert_eq!(
            body["rootfs_path"],
            serde_json::json!("/explicit/path/rootfs.ext4"),
            "CLI-explicit rootfs must still be sent even when a daemon profile is selected"
        );
    }

    #[test]
    fn profile_to_daemon_and_back_roundtrip() {
        let p = Profile {
            cpus: Some(4),
            memory: Some(8192),
            rootfs: Some(PathBuf::from("rust")),
            env: vec!["RUST_LOG=debug".into()],
            ..Profile::default()
        };
        let d = profile_to_daemon(&p);
        assert_eq!(d.cpus, Some(4));
        assert_eq!(d.memory, Some(8192));
        assert_eq!(d.rootfs.as_deref(), Some("rust"));
        assert_eq!(d.env, vec!["RUST_LOG=debug"]);

        let p2 = daemon_to_profile(d);
        assert_eq!(p2.cpus, Some(4));
        assert_eq!(p2.memory, Some(8192));
        assert_eq!(p2.rootfs, Some(PathBuf::from("rust")));
    }

    // ── fetch_daemon_profiles error classification ────────────────────────

    /// Spin up a one-shot TCP server that returns a fixed HTTP response to the
    /// first connection, then return the base URL so callers can pass it to
    /// `fetch_daemon_profiles`.
    async fn profiles_server(status: &str, body: &str) -> String {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status.to_string();
        let body = body.to_string();
        let body_len = body.len();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req).await;
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n{body}"
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn fetch_daemon_profiles_surfaces_401_as_error() {
        let base_url = profiles_server("401 Unauthorized", "").await;
        let client = DaemonClient::new(base_url, None);
        let result = fetch_daemon_profiles(&client).await;
        assert!(
            result.is_err(),
            "401 from daemon profiles endpoint must surface as an error, not silent fallback"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("401") || msg.contains("rejected"),
            "error message should mention the rejection, got: {msg}"
        );
    }

    #[tokio::test]
    async fn fetch_daemon_profiles_surfaces_403_as_error() {
        let base_url = profiles_server("403 Forbidden", "").await;
        let client = DaemonClient::new(base_url, None);
        let result = fetch_daemon_profiles(&client).await;
        assert!(
            result.is_err(),
            "403 from daemon profiles endpoint must surface as an error, not silent fallback"
        );
    }

    #[tokio::test]
    async fn fetch_daemon_profiles_surfaces_500_as_error() {
        let base_url = profiles_server("500 Internal Server Error", "").await;
        let client = DaemonClient::new(base_url, None);
        let result = fetch_daemon_profiles(&client).await;
        assert!(
            result.is_err(),
            "5xx from daemon profiles endpoint must surface as an error, not silent fallback"
        );
    }

    #[tokio::test]
    async fn fetch_daemon_profiles_falls_back_silently_on_404() {
        let base_url = profiles_server("404 Not Found", "").await;
        let client = DaemonClient::new(base_url, None);
        let result = fetch_daemon_profiles(&client).await;
        assert!(
            result.is_ok(),
            "404 (old daemon without /v1/profiles) must fall back silently, not error"
        );
        assert!(
            result.unwrap().is_none(),
            "404 fallback must return None to distinguish from a reachable daemon with zero profiles"
        );
    }

    #[tokio::test]
    async fn fetch_daemon_profiles_falls_back_silently_on_connection_refused() {
        // Port 9 is the discard port; connections are refused on most systems.
        // The key property is that the address is not listening, so send() fails
        // at the connection layer rather than returning an HTTP response.
        let client = DaemonClient::with_timeout(
            "http://127.0.0.1:9",
            None,
            std::time::Duration::from_secs(2),
        )
        .unwrap();
        let result = fetch_daemon_profiles(&client).await;
        assert!(
            result.is_ok(),
            "connection-level failure must fall back silently, not error"
        );
        assert!(
            result.unwrap().is_none(),
            "connection-failure fallback must return None to distinguish from a reachable daemon with zero profiles"
        );
    }

    #[tokio::test]
    async fn fetch_daemon_profiles_returns_some_for_reachable_empty_daemon() {
        // A daemon that is reachable and returns 200 with an empty profiles map
        // must produce Ok(Some(empty map)), not Ok(None). This distinguishes
        // "daemon online, zero profiles" from "daemon offline / fell back".
        let base_url = profiles_server("200 OK", r#"{"profiles":{}}"#).await;
        let client = DaemonClient::new(base_url, None);
        let result = fetch_daemon_profiles(&client).await;
        assert!(result.is_ok(), "200 with empty profiles map must not error");
        let opt = result.unwrap();
        assert!(
            opt.is_some(),
            "reachable daemon returning empty profiles must yield Some(map), not None"
        );
        assert!(
            opt.unwrap().is_empty(),
            "the returned map should be empty when the daemon has no profiles"
        );
    }

    // ── command contract: profile list ───────────────────────────────────

    #[test]
    fn command_contract_profile_list_is_non_mutating() {
        let mutating = command_contract("profile list").unwrap().mutating();
        assert!(
            !mutating,
            "profile list is a read-only introspection command and must not be marked mutating"
        );
    }

    #[test]
    fn command_contract_profile_list_has_output_fields() {
        let fields = command_contract("profile list").unwrap().clispec_fields();
        assert!(
            fields.iter().any(|field| field.name == "status"),
            "profile list output must include 'status'"
        );
        assert!(
            fields.iter().any(|field| field.name == "action"),
            "profile list output must include 'action'"
        );
        assert!(
            fields.iter().any(|field| field.name == "profiles"),
            "profile list output must include 'profiles'"
        );
    }

    #[test]
    fn effective_state_dir_defaults_to_data_dir() {
        let mut cfg = Config {
            data_dir: PathBuf::from("/var/lib/husker"),
            state_dir: None,
            ..Config::default()
        };
        assert_eq!(cfg.effective_state_dir(), PathBuf::from("/var/lib/husker"));
        cfg.state_dir = Some(PathBuf::from("/var/lib/husker-state"));
        assert_eq!(
            cfg.effective_state_dir(),
            PathBuf::from("/var/lib/husker-state")
        );
    }

    #[test]
    fn second_daemon_lock_acquisition_fails() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("husker.lock");
        let _held = try_lock_exclusive(&lock).expect("first lock acquires");
        // A second exclusive non-blocking lock on the same path must fail.
        assert!(try_lock_exclusive(&lock).is_err());
    }

    #[test]
    fn mount_guard_logic() {
        assert!(storage_mount_satisfied(false, false)); // flag off -> always ok
        assert!(storage_mount_satisfied(true, true)); // mounted -> ok
        assert!(!storage_mount_satisfied(true, false)); // flag on, not mounted -> refuse
    }

    #[test]
    fn doctor_exit_code_from_report() {
        use husker_core::{CheckResult, CheckStatus, DiagnosticsReport};
        let ok = DiagnosticsReport {
            checks: vec![CheckResult {
                name: "x".into(),
                status: CheckStatus::Warn,
                message: "m".into(),
            }],
        };
        assert_eq!(doctor_exit_code(&ok), 0); // warnings do not fail
        let bad = DiagnosticsReport {
            checks: vec![CheckResult {
                name: "x".into(),
                status: CheckStatus::Fail,
                message: "m".into(),
            }],
        };
        assert_eq!(doctor_exit_code(&bad), exit_code::GENERAL);
    }

    #[test]
    fn setup_storage_in_schema_is_mutating() {
        let mutating = command_contract("setup storage").unwrap().mutating();
        assert!(
            mutating,
            "setup storage can write scripts with --out and cannot be auto-approved as read-only"
        );
    }
    #[test]
    fn job_output_budget_flags_parse_and_reject_unsafe_values() {
        let cli = Cli::try_parse_from([
            "husker",
            "job",
            "--max-output-archive-bytes",
            "12345",
            "--max-output-bytes",
            "67890",
            "--",
            "true",
        ])
        .unwrap();
        let Commands::Job {
            max_output_archive_bytes,
            max_output_bytes,
            ..
        } = cli.command
        else {
            panic!("expected job")
        };
        assert_eq!(max_output_archive_bytes, 12345);
        assert_eq!(max_output_bytes, 67890);
        for (flag, value) in [
            ("--max-output-archive-bytes", "0"),
            ("--max-output-bytes", "0"),
            ("--max-output-bytes", "18446744073709551615"),
        ] {
            assert!(Cli::try_parse_from(["husker", "job", flag, value, "--", "true"]).is_err());
        }
    }
}

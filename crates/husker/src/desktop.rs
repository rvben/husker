//! Virtual desktops over the VM, exec and file contracts.
//!
//! The guest helper `husker-desktop`, installed by `desktop prepare`, owns
//! everything that touches the screen. This module names the operations, maps
//! the helper's exit codes to CLI error kinds and fetches captures.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::cli::{DesktopAction, DesktopSettings, OutputFormat, screen_size};
use crate::cli_contract::CliErrorKind;
use crate::daemon_client::{ApiFailure, DaemonClient};
use crate::daemon_target::DaemonTarget;
use crate::dev::{ImageRecipe, create, display, exec_request, prepare_image, segment};
use crate::guest_file::{GuestFile, read_guest_file_limited};

const PROVISION: &str = include_str!("../../../guest/desktop/provision.sh");
const HELPER: &str = include_str!("../../../guest/desktop/husker-desktop");
/// Prove that the desktop starts, then drop the browser profile: it holds
/// identifiers that every VM created from the image would otherwise share.
const CHECK: &str = "set -eu; husker-desktop start; husker-desktop screenshot >/dev/null; pkill -u desktop; n=0; while pgrep -u desktop >/dev/null; do n=$((n+1)); test $n -lt 100; sleep .1; done; rm -rf /home/desktop/.mozilla /home/desktop/.config/mozilla /home/desktop/.cache /run/husker-desktop /tmp/.X0-lock /tmp/.X11-unix/X0 /var/lib/husker/sessions; sync";
/// Tells an image without the helper apart from a helper that failed.
const INVOKE: &str = "command -v husker-desktop >/dev/null || exit 127; exec husker-desktop \"$@\"";

/// Covers a first browser start, which is the slowest quick operation.
const TIMEOUT_SECS: u64 = 120;
const TYPE_TIMEOUT_SECS: u64 = 600;
/// More than an uncompressed capture of the largest screen, 4096x4096.
const MAX_CAPTURE_BYTES: u64 = 80 * 1024 * 1024;
/// The helper's own limit, checked here to refuse before sending. At its rate this finishes well inside `TYPE_TIMEOUT_SECS`.
const MAX_TYPED_CHARS: usize = 10_000;

#[derive(Default)]
struct Typed {
    text: Option<String>,
    secret: Option<String>,
}

/// Run one helper operation and return what it printed.
async fn invoke(daemon: &DaemonClient, vm: &str, args: &[&str]) -> Result<String> {
    invoke_typed(daemon, vm, args, Typed::default(), TIMEOUT_SECS).await
}

async fn invoke_typed(
    daemon: &DaemonClient,
    vm: &str,
    args: &[&str],
    typed: Typed,
    timeout: u64,
) -> Result<String> {
    segment(vm)?;
    let command = ["sh", "-c", INVOKE, "husker-desktop"]
        .iter()
        .chain(args)
        .map(ToString::to_string)
        .collect();
    let mut request = exec_request(command, None, timeout)?;
    let variable = || "HUSKER_DESKTOP_TEXT".to_string();
    request.env = typed.text.map(|v| (variable(), v)).into_iter().collect();
    request.secret_env = typed.secret.map(|v| (variable(), v)).into_iter().collect();
    let result = daemon.exec(vm, &request).await?;
    let (kind, hint) = match result.exit_code {
        0 => return Ok(result.stdout),
        2 => (CliErrorKind::InvalidUsage, None),
        3 => (
            CliErrorKind::Error,
            Some(format!("start it with `husker desktop start {vm}`")),
        ),
        4 => (CliErrorKind::Conflict, None),
        124 => (CliErrorKind::Timeout, None),
        127 => {
            return Err(ApiFailure::with_kind(
                CliErrorKind::NotFound,
                format!("VM '{vm}' has no desktop installed"),
                Some(
                    "create it with `husker desktop new` from an image made by `husker desktop prepare`"
                        .into(),
                ),
            )
            .into());
        }
        _ => (CliErrorKind::Error, None),
    };
    let reason = match result.stderr.trim() {
        "" => format!("exit code {}", result.exit_code),
        text => text.to_string(),
    };
    Err(ApiFailure::with_kind(
        kind,
        format!("desktop {} in VM '{vm}': {reason}", args[0]),
        hint,
    )
    .into())
}

/// A pair of non-negative integers as the helper prints it.
fn pair(line: Option<&str>) -> Result<(u32, u32)> {
    line.and_then(|line| line.split_once(' '))
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
        .context("the desktop helper returned an unreadable answer")
}

async fn status(daemon: &DaemonClient, vm: &str) -> Result<Value> {
    let answer = invoke(daemon, vm, &["status"]).await?;
    let mut lines = answer.lines();
    let mut result = json!({
        "status": "ok", "action": "desktop-status", "vm": vm, "running": false,
        "width": null, "height": null, "pointer_x": null, "pointer_y": null,
        "active_window": null,
    });
    if lines.next() == Some("running") {
        let (width, height) = pair(lines.next())?;
        let (x, y) = pair(lines.next())?;
        result["running"] = true.into();
        result["width"] = width.into();
        result["height"] = height.into();
        result["pointer_x"] = x.into();
        result["pointer_y"] = y.into();
        result["active_window"] = lines.next().into();
    }
    Ok(result)
}

async fn screenshot(
    daemon: &DaemonClient,
    vm: &str,
    path: &Path,
    settle: Option<u32>,
) -> Result<Value> {
    // The result reports the path, and JSON cannot carry any other.
    let Some(shown_path) = path.to_str() else {
        return Err(ApiFailure::with_kind(
            CliErrorKind::InvalidUsage,
            format!("the path {} is not valid UTF-8", path.display()),
            None,
        )
        .into());
    };
    let settle = settle.unwrap_or(0).to_string();
    let answer = invoke(daemon, vm, &["screenshot", &settle]).await?;
    let mut lines = answer.lines();
    let guest_path = lines
        .next()
        .context("the desktop helper named no capture")?;
    let (width, height) = pair(lines.next())?;
    let settled = match lines.next() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    };
    let png = match read_guest_file_limited(daemon, vm, guest_path, None, MAX_CAPTURE_BYTES).await?
    {
        GuestFile::Read(png) => png,
        GuestFile::Failed(failure) => return Err(failure.into()),
    };
    std::fs::write(path, &png).with_context(|| format!("writing {}", path.display()))?;
    Ok(json!({
        "status": "ok", "action": "desktop-screenshot", "vm": vm, "path": shown_path,
        "bytes": png.len(), "width": width, "height": height, "settled": settled,
    }))
}

async fn warm(
    daemon: &DaemonClient,
    name: String,
    settings: DesktopSettings,
    timeout_secs: u32,
) -> Result<Value> {
    segment(&name)?;
    segment(&settings.image)?;
    let schema = crate::pool_readiness_schema(daemon).await?;
    anyhow::ensure!(
        schema.pointer("/components/schemas/RestrictedCheckoutPoolRequest/properties/expected_template_vm_id").is_some(),
        "upgrade the daemon to support template checks before creating a desktop pool"
    );
    let request = husker_core::CreatePoolRequest {
        name,
        rootfs_path: Some(settings.image.into()),
        kernel_path: None,
        initrd_path: None,
        vcpu_count: Some(settings.cpus),
        mem_size_mib: Some(settings.memory),
        readiness: Some(husker_core::PoolReadiness {
            argv: vec!["husker-desktop".into(), "start".into(), settings.size],
            timeout_secs,
        }),
    };
    daemon
        .execute_json(daemon.post("/v1/pools").json(&request), "desktop pool")
        .await
}

async fn checkout(
    daemon: &DaemonClient,
    name: &str,
    pool: &str,
    net: Option<String>,
    ttl: Option<std::time::Duration>,
) -> Result<Value> {
    segment(name)?;
    segment(pool)?;
    let path = format!("/v1/pools/{pool}");
    let info: husker_api::PoolResponse = daemon
        .execute_json(daemon.get(&path), "desktop pool")
        .await?;
    // Generic pools created with the documented ready command omit the size.
    let desktop = info
        .readiness
        .is_some_and(|check| match check.argv.as_slice() {
            [cmd, action, rest @ ..] if cmd == "husker-desktop" && action == "start" => {
                rest.is_empty() || matches!(rest, [size] if screen_size(size).is_ok())
            }
            _ => false,
        });
    if !desktop {
        return Err(ApiFailure::with_kind(
            CliErrorKind::InvalidUsage,
            format!("pool '{pool}' does not start a desktop"),
            Some("create a browser pool with `husker desktop warm <pool>`".into()),
        )
        .into());
    }
    // Readiness runs on the template and again inside the fork. Never issue
    // a separate start by VM name or retry an unguarded checkout.
    let request = husker_api::RestrictedCheckoutPoolRequest {
        vm_name: Some(name.into()),
        expected_template_vm_id: Some(
            info.template_vm_id
                .parse()
                .context("invalid desktop template id")?,
        ),
        network: net,
        expires_after_secs: ttl.map(|duration| duration.as_secs()),
        ..Default::default()
    };
    let vm = daemon
        .execute_json(
            daemon
                .post(format!("{path}/checkout-restricted"))
                .json(&request),
            "desktop pool checkout",
        )
        .await?;
    crate::verify_requested_network(daemon, request.network.as_deref(), &vm, name).await?;
    if ttl.is_some()
        && vm["expires_at"]
            .as_str()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .is_none()
    {
        crate::reject_mismatched_vm(
            daemon,
            &vm,
            name,
            "the daemon returned no valid expires_at for a time-limited desktop",
        )
        .await?;
    }
    Ok(vm)
}

pub(crate) async fn desktop(
    target: &DaemonTarget,
    config_path: Option<&Path>,
    output: OutputFormat,
    action: DesktopAction,
) -> Result<()> {
    let daemon = target.daemon();
    let done = |action: &str, vm: &str, text: String| {
        crate::print_output(
            output,
            &json!({"status": "ok", "action": format!("desktop-{action}"), "vm": vm}),
            text,
        );
    };
    match action {
        DesktopAction::Prepare {
            image,
            base,
            cpus,
            memory,
            disk_size,
        } => {
            let helper = HashMap::from([("HUSKER_DESKTOP_HELPER".into(), HELPER.into())]);
            let (builder, result) = prepare_image(
                target,
                config_path,
                ImageRecipe {
                    kind: "desktop",
                    image,
                    base,
                    cpus,
                    memory,
                    disk_size,
                    steps: vec![(PROVISION, helper), (CHECK, HashMap::new())],
                },
            )
            .await?;
            display(output, "desktop prepare", &builder, "result", result);
        }
        DesktopAction::Warm {
            name,
            settings,
            ready_timeout,
        } => {
            let text =
                format!("Created desktop pool {name}. Run `husker desktop new <vm> --pool {name}`");
            let pool = warm(daemon, name, settings, ready_timeout).await?;
            crate::print_output(
                output,
                &json!({"status":"ok","action":"desktop-warm","pool":pool}),
                text,
            );
        }
        DesktopAction::New {
            name,
            pool,
            net,
            ttl,
            settings,
            disk_size,
        } => {
            let vm = if let Some(pool) = pool {
                checkout(daemon, &name, &pool, net, ttl).await?
            } else {
                let vm = create(
                    target,
                    config_path,
                    &name,
                    &settings.image,
                    settings.cpus,
                    settings.memory,
                    disk_size,
                )
                .await?;
                invoke(daemon, &name, &["start", &settings.size])
                    .await
                    .map_err(|error| {
                        let mut failure = ApiFailure::from_error(&error);
                        failure.add_hint(format!("VM '{name}' is retained for inspection"));
                        failure
                    })?;
                vm
            };
            display(output, "desktop new", &name, "result", vm);
        }
        DesktopAction::Start { name, size } => {
            let args: Vec<&str> = std::iter::once("start").chain(size.as_deref()).collect();
            invoke(daemon, &name, &args).await?;
            done("start", &name, format!("Desktop runs in {name}"));
        }
        DesktopAction::Status { name } => {
            let result = status(daemon, &name).await?;
            let text = if result["running"] == true {
                format!(
                    "running at {}x{}, pointer at {},{}, active window: {}",
                    result["width"],
                    result["height"],
                    result["pointer_x"],
                    result["pointer_y"],
                    result["active_window"].as_str().unwrap_or("none")
                )
            } else {
                "not running".into()
            };
            crate::print_output(output, &result, text);
        }
        DesktopAction::Open { name, url } => {
            invoke(daemon, &name, &["open", &url]).await?;
            done("open", &name, format!("Opened {url}"));
        }
        DesktopAction::Screenshot { name, path, settle } => {
            let result = screenshot(daemon, &name, &path, settle).await?;
            let note = if result["settled"] == false {
                "; the screen was still changing"
            } else {
                ""
            };
            let text = format!(
                "Saved {} ({}x{}){note}",
                path.display(),
                result["width"],
                result["height"]
            );
            crate::print_output(output, &result, text);
        }
        DesktopAction::Move { name, x, y } => {
            invoke(daemon, &name, &["move", &x.to_string(), &y.to_string()]).await?;
            done("move", &name, format!("Pointer at {x},{y}"));
        }
        DesktopAction::Click {
            name,
            x,
            y,
            button,
            count,
        } => {
            let (px, py, count) = (x.to_string(), y.to_string(), count.to_string());
            invoke(daemon, &name, &["click", &px, &py, &button, &count]).await?;
            done("click", &name, format!("Clicked {button} at {x},{y}"));
        }
        DesktopAction::Drag {
            name,
            from_x,
            from_y,
            to_x,
            to_y,
        } => {
            let points = [from_x, from_y, to_x, to_y].map(|v| v.to_string());
            let args: Vec<&str> = std::iter::once("drag")
                .chain(points.iter().map(String::as_str))
                .collect();
            invoke(daemon, &name, &args).await?;
            done(
                "drag",
                &name,
                format!("Dragged {from_x},{from_y} to {to_x},{to_y}"),
            );
        }
        DesktopAction::Scroll {
            name,
            x,
            y,
            direction,
            amount,
        } => {
            let (px, py, steps) = (x.to_string(), y.to_string(), amount.to_string());
            invoke(daemon, &name, &["scroll", &px, &py, &direction, &steps]).await?;
            done("scroll", &name, format!("Scrolled {direction} at {x},{y}"));
        }
        DesktopAction::Type { name, text, secret } => {
            if let Some(text) = &text {
                let length = text.chars().count();
                if length == 0 || length > MAX_TYPED_CHARS || text.contains('\0') {
                    return Err(ApiFailure::with_kind(
                        CliErrorKind::InvalidUsage,
                        format!("text must be 1 to {MAX_TYPED_CHARS} characters without NUL"),
                        None,
                    )
                    .into());
                }
            }
            let typed = Typed { text, secret };
            invoke_typed(daemon, &name, &["type"], typed, TYPE_TIMEOUT_SECS).await?;
            done("type", &name, "Typed".into());
        }
        DesktopAction::Key { name, keys } => {
            let args: Vec<&str> = std::iter::once("key")
                .chain(keys.iter().map(String::as_str))
                .collect();
            invoke(daemon, &name, &args).await?;
            done("key", &name, format!("Pressed {}", keys.join(" ")));
        }
    }
    Ok(())
}

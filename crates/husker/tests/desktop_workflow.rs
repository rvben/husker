//! `husker desktop` against a stub daemon that answers as the guest helper would.
//! The no-linux-net contract build skips local Firecracker installation checks.
#![cfg(not(feature = "linux-net"))]

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode},
    response::IntoResponse,
};
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

const GUEST_PNG: &str = "/run/husker-desktop/shot.abc123.png";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\xff\xfe binary";

struct Stub {
    requests: Mutex<Vec<(String, String, Value)>>,
    exec: Value,
}

async fn handle(State(stub): State<Arc<Stub>>, request: Request<Body>) -> axum::response::Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let bytes = to_bytes(request.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    stub.requests
        .lock()
        .unwrap()
        .push((method.clone(), path.clone(), body));
    let (status, value) = if path.starts_with("/v1/images/") {
        (
            StatusCode::NOT_FOUND,
            json!({"kind":"image_not_found", "message":"missing"}),
        )
    } else if path == "/v1/profiles" {
        (StatusCode::OK, json!({"profiles":{}}))
    } else if path.ends_with("/exec") {
        (StatusCode::OK, stub.exec.clone())
    } else if path.ends_with("/files/read") {
        (
            StatusCode::OK,
            json!({
                "data": husker_agent_proto::base64_encode(PNG),
                "size": PNG.len(), "total_size": PNG.len(), "mode": 0o600,
            }),
        )
    } else if method == "DELETE" {
        return StatusCode::NO_CONTENT.into_response();
    } else {
        (StatusCode::OK, json!({"name":"test", "state":"running"}))
    };
    (status, axum::Json(value)).into_response()
}

struct Fixture {
    stub: Arc<Stub>,
    url: String,
    server: tokio::task::JoinHandle<()>,
    temp: tempfile::TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}
impl Fixture {
    async fn new(exit_code: i32, stdout: &str, stderr: &str) -> Self {
        let stub = Arc::new(Stub {
            requests: Mutex::default(),
            exec: json!({"exit_code":exit_code, "stdout":stdout, "stderr":stderr}),
        });
        let app = Router::new().fallback(handle).with_state(stub.clone());
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("config.toml"), "").unwrap();
        Self {
            stub,
            url,
            server,
            temp,
        }
    }
    async fn run<A: AsRef<OsStr>>(&self, args: &[A]) -> std::process::Output {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_husker"))
            .args(["--api-url", &self.url, "--output", "json", "--config"])
            .arg(self.temp.path().join("config.toml"))
            .args(args)
            .env_remove("HUSKER_CONTEXT")
            .env(
                "HUSKER_CONTEXTS_FILE",
                self.temp.path().join("contexts.toml"),
            )
            .env("HUSKER_DATA_DIR", self.temp.path().join("data"))
            .output()
            .await
            .unwrap()
    }
    /// Run a command that must succeed and return its JSON result.
    async fn ok(&self, args: &[&str]) -> Value {
        let output = self.run(args).await;
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    /// Run a command that must fail and return its error envelope.
    async fn error<A: AsRef<OsStr> + Debug>(&self, args: &[A]) -> Value {
        let output = self.run(args).await;
        assert!(!output.status.success(), "{args:?} succeeded");
        assert!(output.stdout.is_empty(), "{args:?} wrote a result");
        let stderr = String::from_utf8(output.stderr).unwrap();
        let envelope: Value = serde_json::from_str(stderr.lines().last().unwrap()).unwrap();
        envelope["error"].clone()
    }
    fn requests(&self) -> Vec<(String, String, Value)> {
        self.stub.requests.lock().unwrap().clone()
    }
    /// The bodies of all exec requests, in order.
    fn execs(&self) -> Vec<Value> {
        self.requests()
            .into_iter()
            .filter(|(_, path, _)| path.ends_with("/exec"))
            .map(|(_, _, body)| body)
            .collect()
    }
}

/// What the helper receives as its own arguments: everything after
/// `sh -c <script> <name>`.
fn helper_args(exec: &Value) -> Vec<&str> {
    assert_eq!(exec["command"], "sh");
    let args: Vec<&str> = exec["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|arg| arg.as_str().unwrap())
        .collect();
    assert_eq!((args[0], args[2]), ("-c", "husker-desktop"));
    args[3..].to_vec()
}

#[tokio::test]
async fn input_commands_reach_the_helper_as_separate_arguments() {
    let hostile = "https://example.com/$(id);`id`' \"";
    let cases: &[(&[&str], &[&str])] = &[
        (&["start", "vm"], &["start"]),
        (
            &["start", "vm", "--size", "1024x768"],
            &["start", "1024x768"],
        ),
        (&["open", "vm", hostile], &["open", hostile]),
        (&["move", "vm", "10", "20"], &["move", "10", "20"]),
        (
            &["click", "vm", "10", "20"],
            &["click", "10", "20", "left", "1"],
        ),
        (
            &[
                "click", "vm", "10", "20", "--button", "right", "--count", "2",
            ],
            &["click", "10", "20", "right", "2"],
        ),
        (
            &["drag", "vm", "1", "2", "3", "4"],
            &["drag", "1", "2", "3", "4"],
        ),
        (
            &["scroll", "vm", "5", "6", "down"],
            &["scroll", "5", "6", "down", "3"],
        ),
        (
            &["key", "vm", "ctrl+l", "Return"],
            &["key", "ctrl+l", "Return"],
        ),
    ];
    for (command, expected) in cases {
        let f = Fixture::new(0, "", "").await;
        let args: Vec<&str> = std::iter::once("desktop")
            .chain(command.iter().copied())
            .collect();
        let result = f.ok(&args).await;
        assert_eq!(result["action"], format!("desktop-{}", command[0]));
        assert_eq!(result["vm"], "vm");
        let execs = f.execs();
        assert_eq!(execs.len(), 1, "{command:?}");
        assert_eq!(helper_args(&execs[0]), *expected);
    }
}

#[tokio::test]
async fn typed_text_travels_in_the_environment_only() {
    let f = Fixture::new(0, "", "").await;
    let text = "-- $HOME; $(id)\nh\u{e9}llo";
    f.ok(&["desktop", "type", "vm", "--", text]).await;
    let exec = &f.execs()[0];
    assert_eq!(helper_args(exec), ["type"]);
    assert_eq!(exec["env"], json!({"HUSKER_DESKTOP_TEXT": text}));
    assert_eq!(exec["secret_env"], json!({}));
}

#[tokio::test]
async fn a_typed_secret_is_sent_by_reference() {
    let f = Fixture::new(0, "", "").await;
    f.ok(&["desktop", "type", "vm", "--secret", "site-login"])
        .await;
    let exec = &f.execs()[0];
    assert_eq!(exec["env"], json!({}));
    assert_eq!(
        exec["secret_env"],
        json!({"HUSKER_DESKTOP_TEXT": "site-login"})
    );
}

#[tokio::test]
async fn unusable_input_is_refused_before_reaching_the_guest() {
    let long = "x".repeat(10_001);
    let cases: &[&[&str]] = &[
        &["type", "vm"],
        &["type", "vm", ""],
        &["type", "vm", &long],
        &["type", "vm", "text", "--secret", "name"],
        &["key", "vm"],
        &["click", "vm", "-1", "5"],
        &["click", "vm", "1", "5", "--count", "4"],
        &["scroll", "vm", "1", "5", "sideways"],
        &["start", "vm", "--size", "1280"],
        &["start", "vm", "--size", "100x100"],
        &["new", "vm", "--size", "9999x9999"],
        &["screenshot", "vm", "out.png", "--settle", "0"],
    ];
    let f = Fixture::new(0, "", "").await;
    for case in cases {
        let args: Vec<&str> = std::iter::once("desktop")
            .chain(case.iter().copied())
            .collect();
        assert_eq!(f.error(&args).await["kind"], "invalid_usage", "{case:?}");
    }
    assert!(f.execs().is_empty());
    assert!(!f.requests().iter().any(|(_, path, _)| path == "/v1/vms"));
}

#[tokio::test]
async fn screenshot_saves_the_exact_guest_bytes() {
    for (flag, state, settled) in [
        (None, "-", Value::Null),
        (Some("5"), "true", json!(true)),
        (Some("5"), "false", json!(false)),
    ] {
        let f = Fixture::new(0, &format!("{GUEST_PNG}\n1280 800\n{state}\n"), "").await;
        let file = f.temp.path().join("screen.png");
        std::fs::write(&file, "older and longer than the new image, to be replaced").unwrap();
        let mut args = vec!["desktop", "screenshot", "vm", file.to_str().unwrap()];
        if let Some(seconds) = flag {
            args.extend(["--settle", seconds]);
        }
        let result = f.ok(&args).await;
        assert_eq!(std::fs::read(&file).unwrap(), PNG);
        assert_eq!(result["bytes"], PNG.len());
        assert_eq!(result["width"], 1280);
        assert_eq!(result["height"], 800);
        assert_eq!(result["settled"], settled);
        assert_eq!(
            helper_args(&f.execs()[0]),
            ["screenshot", flag.unwrap_or("0")]
        );
        let requests = f.requests();
        let (_, _, read) = requests
            .iter()
            .find(|(_, path, _)| path.ends_with("/files/read"))
            .unwrap();
        assert_eq!(read["path"], GUEST_PNG);
    }
}

/// The result is JSON and has to name the file it wrote.
#[cfg(unix)]
#[tokio::test]
async fn screenshot_refuses_a_path_the_result_cannot_name() {
    use std::os::unix::ffi::OsStrExt;
    let f = Fixture::new(0, &format!("{GUEST_PNG}\n1280 800\n-\n"), "").await;
    let mut path = f.temp.path().as_os_str().to_owned();
    path.push(OsStr::from_bytes(b"/scr\xff.png"));
    let args = ["desktop", "screenshot", "vm"].map(OsStr::new);
    let error = f.error(&[&args[..], &[&path]].concat()).await;
    assert_eq!(error["kind"], "invalid_usage");
    assert!(f.execs().is_empty());
}

#[tokio::test]
async fn status_reports_unknown_values_as_null() {
    let f = Fixture::new(0, "running\n1280 800\n0 7\nA title: with punctuation\n", "").await;
    let result = f.ok(&["desktop", "status", "vm"]).await;
    assert_eq!(result["running"], true);
    assert_eq!(result["pointer_x"], 0);
    assert_eq!(result["pointer_y"], 7);
    assert_eq!(result["active_window"], "A title: with punctuation");

    let f = Fixture::new(0, "running\n1280 800\n0 7\n", "").await;
    let result = f.ok(&["desktop", "status", "vm"]).await;
    assert_eq!(result["active_window"], Value::Null);

    let f = Fixture::new(0, "stopped\n", "").await;
    let result = f.ok(&["desktop", "status", "vm"]).await;
    assert_eq!(result["running"], false);
    assert_eq!(result["width"], Value::Null);
    assert_eq!(result["pointer_x"], Value::Null);
}

#[tokio::test]
async fn helper_failures_become_typed_errors() {
    for (code, kind, hint) in [
        (1, "error", None),
        (2, "invalid_usage", None),
        (3, "error", Some("husker desktop start vm")),
        (4, "conflict", None),
        (124, "timeout", None),
        (127, "not_found", Some("husker desktop prepare")),
    ] {
        let f = Fixture::new(code, "", "the reason\n").await;
        let error = f.error(&["desktop", "click", "vm", "1", "1"]).await;
        assert_eq!(error["kind"], kind, "exit code {code}");
        if code != 127 {
            let message = error["message"].as_str().unwrap();
            assert!(message.ends_with("the reason"), "{message}");
        }
        match hint {
            Some(text) => assert!(error["hint"].as_str().unwrap().contains(text)),
            None => assert_eq!(error.get("hint").unwrap_or(&Value::Null), &Value::Null),
        }
    }
}

#[tokio::test]
async fn new_starts_the_desktop_and_keeps_a_vm_that_fails_to() {
    let f = Fixture::new(0, "", "").await;
    f.ok(&["desktop", "new", "web", "--size", "1024x768"]).await;
    let requests = f.requests();
    let create = requests
        .iter()
        .find(|(_, path, _)| path == "/v1/vms")
        .unwrap();
    assert_eq!(create.2["rootfs_path"], "husker-desktop");
    assert_eq!(create.2["mem_size_mib"], 2048);
    assert_eq!(helper_args(&f.execs()[0]), ["start", "1024x768"]);

    let f = Fixture::new(1, "", "no display").await;
    let error = f.error(&["desktop", "new", "web"]).await;
    assert!(error["message"].as_str().unwrap().contains("no display"));
    assert!(error["hint"].as_str().unwrap().contains("retained"));
    assert!(!f.requests().iter().any(|(method, _, _)| method == "DELETE"));
}

#[tokio::test]
async fn prepare_refuses_an_image_name_the_daemon_would_refuse_at_the_end() {
    let f = Fixture::new(0, "", "").await;
    let long = "i".repeat(65);
    f.error(&["desktop", "prepare", "--image", &long]).await;
    assert!(f.requests().iter().all(|(method, _, _)| method == "GET"));
    f.ok(&["desktop", "prepare", "--image", &long[..64]]).await;
}

#[tokio::test]
async fn prepare_installs_the_helper_then_commits_a_stopped_builder() {
    let f = Fixture::new(0, "", "").await;
    f.ok(&["desktop", "prepare", "--image", "desk-v1"]).await;
    let execs = f.execs();
    assert_eq!(
        execs[0]["env"]["HUSKER_DESKTOP_HELPER"],
        include_str!("../../../guest/desktop/husker-desktop")
    );
    let requests = f.requests();
    let position = |suffix: &str| {
        requests
            .iter()
            .position(|(_, path, _)| path.ends_with(suffix))
            .unwrap()
    };
    let last_exec = requests
        .iter()
        .rposition(|(_, path, _)| path.ends_with("/exec"))
        .unwrap();
    assert!(last_exec < position("/stop"));
    assert!(position("/stop") < position("/commit-image"));
    assert_eq!(
        requests[position("/commit-image")].2,
        json!({"name":"desk-v1"})
    );
    let create = &requests[position("/v1/vms")].2;
    assert_eq!(create["rootfs_path"], "debian:13");
    let builder = create["name"].as_str().unwrap();
    assert!(builder.starts_with("desktop-builder-"));
    assert_eq!(
        requests.last().map(|(m, p, _)| (m.as_str(), p.clone())),
        Some(("DELETE", format!("/v1/vms/{builder}")))
    );
}

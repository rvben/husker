//! `fork --net none` and `pool checkout --net none` against stub daemons. An
//! older daemon ignores the unknown `network` field and would hand the guest a
//! NAT interface, so a restricted request goes to a `-restricted` route that
//! such a daemon does not have: it answers "no such route" before creating
//! anything.

use std::sync::{Arc, Mutex};

use axum::{
    Router,
    extract::State,
    http::StatusCode,
    routing::{delete, post},
};
use serde_json::{Value, json};

/// `(name, id query)` of every DELETE the daemon received.
type Deletes = Arc<Mutex<Vec<(String, Option<String>)>>>;

const VM_ID: &str = "6f1c2a52-7d6f-4a41-9a54-0d0f5a0f0a11";

/// What a daemon does with a request for a route it does not serve.
#[derive(Clone, Copy)]
enum Unrouted {
    /// A current daemon's `route_not_found` envelope.
    Envelope,
    /// A proxy or an old daemon: 404 with an empty body.
    Empty,
    /// 405 `method_not_allowed`.
    MethodNotAllowed,
}

#[derive(Clone)]
struct Stub {
    /// Whether the daemon has the `-restricted` routes. An old daemon has only
    /// the plain ones, which accept `network` and ignore it.
    has_restricted_routes: bool,
    /// Whether the daemon applies the requested network on the routes it has.
    applies_network: bool,
    /// Whether the returned record carries the VM id.
    record_has_id: bool,
    /// Whether the daemon has the guarded `generation` delete route.
    has_generation_route: bool,
    /// The status the DELETE answers with.
    delete_status: StatusCode,
    unrouted: Unrouted,
    /// Whether the restricted fork route answers "source VM not found".
    source_missing: bool,
    posts: Arc<Mutex<Vec<(String, Value)>>>,
    /// `(name, id)` of every guarded DELETE.
    deletes: Deletes,
}

struct Fixture {
    url: String,
    server: tokio::task::JoinHandle<()>,
    temp: tempfile::TempDir,
    posts: Arc<Mutex<Vec<(String, Value)>>>,
    deletes: Deletes,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn record(
    State(stub): State<Stub>,
    uri: axum::http::Uri,
    axum::Json(body): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    let isolated = stub.applies_network && body["network"] == "none";
    stub.posts
        .lock()
        .unwrap()
        .push((uri.path().to_owned(), body));
    let mut record = if isolated {
        json!({ "name": "b", "network": "none", "guest_ip": null })
    } else {
        json!({ "name": "b", "network": "nat", "guest_ip": "10.0.0.2" })
    };
    if stub.record_has_id {
        record["id"] = json!(VM_ID);
    }
    (StatusCode::OK, axum::Json(record))
}

async fn destroy(
    State(stub): State<Stub>,
    axum::extract::Path((name, id)): axum::extract::Path<(String, String)>,
) -> (StatusCode, axum::Json<Value>) {
    stub.deletes.lock().unwrap().push((name, Some(id)));
    let body = if stub.delete_status == StatusCode::NOT_FOUND {
        json!({"kind": "vm_not_found", "message": "VM not found"})
    } else {
        json!({})
    };
    (stub.delete_status, axum::Json(body))
}

async fn unrouted(State(stub): State<Stub>) -> (StatusCode, String) {
    match stub.unrouted {
        Unrouted::Envelope => (
            StatusCode::NOT_FOUND,
            r#"{"kind":"route_not_found","message":"no such route"}"#.to_owned(),
        ),
        Unrouted::Empty => (StatusCode::NOT_FOUND, String::new()),
        Unrouted::MethodNotAllowed => (
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"kind":"method_not_allowed","message":"no such method"}"#.to_owned(),
        ),
    }
}

/// A restricted route that exists and answers about the request itself.
async fn missing_source() -> (StatusCode, String) {
    (
        StatusCode::NOT_FOUND,
        r#"{"kind":"vm_not_found","message":"VM 'a' not found"}"#.to_owned(),
    )
}

impl Fixture {
    fn current() -> Stub {
        Stub {
            has_restricted_routes: true,
            applies_network: true,
            record_has_id: true,
            has_generation_route: true,
            delete_status: StatusCode::NO_CONTENT,
            unrouted: Unrouted::Envelope,
            source_missing: false,
            posts: Arc::default(),
            deletes: Arc::default(),
        }
    }

    async fn new() -> Self {
        Self::with_stub(Self::current()).await
    }

    async fn with_stub(stub: Stub) -> Self {
        let posts = Arc::clone(&stub.posts);
        let deletes = Arc::clone(&stub.deletes);
        let mut app = Router::new()
            .route("/v1/vms/{source}/fork", post(record))
            .route("/v1/pools/{pool}/checkout", post(record));
        if stub.has_generation_route {
            app = app.route("/v1/vms/{name}/generation/{id}", delete(destroy));
        }
        if stub.has_restricted_routes {
            app = app.route("/v1/pools/{pool}/checkout-restricted", post(record));
            app = if stub.source_missing {
                app.route("/v1/vms/{source}/fork-restricted", post(missing_source))
            } else {
                app.route("/v1/vms/{source}/fork-restricted", post(record))
            };
        }
        let app = app.fallback(unrouted).with_state(stub);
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
            url,
            server,
            temp,
            posts,
            deletes,
        }
    }

    /// Run `husker <args>` against this stub and return (exit success, output).
    async fn run(&self, args: &[&str]) -> (bool, String) {
        let (code, text) = self.run_url(&self.url, args).await;
        (code == Some(0), text)
    }

    /// Run `husker <args>` against `url`, returning the exit code and output.
    async fn run_url(&self, url: &str, args: &[&str]) -> (Option<i32>, String) {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker"))
            .args(["--api-url", url, "--output", "json", "--config"])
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
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output.status.code(), text)
    }

    fn deletes(&self) -> Vec<(String, Option<String>)> {
        self.deletes.lock().unwrap().clone()
    }

    fn posts(&self) -> Vec<(String, Value)> {
        self.posts.lock().unwrap().clone()
    }
}

const FORK_NONE: &[&str] = &["fork", "a", "b", "--net", "none"];
const CHECKOUT_NONE: &[&str] = &["pool", "checkout", "p", "--net", "none"];

#[tokio::test]
async fn net_none_is_sent_to_the_restricted_route_only() {
    for (args, route) in [
        (FORK_NONE, "/v1/vms/a/fork-restricted"),
        (CHECKOUT_NONE, "/v1/pools/p/checkout-restricted"),
    ] {
        let fixture = Fixture::new().await;
        let (ok, text) = fixture.run(args).await;
        assert!(ok, "{args:?} must reach a capable daemon: {text}");
        let posts = fixture.posts();
        assert_eq!(posts.len(), 1, "{args:?}: {posts:?}");
        assert_eq!(posts[0].0, route, "{args:?}");
        assert_eq!(posts[0].1["network"], "none", "{args:?}: {posts:?}");
    }
}

#[tokio::test]
async fn a_daemon_without_the_restricted_routes_is_refused_before_anything_is_created() {
    for unrouted in [
        Unrouted::Envelope,
        Unrouted::Empty,
        Unrouted::MethodNotAllowed,
    ] {
        for args in [FORK_NONE, CHECKOUT_NONE] {
            let fixture = Fixture::with_stub(Stub {
                has_restricted_routes: false,
                applies_network: false,
                unrouted,
                ..Fixture::current()
            })
            .await;
            let (ok, text) = fixture.run(args).await;
            assert!(!ok, "{args:?} must be refused by an old daemon: {text}");
            assert!(text.contains("too old"), "{args:?}: {text}");
            assert!(text.contains("nothing was created"), "{args:?}: {text}");
            assert!(
                fixture.posts().is_empty(),
                "{args:?}: the plain route, which ignores the field, must never be used: {:?}",
                fixture.posts()
            );
            assert!(fixture.deletes().is_empty(), "{args:?}");
        }
    }
}

#[tokio::test]
async fn a_restricted_route_that_answers_not_found_for_the_source_is_not_called_too_old() {
    // Control for the test above: a 404 that carries the daemon's own
    // envelope about the request is not a missing route.
    let fixture = Fixture::with_stub(Stub {
        source_missing: true,
        ..Fixture::current()
    })
    .await;
    let (ok, text) = fixture.run(FORK_NONE).await;
    assert!(!ok, "{text}");
    assert!(!text.contains("too old"), "{text}");
    assert!(text.contains("VM 'a' not found"), "{text}");
}

#[tokio::test]
async fn the_default_network_still_uses_the_plain_route_on_an_older_daemon() {
    for (args, route) in [
        (&["fork", "a", "b"][..], "/v1/vms/a/fork"),
        (&["pool", "checkout", "p"][..], "/v1/pools/p/checkout"),
    ] {
        let fixture = Fixture::with_stub(Stub {
            has_restricted_routes: false,
            applies_network: false,
            ..Fixture::current()
        })
        .await;
        let (ok, text) = fixture.run(args).await;
        assert!(ok, "{args:?} must not need the restricted route: {text}");
        let posts = fixture.posts();
        assert_eq!(posts.len(), 1, "{args:?}");
        assert_eq!(posts[0].0, route, "{args:?}");
    }
}

#[tokio::test]
async fn a_nat_record_for_a_net_none_request_destroys_exactly_that_vm_and_fails() {
    // Defence behind the route: the daemon accepted the restricted request and
    // still answered with a NAT record.
    for args in [FORK_NONE, CHECKOUT_NONE] {
        let fixture = Fixture::with_stub(Stub {
            applies_network: false,
            ..Fixture::current()
        })
        .await;
        let (ok, text) = fixture.run(args).await;
        assert!(!ok, "{args:?} must fail on a NAT record: {text}");
        assert!(
            text.contains("requested network 'none'"),
            "{args:?}: {text}"
        );
        assert!(text.contains("destroyed"), "{args:?}: {text}");
        assert_eq!(
            fixture.deletes(),
            vec![("b".to_owned(), Some(VM_ID.to_owned()))],
            "{args:?}: the delete must name the returned id"
        );
    }
}

#[tokio::test]
async fn a_cleanup_that_finds_another_generation_reports_it_gone() {
    // The daemon answers 404 when the name now belongs to a different id.
    let fixture = Fixture::with_stub(Stub {
        applies_network: false,
        delete_status: StatusCode::NOT_FOUND,
        ..Fixture::current()
    })
    .await;
    let (ok, text) = fixture.run(FORK_NONE).await;
    assert!(!ok, "{text}");
    assert!(text.contains("no longer exists"), "{text}");
    assert!(!text.contains("destroy it manually"), "{text}");
}

#[tokio::test]
async fn a_daemon_without_the_guarded_delete_is_never_reported_gone() {
    // An old daemon 404s the unknown route; that must not read as "the VM is
    // already gone", and nothing may fall back to an unguarded delete.
    let fixture = Fixture::with_stub(Stub {
        applies_network: false,
        has_generation_route: false,
        ..Fixture::current()
    })
    .await;
    let (ok, text) = fixture.run(FORK_NONE).await;
    assert!(!ok, "{text}");
    assert!(!text.contains("no longer exists"), "{text}");
    assert!(text.contains("destroy it manually"), "{text}");
    assert!(fixture.deletes().is_empty(), "{:?}", fixture.deletes());
}

#[tokio::test]
async fn a_record_without_an_id_is_never_deleted_by_name() {
    let fixture = Fixture::with_stub(Stub {
        applies_network: false,
        record_has_id: false,
        ..Fixture::current()
    })
    .await;
    let (ok, text) = fixture.run(FORK_NONE).await;
    assert!(!ok, "{text}");
    assert!(text.contains("destroy it manually"), "{text}");
    assert!(fixture.deletes().is_empty(), "{:?}", fixture.deletes());
}

#[tokio::test]
async fn an_isolated_record_is_not_destroyed() {
    for args in [FORK_NONE, CHECKOUT_NONE] {
        let fixture = Fixture::new().await;
        let (ok, text) = fixture.run(args).await;
        assert!(ok, "{args:?}: {text}");
        assert!(fixture.deletes().is_empty(), "{args:?}");
    }
}

#[tokio::test]
async fn net_none_against_an_unreachable_daemon_exits_5_as_daemon_unreachable() {
    // Bind then drop a listener to get a port nothing answers on.
    let port = {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("http://127.0.0.1:{port}");
    let fixture = Fixture::new().await;
    for args in [FORK_NONE, CHECKOUT_NONE] {
        let (code, text) = fixture.run_url(&url, args).await;
        assert_eq!(code, Some(5), "{args:?}: {text}");
        assert!(text.contains("daemon_unreachable"), "{args:?}: {text}");
    }
    // Control: the plain checkout takes the same exit path.
    let (code, text) = fixture.run_url(&url, &["pool", "checkout", "p"]).await;
    assert_eq!(code, Some(5), "{text}");
}

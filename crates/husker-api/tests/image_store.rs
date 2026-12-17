//! HTTP contract tests for the worker boot-bundle image store endpoints.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use tower::ServiceExt;

use tempfile::TempDir;

use husker_api::router;
use husker_core::HuskerCore;
use husker_core::{
    BootFile, BootManifest, ImageStoreConfig, KeyAlgorithm, TrustKeyConfig, TrustPolicyConfig,
};
use husker_state::StateStore;
use husker_storage::StorageConfig;
use husker_vmm::firecracker::FirecrackerBackend;

const EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

fn sha256_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[derive(Default)]
struct RegistryState {
    manifests: Mutex<HashMap<String, Vec<u8>>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

impl RegistryState {
    fn add_bundle(&self, manifest_digest: &str, oci_manifest: &[u8], layer: &[u8]) {
        self.manifests
            .lock()
            .unwrap()
            .insert(manifest_digest.to_string(), oci_manifest.to_vec());
        self.blobs
            .lock()
            .unwrap()
            .insert(sha256_digest(layer), layer.to_vec());
    }
}

async fn registry_handler(State(state): State<Arc<RegistryState>>, uri: Uri) -> Response {
    let path = uri.path();
    if let Some(rest) = path.strip_prefix("/v2/") {
        if let Some((_, reference)) = rest.rsplit_once("/manifests/") {
            if let Some(bytes) = state.manifests.lock().unwrap().get(reference).cloned() {
                return (StatusCode::OK, bytes).into_response();
            }
            return StatusCode::NOT_FOUND.into_response();
        }
        if let Some((_, digest)) = rest.rsplit_once("/blobs/") {
            if let Some(bytes) = state.blobs.lock().unwrap().get(digest).cloned() {
                return (StatusCode::OK, bytes).into_response();
            }
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn spawn_registry(state: Arc<RegistryState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .fallback(axum::routing::any(registry_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("127.0.0.1:{}", addr.port()), handle)
}

fn build_bundle() -> (Vec<u8>, Vec<u8>, String) {
    use tar::Builder;
    let rootfs = b"rootfs-bytes";
    let kernel = b"kernel-bytes";
    let manifest = BootManifest {
        schema: 1,
        os: "linux".into(),
        architecture: if cfg!(target_arch = "aarch64") {
            "arm64".into()
        } else {
            "x64".into()
        },
        rootfs: BootFile {
            path: "disk/rootfs.ext4".into(),
            digest: sha256_digest(rootfs),
            size_bytes: rootfs.len() as u64,
        },
        kernel: BootFile {
            path: "boot/vmlinux".into(),
            digest: sha256_digest(kernel),
            size_bytes: kernel.len() as u64,
        },
        initrd: None,
        marker: "agent-box-v1".into(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let mut layer = Vec::new();
    {
        let mut builder = Builder::new(&mut layer);
        for (path, bytes) in [
            ("manifest.json", manifest_bytes.as_slice()),
            ("disk/rootfs.ext4", rootfs.as_slice()),
            ("boot/vmlinux", kernel.as_slice()),
        ] {
            let mut header = tar::Header::new_ustar();
            header.set_path(path).unwrap();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, bytes).unwrap();
        }
        builder.finish().unwrap();
    }
    let oci_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.husker.boot-bundle.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": EMPTY_CONFIG_DIGEST,
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.husker.boot-bundle.v1.tar",
            "digest": sha256_digest(&layer),
            "size": layer.len()
        }]
    }))
    .unwrap();
    let digest = sha256_digest(&oci_manifest);
    (oci_manifest, layer, digest)
}

fn base_config() -> ImageStoreConfig {
    ImageStoreConfig {
        reserve_bytes: 0,
        max_download_bytes: 1024 * 1024,
        max_extracted_bytes: 1024 * 1024,
        allow_public_pulls: true,
        allow_loopback_pulls: true,
        ..ImageStoreConfig::default()
    }
}

fn test_core(dir: &Path, config: ImageStoreConfig) -> Arc<HuskerCore<FirecrackerBackend>> {
    let state = StateStore::open_memory().unwrap();
    let storage = StorageConfig {
        data_dir: dir.to_path_buf(),
        state_dir: dir.to_path_buf(),
    };
    let vmm = FirecrackerBackend::new(
        Path::new("/nonexistent"),
        Path::new("/tmp"),
        Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
    );
    #[cfg(feature = "linux-net")]
    {
        let ip = husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24);
        Arc::new(
            HuskerCore::new(
                vmm,
                state,
                ip,
                storage,
                "husker0".into(),
                Vec::new(),
                dir.join("run"),
            )
            .with_image_store_config(config),
        )
    }
    #[cfg(not(feature = "linux-net"))]
    {
        Arc::new(
            HuskerCore::new(vmm, state, storage, dir.join("run")).with_image_store_config(config),
        )
    }
}

async fn response_json(response: Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn request_json(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder().method(method).uri(path);
    let body = match body {
        Some(body) => {
            request = request.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&body).unwrap())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (status, response_json(response).await)
}

async fn wait_present(app: &Router, digest: &str) -> serde_json::Value {
    for _ in 0..500 {
        let (status, body) = request_json(app, "GET", &format!("/v1/images/{digest}"), None).await;
        if status == StatusCode::OK && body["state"] == "present" {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("image did not become present");
}

#[tokio::test]
async fn health_and_policy_listing_advertise_image_contract() {
    let dir = TempDir::new().unwrap();
    let mut config = base_config();
    config.trust_policies.insert(
        "production".into(),
        TrustPolicyConfig {
            keys: vec![TrustKeyConfig {
                subject: "release-bot".into(),
                issuer: "local-ci".into(),
                algorithm: KeyAlgorithm::Ed25519,
                public_key: "11".repeat(32),
            }],
        },
    );
    config.trust_policies.insert(
        "staging".into(),
        TrustPolicyConfig {
            keys: vec![TrustKeyConfig {
                subject: "staging-bot".into(),
                issuer: "local-ci".into(),
                algorithm: KeyAlgorithm::Ed25519,
                public_key: "22".repeat(32),
            }],
        },
    );
    let app = router(test_core(dir.path(), config));
    let (status, health) = request_json(&app, "GET", "/v1/health", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["capabilities"]["images"], 1);
    let (status, policies) = request_json(&app, "GET", "/v1/image-policies", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        policies["policies"],
        serde_json::json!(["production", "staging"])
    );
    assert!(policies.get("keys").is_none());
    assert!(policies["policies"][0].get("public_key").is_none());
}

#[tokio::test]
async fn ensure_poll_list_and_prune_use_contract_shapes() {
    let (oci_manifest, layer, digest) = build_bundle();
    let state = Arc::new(RegistryState::default());
    state.add_bundle(&digest, &oci_manifest, &layer);
    let (host, server) = spawn_registry(state).await;
    let dir = TempDir::new().unwrap();
    let app = router(test_core(dir.path(), base_config()));
    let reference = format!("oci://{host}/fleet/agent-box@{digest}");

    let (status, body) = request_json(
        &app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({"reference": "not-pinned", "retry": false})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_reference");
    assert_eq!(body["error"]["retryable"], false);
    assert!(body.get("state").is_none());
    assert!(body.get("image").is_none());

    let (status, body) = request_json(
        &app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({"reference": reference, "trust_policy": "missing"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "trust_policy_unavailable");
    assert_eq!(body["error"]["retryable"], false);

    let (status, body) = request_json(
        &app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({"reference": reference, "retry": false})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["state"], "pulling");
    assert_eq!(body["image"]["digest"], digest);

    let record = wait_present(&app, &digest).await;
    assert_eq!(record["digest"], digest);
    assert_eq!(record["state"], "present");
    assert_eq!(record["in_use"], 0);
    assert_eq!(record["reference"], reference);
    assert!(
        record["rootfs_path"]
            .as_str()
            .unwrap()
            .ends_with("disk/rootfs.ext4")
    );
    assert!(
        record["kernel_path"]
            .as_str()
            .unwrap()
            .ends_with("boot/vmlinux")
    );

    let (status, body) = request_json(
        &app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({"reference": reference, "retry": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "present");
    assert_eq!(body["image"]["digest"], digest);

    let (status, page) = request_json(&app, "GET", "/v1/images?limit=1000", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 1);
    assert_eq!(page["next_cursor"], serde_json::Value::Null);
    assert_eq!(page["images"][0]["digest"], digest);

    let (status, plan) = request_json(
        &app,
        "POST",
        "/v1/images/prune",
        Some(serde_json::json!({"keep": [], "min_age_secs": 0, "dry_run": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(plan["dry_run"], true);
    assert_eq!(plan["removed"][0]["digest"], digest);
    assert_eq!(plan["freed_bytes"], plan["removed"][0]["size_bytes"]);
    assert_eq!(plan["skipped_in_use"], serde_json::json!([]));

    let (status, live) = request_json(
        &app,
        "POST",
        "/v1/images/prune",
        Some(serde_json::json!({"keep": [], "min_age_secs": 0, "dry_run": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["removed"][0]["digest"], digest);
    let (status, missing) = request_json(&app, "GET", &format!("/v1/images/{digest}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing["error"]["code"], "image_not_present");

    // Default dry_run is true when the field is omitted.
    let (status, defaulted) = request_json(
        &app,
        "POST",
        "/v1/images/prune",
        Some(serde_json::json!({"keep": []})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(defaulted["dry_run"], true);
    server.abort();
}

#[tokio::test]
async fn store_full_and_trust_denied_return_application_envelopes() {
    let (oci_manifest, layer, digest) = build_bundle();
    let state = Arc::new(RegistryState::default());
    state.add_bundle(&digest, &oci_manifest, &layer);
    let (host, server) = spawn_registry(state).await;
    let reference = format!("oci://{host}/fleet/agent-box@{digest}");

    let full_dir = TempDir::new().unwrap();
    let mut full_config = base_config();
    full_config.reserve_bytes = u64::MAX;
    let full_app = router(test_core(full_dir.path(), full_config));
    let (status, body) = request_json(
        &full_app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({"reference": reference})),
    )
    .await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(body["error"]["code"], "store_full");
    assert_eq!(body["error"]["retryable"], true);
    assert_eq!(body["state"], "failed");
    assert_eq!(body["image"]["state"], "failed");

    let policy_dir = TempDir::new().unwrap();
    let mut policy_config = base_config();
    policy_config.trust_policies.insert(
        "production".into(),
        TrustPolicyConfig {
            keys: vec![TrustKeyConfig {
                subject: "release-bot".into(),
                issuer: "local-ci".into(),
                algorithm: KeyAlgorithm::Ed25519,
                public_key: "11".repeat(32),
            }],
        },
    );
    let policy_app = router(test_core(policy_dir.path(), policy_config));
    let (status, body) = request_json(
        &policy_app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({
            "reference": reference,
            "trust_policy": "production"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["state"], "pulling");
    let record = {
        let mut last = serde_json::Value::Null;
        for _ in 0..500 {
            let (_, body) =
                request_json(&policy_app, "GET", &format!("/v1/images/{digest}"), None).await;
            if body["state"] == "present"
                && body["policy_checks"]["production"]["state"] == "failed"
            {
                last = body;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        last
    };
    assert_eq!(record["state"], "present");
    assert_eq!(record["policy_checks"]["production"]["state"], "failed");
    assert_eq!(
        record["policy_checks"]["production"]["code"],
        "trust_denied"
    );
    let (status, body) = request_json(
        &policy_app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({
            "reference": reference,
            "trust_policy": "production"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "trust_denied");
    assert_eq!(body["error"]["retryable"], false);
    assert_eq!(body["state"], "present");
    assert_eq!(body["image"]["state"], "present");
    assert_eq!(
        body["image"]["policy_checks"]["production"]["state"],
        "failed"
    );
    server.abort();
}

#[tokio::test]
async fn create_image_errors_use_application_envelope() {
    let (oci_manifest, layer, digest) = build_bundle();
    let state = Arc::new(RegistryState::default());
    state.add_bundle(&digest, &oci_manifest, &layer);
    let (host, server) = spawn_registry(state).await;
    let reference = format!("oci://{host}/fleet/agent-box@{digest}");
    let dir = TempDir::new().unwrap();
    let mut config = base_config();
    config.trust_policies.insert(
        "production".into(),
        TrustPolicyConfig {
            keys: vec![TrustKeyConfig {
                subject: "release-bot".into(),
                issuer: "local-ci".into(),
                algorithm: KeyAlgorithm::Ed25519,
                public_key: "11".repeat(32),
            }],
        },
    );
    let app = router(test_core(dir.path(), config));

    let missing = format!("sha256:{}", "55".repeat(32));
    let (status, body) = request_json(
        &app,
        "POST",
        "/v1/vms",
        Some(serde_json::json!({
            "name": "missing-image",
            "image_digest": missing,
            "network": "none"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        serde_json::json!({"error": {"code": "image_not_present", "retryable": false}})
    );

    let _ = request_json(
        &app,
        "POST",
        "/v1/images/ensure",
        Some(serde_json::json!({"reference": reference})),
    )
    .await;
    wait_present(&app, &digest).await;
    let (status, body) = request_json(
        &app,
        "POST",
        "/v1/vms",
        Some(serde_json::json!({
            "name": "unverified-image",
            "image_digest": digest,
            "trust_policy": "production",
            "network": "none"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body,
        serde_json::json!({"error": {"code": "image_policy_unverified", "retryable": false}})
    );
    server.abort();
}

#[tokio::test]
async fn retry_rate_limit_returns_bare_429_envelope() {
    let (oci_manifest, _layer, digest) = build_bundle();
    let state = Arc::new(RegistryState::default());
    // Manifest exists but the layer blob is missing, so each pull fails fast.
    state
        .manifests
        .lock()
        .unwrap()
        .insert(digest.clone(), oci_manifest);
    let (host, server) = spawn_registry(state).await;
    let mut config = base_config();
    config.retry_rate_limit_per_minute = 1;
    let dir = TempDir::new().unwrap();
    let app = router(test_core(dir.path(), config));
    let reference = format!("oci://{host}/fleet/agent-box@{digest}");
    let ensure = |retry: bool| serde_json::json!({"reference": reference, "retry": retry});

    let (status, _) = request_json(&app, "POST", "/v1/images/ensure", Some(ensure(false))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    for _ in 0..500 {
        let (_, body) = request_json(&app, "GET", &format!("/v1/images/{digest}"), None).await;
        if body["state"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (status, _) = request_json(&app, "POST", "/v1/images/ensure", Some(ensure(true))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    for _ in 0..500 {
        let (_, body) = request_json(&app, "GET", &format!("/v1/images/{digest}"), None).await;
        if body["state"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (status, body) = request_json(&app, "POST", "/v1/images/ensure", Some(ensure(true))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body,
        serde_json::json!({"error": {"code": "retry_rate_limited", "retryable": true}})
    );
    server.abort();
}

#[tokio::test]
async fn malformed_image_request_bodies_use_image_error_envelope() {
    let dir = TempDir::new().unwrap();
    let app = router(test_core(dir.path(), base_config()));
    for (path, body, content_type) in [
        ("/v1/images/ensure", "{}", Some("application/json")),
        ("/v1/images/ensure", "not-json", Some("application/json")),
        ("/v1/images/ensure", "{}", Some("text/plain")),
        ("/v1/images/prune", "not-json", Some("application/json")),
        (
            "/v1/images/prune",
            "{\"keep\": 1}",
            Some("application/json"),
        ),
    ] {
        let mut request = Request::builder().method("POST").uri(path);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert!(!response.status().is_success(), "{path} {body}");
        let payload = response_json(response).await;
        assert_eq!(payload["error"]["code"], "invalid_request", "{path} {body}");
        assert_eq!(payload["error"]["retryable"], false);
        assert!(payload.get("kind").is_none());
        assert!(payload.get("state").is_none());
    }
}

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tempfile::TempDir;
use tokio::sync::Notify;

use super::bundle::sha256_digest;
use super::bundle::test_support::{build_bundle, sample_manifest};
use super::config::{ImageStoreConfig, KeyAlgorithm, TrustKeyConfig, TrustPolicyConfig};
use super::{ImageContentState, ImageEnsureOutcome, ImageErrorCode, StoredImageRecord};
use crate::{CoreError, CreateVmRequest, HuskerCore};
use husker_state::StateStore;
use husker_storage::StorageConfig;
use husker_vmm::firecracker::FirecrackerBackend;
use husker_vmm::{CreatedVm, VmInfo, VmState, VmmBackend, VmmError};
use uuid::Uuid;

const EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

#[derive(Default)]
struct RegistryState {
    manifests: Mutex<HashMap<String, Vec<u8>>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    require_auth: bool,
    basic_only: bool,
    basic: Option<(String, String)>,
    fail_blob: Mutex<bool>,
    fail_signature_manifest: Mutex<bool>,
    fail_signature_auth: Mutex<bool>,
    blob_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    token: String,
    token_path: String,
    layer_requests: AtomicUsize,
}

impl RegistryState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            manifests: Mutex::new(HashMap::new()),
            blobs: Mutex::new(HashMap::new()),
            require_auth: false,
            basic_only: false,
            basic: None,
            fail_blob: Mutex::new(false),
            fail_signature_manifest: Mutex::new(false),
            fail_signature_auth: Mutex::new(false),
            blob_gate: Mutex::new(None),
            token: "test-token".into(),
            token_path: "/token".into(),
            layer_requests: AtomicUsize::new(0),
        })
    }

    fn add_manifest(&self, reference: &str, bytes: &[u8]) {
        self.manifests
            .lock()
            .unwrap()
            .insert(reference.to_string(), bytes.to_vec());
    }

    fn add_blob(&self, digest: &str, bytes: &[u8]) {
        self.blobs
            .lock()
            .unwrap()
            .insert(digest.to_string(), bytes.to_vec());
    }

    fn add_bundle(&self, reference_manifest_digest: &str, oci_manifest: &[u8], layer: &[u8]) {
        let layer_digest = sha256_digest(layer);
        self.add_manifest(reference_manifest_digest, oci_manifest);
        self.add_blob(&layer_digest, layer);
    }

    fn add_cosign_signature(&self, manifest_digest: &str, payload: &[u8], signature: &str) {
        let payload_digest = sha256_digest(payload);
        self.add_blob(&payload_digest, payload);
        let signature_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.empty.v1+json",
                "digest": EMPTY_CONFIG_DIGEST,
                "size": 2
            },
            "layers": [{
                "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
                "digest": payload_digest,
                "size": payload.len(),
                "annotations": {
                    "dev.cosignproject.cosign/signature": signature
                }
            }]
        }))
        .unwrap();
        let hex = manifest_digest.strip_prefix("sha256:").unwrap();
        self.add_manifest(&format!("sha256-{hex}.sig"), &signature_manifest);
    }
}

async fn registry_handler(
    State(state): State<Arc<RegistryState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    if path == state.token_path {
        if state.require_auth && state.basic.is_none() {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if let Some((user, pass)) = &state.basic {
            let expected = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
            );
            if headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                != Some(expected.as_str())
            {
                return StatusCode::UNAUTHORIZED.into_response();
            }
        }
        return (
            StatusCode::OK,
            serde_json::to_vec(&serde_json::json!({"token": state.token})).unwrap(),
        )
            .into_response();
    }
    let host = headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("127.0.0.1");
    let auth_header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    if state.basic_only && path.starts_with("/v2/") {
        let expected = state
            .basic
            .as_ref()
            .map(|(user, pass)| {
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
                )
            })
            .unwrap_or_default();
        if auth_header.as_deref() != Some(expected.as_str()) {
            return (
                StatusCode::UNAUTHORIZED,
                [("www-authenticate", "Basic realm=\"test\"")],
            )
                .into_response();
        }
    } else if state.require_auth {
        let expected = format!("Bearer {}", state.token);
        if auth_header.as_deref() != Some(expected.as_str()) {
            let realm = format!("http://{host}{}", state.token_path);
            let challenge = format!(
                "Bearer realm=\"{realm}\",service=\"{host}\",scope=\"repository:fleet/agent-box:pull\""
            );
            return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)]).into_response();
        }
    }
    if let Some(rest) = path.strip_prefix("/v2/") {
        if let Some((_, reference)) = rest.rsplit_once("/manifests/") {
            if reference.ends_with(".sig") && *state.fail_signature_auth.lock().unwrap() {
                return StatusCode::FORBIDDEN.into_response();
            }
            if reference.ends_with(".sig") && *state.fail_signature_manifest.lock().unwrap() {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            if let Some(bytes) = state.manifests.lock().unwrap().get(reference).cloned() {
                return (
                    StatusCode::OK,
                    [("content-type", "application/vnd.oci.image.manifest.v1+json")],
                    bytes,
                )
                    .into_response();
            }
            return StatusCode::NOT_FOUND.into_response();
        }
        if let Some((_, digest)) = rest.rsplit_once("/blobs/") {
            state.layer_requests.fetch_add(1, Ordering::SeqCst);
            let gate = state.blob_gate.lock().unwrap().clone();
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
            if *state.fail_blob.lock().unwrap() {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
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

fn build_oci_manifest(layer: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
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
            "digest": sha256_digest(layer),
            "size": layer.len()
        }]
    }))
    .unwrap()
}

struct BundleFixture {
    manifest_digest: String,
    layer: Vec<u8>,
    oci_manifest: Vec<u8>,
    rootfs: Vec<u8>,
    kernel: Vec<u8>,
}

fn make_bundle(rootfs: &[u8], kernel: &[u8]) -> BundleFixture {
    let manifest = sample_manifest(rootfs, kernel);
    let layer = build_bundle(
        &[("disk/rootfs.ext4", rootfs), ("boot/vmlinux", kernel)],
        &manifest,
        &[],
    );
    let oci_manifest = build_oci_manifest(&layer);
    let manifest_digest = sha256_digest(&oci_manifest);
    BundleFixture {
        manifest_digest,
        layer,
        oci_manifest,
        rootfs: rootfs.to_vec(),
        kernel: kernel.to_vec(),
    }
}

fn reference(registry: &str, digest: &str) -> String {
    format!("oci://{registry}/fleet/agent-box@{digest}")
}

fn new_signing_key() -> (Vec<u8>, Ed25519KeyPair) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    (keypair.public_key().as_ref().to_vec(), keypair)
}

fn sign_manifest(keypair: &Ed25519KeyPair, digest: &str) -> (Vec<u8>, String) {
    let payload = serde_json::to_vec(&serde_json::json!({
        "critical": {
            "type": "cosign container image signature",
            "image": { "docker-manifest-digest": digest }
        },
        "optional": null
    }))
    .unwrap();
    let signature =
        base64::engine::general_purpose::STANDARD.encode(keypair.sign(&payload).as_ref());
    (payload, signature)
}

fn policy_config(public_key: &[u8], subject: &str) -> ImageStoreConfig {
    let mut config = base_config();
    config.trust_policies.insert(
        "production".into(),
        TrustPolicyConfig {
            keys: vec![TrustKeyConfig {
                subject: subject.into(),
                issuer: "local-ci".into(),
                algorithm: KeyAlgorithm::Ed25519,
                public_key: hex::encode(public_key),
            }],
        },
    );
    config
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
    make_core_with_state(state, storage, dir, config)
}

fn make_core_with_state(
    state: StateStore,
    storage: StorageConfig,
    dir: &Path,
    config: ImageStoreConfig,
) -> Arc<HuskerCore<FirecrackerBackend>> {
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
                vec!["8.8.8.8".into()],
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

async fn wait_record<B: VmmBackend, F>(
    core: &Arc<HuskerCore<B>>,
    digest: &str,
    predicate: F,
) -> StoredImageRecord
where
    F: Fn(&StoredImageRecord) -> bool,
{
    for _ in 0..500 {
        if let Some(record) = core.get_stored_image(digest)
            && predicate(&record)
        {
            return record;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out waiting for image record: {:?}",
        core.get_stored_image(digest)
    );
}

#[tokio::test]
async fn ensure_pulls_once_and_reports_present_record() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);

    let outcome = core.ensure_image(&reference, None, false).await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "pulling"),
        "{outcome:?}"
    );
    let record = wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    assert_eq!(record.error, None);
    assert_eq!(record.in_use, 0);
    assert_eq!(
        record.size_bytes,
        (fixture.rootfs.len() + fixture.kernel.len()) as u64
    );
    assert!(record.policy_checks.is_empty());
    let rootfs_path = PathBuf::from(record.rootfs_path.as_ref().unwrap());
    assert_eq!(std::fs::read(&rootfs_path).unwrap(), fixture.rootfs);
    assert_eq!(
        record.rootfs_digest.as_deref(),
        Some(sha256_digest(&fixture.rootfs).as_str())
    );
    assert!(
        record
            .inner_manifest_digest
            .as_deref()
            .is_some_and(|d| d.starts_with("sha256:"))
    );

    let before = std::fs::metadata(&rootfs_path).unwrap().modified().unwrap();
    let outcome = core.ensure_image(&reference, None, false).await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Ready(_)),
        "{outcome:?}"
    );
    let after = std::fs::metadata(&rootfs_path).unwrap().modified().unwrap();
    assert_eq!(before, after);

    server.abort();
}

#[tokio::test]
async fn policy_verification_succeeds_and_denial_keeps_content_present() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, keypair) = new_signing_key();
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), policy_config(&public_key, "release-bot"));
    let reference = reference(&host, &fixture.manifest_digest);

    let _ = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    let record = wait_record(&core, &fixture.manifest_digest, |r| {
        r.state == "present"
            && r.policy_checks
                .get("production")
                .is_some_and(|check| check.state == "failed")
    })
    .await;
    let check = record.policy_checks.get("production").unwrap();
    assert_eq!(check.code.as_deref(), Some("trust_denied"));
    let expected_fingerprint = policy_config(&public_key, "release-bot")
        .trust_policies
        .get("production")
        .unwrap()
        .fingerprint("production");
    assert_eq!(
        check.policy_fingerprint.as_deref(),
        Some(expected_fingerprint.as_str())
    );
    assert!(
        record
            .rootfs_path
            .as_deref()
            .is_some_and(|path| Path::new(path).is_file())
    );
    assert!(matches!(
        core.ensure_image(&reference, Some("production"), false)
            .await,
        ImageEnsureOutcome::TrustDenied { .. }
    ));

    let (payload, signature) = sign_manifest(&keypair, &fixture.manifest_digest);
    registry_state.add_cosign_signature(&fixture.manifest_digest, &payload, &signature);
    let outcome = core
        .ensure_image(&reference, Some("production"), true)
        .await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "verifying"),
        "{outcome:?}"
    );
    let record = wait_record(&core, &fixture.manifest_digest, |r| {
        r.policy_checks
            .get("production")
            .is_some_and(|check| check.state == "verified")
    })
    .await;
    let check = record.policy_checks.get("production").unwrap();
    assert_eq!(check.subject.as_deref(), Some("release-bot"));
    assert_eq!(check.issuer.as_deref(), Some("local-ci"));
    assert!(check.verified_at.is_some());
    assert!(matches!(
        core.ensure_image(&reference, Some("production"), false)
            .await,
        ImageEnsureOutcome::Ready(_)
    ));

    server.abort();
}

#[tokio::test]
async fn changed_policy_fingerprint_invalidates_create_until_reverified() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, keypair) = new_signing_key();
    let (payload, signature) = sign_manifest(&keypair, &fixture.manifest_digest);
    registry_state.add_cosign_signature(&fixture.manifest_digest, &payload, &signature);
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let reference = reference(&host, &fixture.manifest_digest);
    let state = StateStore::open_memory().unwrap();
    let storage = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        state_dir: dir.path().to_path_buf(),
    };
    let core = make_core_with_state(
        state,
        storage.clone(),
        dir.path(),
        policy_config(&public_key, "release-bot"),
    );
    let _ = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    wait_record(&core, &fixture.manifest_digest, |r| {
        r.policy_checks
            .get("production")
            .is_some_and(|check| check.state == "verified")
    })
    .await;
    let reservation = core
        .image_store
        .reserve_for_create(&fixture.manifest_digest, Some("production"))
        .await
        .unwrap();
    assert!(reservation.paths().rootfs_path.is_file());
    drop(reservation);
    drop(core);

    let state2 = StateStore::open_memory().unwrap();
    let core = make_core_with_state(
        state2,
        storage,
        dir.path(),
        policy_config(&public_key, "release-bot-v2"),
    );
    let stale = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(
        stale.policy_checks["production"].state, "pending",
        "stale verified checks must not be advertised as verified"
    );
    assert!(
        stale.policy_checks["production"]
            .policy_fingerprint
            .as_deref()
            .is_some_and(|fp| fp
                == policy_config(&public_key, "release-bot-v2")
                    .trust_policies
                    .get("production")
                    .unwrap()
                    .fingerprint("production"))
    );
    let err = core
        .image_store
        .reserve_for_create(&fixture.manifest_digest, Some("production"))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, ImageErrorCode::ImagePolicyUnverified);
    let outcome = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "verifying"),
        "{outcome:?}"
    );
    let record = wait_record(&core, &fixture.manifest_digest, |r| {
        r.policy_checks.get("production").is_some_and(|check| {
            check.state == "verified" && check.subject.as_deref() == Some("release-bot-v2")
        })
    })
    .await;
    assert!(
        record.policy_checks["production"]
            .policy_fingerprint
            .is_some()
    );
    let reservation = core
        .image_store
        .reserve_for_create(&fixture.manifest_digest, Some("production"))
        .await
        .unwrap();
    assert!(reservation.paths().kernel_path.is_file());
    drop(reservation);
    server.abort();
}

#[tokio::test]
async fn failures_map_to_contract_codes_and_retry_is_rate_limited() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let mut config = base_config();
    config.retry_rate_limit_per_minute = 1;
    let core = test_core(dir.path(), config);

    assert!(matches!(
        core.ensure_image("not-a-reference", None, false).await,
        ImageEnsureOutcome::Rejected { failure }
            if failure.code == ImageErrorCode::InvalidReference && !failure.retryable
    ));
    let transient_reference = reference(&host, &fixture.manifest_digest);
    assert!(matches!(
        core.ensure_image(&transient_reference, Some("missing"), false)
            .await,
        ImageEnsureOutcome::Rejected { failure }
            if failure.code == ImageErrorCode::TrustPolicyUnavailable && !failure.retryable
    ));

    // A manifest served under a digest its bytes do not hash to fails closed.
    let bad_manifest_digest = format!("sha256:{}", "11".repeat(32));
    registry_state.add_manifest(&bad_manifest_digest, &fixture.oci_manifest);
    let bad_reference = reference(&host, &bad_manifest_digest);
    let _ = core.ensure_image(&bad_reference, None, false).await;
    let record = wait_record(&core, &bad_manifest_digest, |r| r.state == "failed").await;
    assert_eq!(record.error.as_ref().unwrap().code, "digest_mismatch");
    assert!(!record.error.as_ref().unwrap().retryable);
    assert!(record.rootfs_path.is_none());
    assert!(matches!(
        core.ensure_image(&bad_reference, None, false).await,
        ImageEnsureOutcome::Failed { failure, .. }
            if failure.code == ImageErrorCode::DigestMismatch && !failure.retryable
    ));

    // Transient blob failures are retryable; the retry limiter allows one
    // fresh retry per minute and refuses the next without changing state.
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    *registry_state.fail_blob.lock().unwrap() = true;
    let _ = core.ensure_image(&transient_reference, None, false).await;
    let failed = wait_record(&core, &fixture.manifest_digest, |r| r.state == "failed").await;
    assert_eq!(failed.error.as_ref().unwrap().code, "pull_failed");
    assert!(failed.error.as_ref().unwrap().retryable);
    let first_retry = core.ensure_image(&transient_reference, None, true).await;
    assert!(
        matches!(first_retry, ImageEnsureOutcome::Pending { ref state, .. } if state == "pulling"),
        "{first_retry:?}"
    );
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "failed").await;
    let limited = core.ensure_image(&transient_reference, None, true).await;
    assert!(
        matches!(limited, ImageEnsureOutcome::Rejected { failure }
            if failure.code == ImageErrorCode::RetryRateLimited && failure.retryable),
        "{limited:?}"
    );
    let unchanged = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(unchanged.state, "failed");
    assert_eq!(unchanged.error.as_ref().unwrap().code, "pull_failed");

    // Store-full refusal leaves a failed record with retryable store_full.
    let mut full_config = base_config();
    full_config.reserve_bytes = u64::MAX;
    let full_dir = TempDir::new().unwrap();
    let full_core = test_core(full_dir.path(), full_config);
    let outcome = full_core
        .ensure_image(&transient_reference, None, false)
        .await;
    assert!(matches!(
        outcome,
        ImageEnsureOutcome::Failed { failure, record }
            if failure.code == ImageErrorCode::StoreFull
                && failure.retryable
                && record.state == "failed"
    ));

    server.abort();
}

#[tokio::test]
async fn retry_after_transient_failure_recovers() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    *registry_state.fail_blob.lock().unwrap() = true;
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "failed").await;
    *registry_state.fail_blob.lock().unwrap() = false;
    let outcome = core.ensure_image(&reference, None, true).await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "pulling"),
        "{outcome:?}"
    );
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    server.abort();
}

#[tokio::test]
async fn list_paginates_in_digest_order_and_reports_total() {
    let registry_state = RegistryState::new();
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let mut fixtures = Vec::new();
    for i in 0..3 {
        let fixture = make_bundle(
            format!("rootfs-{i}").as_bytes(),
            format!("kernel-{i}").as_bytes(),
        );
        registry_state.add_bundle(
            &fixture.manifest_digest,
            &fixture.oci_manifest,
            &fixture.layer,
        );
        let reference = reference(&host, &fixture.manifest_digest);
        let _ = core.ensure_image(&reference, None, false).await;
        fixtures.push(fixture.manifest_digest);
    }
    for digest in &fixtures {
        wait_record(&core, digest, |r| r.state == "present").await;
    }
    fixtures.sort();
    let page1 = core.list_stored_images(None, 2);
    assert_eq!(page1.total, 3);
    assert_eq!(
        page1
            .images
            .iter()
            .map(|r| r.digest.as_str())
            .collect::<Vec<_>>(),
        vec![fixtures[0].as_str(), fixtures[1].as_str()]
    );
    assert_eq!(page1.next_cursor.as_deref(), Some(fixtures[1].as_str()));
    let page2 = core.list_stored_images(page1.next_cursor.as_deref(), 2);
    assert_eq!(page2.total, 3);
    assert_eq!(page2.images.len(), 1);
    assert_eq!(page2.images[0].digest, fixtures[2]);
    assert_eq!(page2.next_cursor, None);
    server.abort();
}

#[tokio::test]
async fn prune_skips_in_use_and_aged_and_removes_others() {
    let registry_state = RegistryState::new();
    let fixture_a = make_bundle(b"rootfs-a", b"kernel-a");
    let fixture_b = make_bundle(b"rootfs-b", b"kernel-b");
    registry_state.add_bundle(
        &fixture_a.manifest_digest,
        &fixture_a.oci_manifest,
        &fixture_a.layer,
    );
    registry_state.add_bundle(
        &fixture_b.manifest_digest,
        &fixture_b.oci_manifest,
        &fixture_b.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    for fixture in [&fixture_a, &fixture_b] {
        let reference = reference(&host, &fixture.manifest_digest);
        let _ = core.ensure_image(&reference, None, false).await;
        wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    }
    let reservation = core
        .image_store
        .reserve_for_create(&fixture_a.manifest_digest, None)
        .await
        .unwrap();
    let rootfs_a = reservation.paths().rootfs_path.clone();
    assert_eq!(
        core.get_stored_image(&fixture_a.manifest_digest)
            .unwrap()
            .in_use,
        1
    );

    let young = core.prune_stored_images(&[], 3600, true).await;
    assert!(young.removed.is_empty());

    let plan = core.prune_stored_images(&[], 0, true).await;
    assert!(plan.dry_run);
    assert_eq!(
        plan.removed
            .iter()
            .map(|r| r.digest.as_str())
            .collect::<Vec<_>>(),
        vec![fixture_b.manifest_digest.as_str()]
    );
    assert_eq!(plan.skipped_in_use, vec![fixture_a.manifest_digest.clone()]);
    assert!(
        core.get_stored_image(&fixture_b.manifest_digest)
            .unwrap()
            .rootfs_path
            .is_some()
    );
    assert!(rootfs_a.is_file());

    let result = core.prune_stored_images(&[], 0, false).await;
    assert!(!result.dry_run);
    assert_eq!(result.removed.len(), 1);
    assert_eq!(result.removed[0].size_bytes, plan.freed_bytes);
    assert_eq!(result.freed_bytes, plan.freed_bytes);
    assert_eq!(
        result.skipped_in_use,
        vec![fixture_a.manifest_digest.clone()]
    );
    assert!(core.get_stored_image(&fixture_b.manifest_digest).is_none());
    assert!(core.get_stored_image(&fixture_a.manifest_digest).is_some());
    drop(reservation);
    assert_eq!(
        core.get_stored_image(&fixture_a.manifest_digest)
            .unwrap()
            .in_use,
        0
    );
    let kept = core
        .prune_stored_images(std::slice::from_ref(&fixture_a.manifest_digest), 0, false)
        .await;
    assert!(kept.removed.is_empty());
    assert!(core.get_stored_image(&fixture_a.manifest_digest).is_some());
    server.abort();
}

#[tokio::test]
async fn restart_preserves_present_records_and_removes_partial_staging() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let reference = reference(&host, &fixture.manifest_digest);
    {
        let core = test_core(dir.path(), base_config());
        let _ = core.ensure_image(&reference, None, false).await;
        wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    }
    std::fs::create_dir_all(dir.path().join("images/store/partial/stale")).unwrap();
    let unready = dir
        .path()
        .join("images/store")
        .join(format!("sha256-{}", "99".repeat(32)));
    std::fs::create_dir_all(&unready).unwrap();
    std::fs::write(unready.join("record.json"), b"{}").unwrap();
    let core = test_core(dir.path(), base_config());
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(record.state, "present");
    assert!(!dir.path().join("images/store/partial/stale").exists());
    assert!(
        !unready.exists(),
        "crashed unready content directory is reclaimed"
    );
    assert!(matches!(
        core.ensure_image(&reference, None, false).await,
        ImageEnsureOutcome::Ready(_)
    ));
    server.abort();
}

#[tokio::test]
async fn registry_auth_challenge_fetches_pull_token() {
    let mut state = RegistryState::new();
    Arc::get_mut(&mut state).unwrap().require_auth = true;
    Arc::get_mut(&mut state).unwrap().basic = Some(("user".into(), "pass".into()));
    Arc::get_mut(&mut state).unwrap().token_path = "/v2/auth".into();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&state)).await;
    let dir = TempDir::new().unwrap();
    let mut config = base_config();
    config.registry_credentials.insert(
        host.clone(),
        super::RegistryCredential {
            username: Some("user".into()),
            password: Some("pass".into()),
            token: None,
        },
    );
    let core = test_core(dir.path(), config);
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    let record = wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    assert_eq!(record.state, "present");
    server.abort();
}

#[tokio::test]
async fn registry_auth_failure_is_classified_not_retryable() {
    let mut state = RegistryState::new();
    Arc::get_mut(&mut state).unwrap().require_auth = true;
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    let record = wait_record(&core, &fixture.manifest_digest, |r| r.state == "failed").await;
    assert_eq!(record.error.as_ref().unwrap().code, "registry_auth");
    assert!(!record.error.as_ref().unwrap().retryable);
    server.abort();
}

#[tokio::test]
async fn registry_404_is_registry_not_found() {
    let state = RegistryState::new();
    let (host, server) = spawn_registry(Arc::clone(&state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let digest = format!("sha256:{}", "33".repeat(32));
    let reference = format!("oci://{host}/fleet/agent-box@{digest}");
    let _ = core.ensure_image(&reference, None, false).await;
    let record = wait_record(&core, &digest, |r| r.state == "failed").await;
    assert_eq!(record.error.as_ref().unwrap().code, "registry_not_found");
    assert!(!record.error.as_ref().unwrap().retryable);
    server.abort();
}

#[tokio::test]
async fn invalid_manifest_and_bad_layer_are_manifest_invalid() {
    let state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    let bad_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.example.wrong+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": EMPTY_CONFIG_DIGEST,
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.husker.boot-bundle.v1.tar",
            "digest": sha256_digest(&fixture.layer),
            "size": fixture.layer.len()
        }]
    }))
    .unwrap();
    let bad_digest = sha256_digest(&bad_manifest);
    state.add_manifest(&bad_digest, &bad_manifest);
    let (host, server) = spawn_registry(Arc::clone(&state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &bad_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    let record = wait_record(&core, &bad_digest, |r| r.state == "failed").await;
    assert_eq!(record.error.as_ref().unwrap().code, "manifest_invalid");
    assert!(!record.error.as_ref().unwrap().retryable);
    server.abort();
}

#[test]
fn internal_state_names_match_contract() {
    assert_eq!(ImageContentState::Pulling.as_str(), "pulling");
    assert_eq!(ImageContentState::Verifying.as_str(), "verifying");
    assert_eq!(ImageContentState::Present.as_str(), "present");
    assert_eq!(ImageContentState::Failed.as_str(), "failed");
}

#[derive(Default)]
struct MockVmm {
    vms: Mutex<HashMap<Uuid, VmInfo>>,
    create_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

impl MockVmm {
    fn install_create_gate(&self) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *self.create_gate.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }
}

impl VmmBackend for MockVmm {
    type VsockStream = tokio::net::UnixStream;

    fn backend_kind(&self) -> &'static str {
        if cfg!(feature = "linux-net") {
            "firecracker"
        } else {
            "apple_vz"
        }
    }

    async fn create_vm(
        &self,
        selection: husker_vmm::BackendSelection,
        config: husker_vmm::VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        let id = config.requested_id.unwrap_or_else(Uuid::new_v4);
        let gate = self.create_gate.lock().unwrap().clone();
        if let Some((entered, release)) = gate {
            entered.notify_one();
            release.notified().await;
        }
        let info = VmInfo {
            id,
            name: config.name.clone(),
            state: VmState::Running,
            pid: Some(1234),
            vcpu_count: config.vcpu_count,
            mem_size_mib: config.mem_size_mib,
            vsock_cid: config.vsock_cid,
        };
        self.vms.lock().unwrap().insert(id, info.clone());
        Ok(CreatedVm::new(info, selection))
    }

    async fn stop_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if let Some(vm) = self.vms.lock().unwrap().get_mut(&id) {
            vm.state = VmState::Stopped;
            Ok(())
        } else {
            Err(VmmError::VmNotFound(id))
        }
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        self.vms.lock().unwrap().remove(&id);
        Ok(())
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        self.vms
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or(VmmError::VmNotFound(id))
    }

    async fn pause_vm(&self, _id: Uuid) -> Result<(), VmmError> {
        Err(VmmError::Unsupported("test vmm".into()))
    }

    async fn resume_vm(&self, _id: Uuid) -> Result<(), VmmError> {
        Err(VmmError::Unsupported("test vmm".into()))
    }

    async fn vsock_connect(&self, _id: Uuid, _port: u32) -> Result<Self::VsockStream, VmmError> {
        Err(VmmError::Unsupported("test vmm".into()))
    }

    async fn set_balloon(&self, _id: Uuid, _amount_mib: u32) -> Result<(), VmmError> {
        Err(VmmError::Unsupported("test vmm".into()))
    }
}

struct MockStorage;

impl husker_storage::StorageDriver for MockStorage {
    fn name(&self) -> &'static str {
        "mock-storage"
    }

    fn clone_rootfs<'a>(
        &'a self,
        source: &'a Path,
        destination: &'a Path,
    ) -> husker_storage::StorageFuture<'a, Result<(), husker_storage::StorageError>> {
        Box::pin(async move {
            if let Some(parent) = destination.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::copy(source, destination).await?;
            Ok(())
        })
    }

    fn prepare_root_disk<'a>(
        &'a self,
        request: husker_storage::RootDiskRequest<'a>,
    ) -> husker_storage::StorageFuture<
        'a,
        Result<Option<husker_storage::AgentRefresh>, husker_storage::StorageError>,
    > {
        Box::pin(async move {
            if let Some(parent) = request.destination.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::copy(request.source, request.destination).await?;
            Ok(None)
        })
    }
}

fn make_mock_core(dir: &Path, config: ImageStoreConfig) -> Arc<HuskerCore<MockVmm>> {
    make_mock_core_with_vmm(dir, config, MockVmm::default())
}

fn make_mock_core_with_vmm(
    dir: &Path,
    config: ImageStoreConfig,
    vmm: MockVmm,
) -> Arc<HuskerCore<MockVmm>> {
    let state = StateStore::open_memory().unwrap();
    let storage = StorageConfig {
        data_dir: dir.to_path_buf(),
        state_dir: dir.to_path_buf(),
    };
    let base = {
        #[cfg(feature = "linux-net")]
        {
            let ip = husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24);
            HuskerCore::new(
                vmm,
                state,
                ip,
                storage,
                "husker0".into(),
                Vec::new(),
                dir.join("run"),
            )
        }
        #[cfg(not(feature = "linux-net"))]
        {
            HuskerCore::new(vmm, state, storage, dir.join("run"))
        }
    };
    Arc::new(
        base.with_storage_driver(Arc::new(MockStorage))
            .with_image_store_config(config),
    )
}

fn kernel_stub() -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    bytes
}

#[tokio::test]
async fn create_with_image_digest_uses_store_paths_and_holds_in_use() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", &kernel_stub());
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = make_mock_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;

    let err = core
        .create_vm(CreateVmRequest {
            name: "missing".into(),
            image_digest: Some(format!("sha256:{}", "44".repeat(32))),
            network: Some("none".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ImageNotPresent(_)), "{err:?}");

    let vm = core
        .create_vm(CreateVmRequest {
            name: "from-bundle".into(),
            image_digest: Some(fixture.manifest_digest.clone()),
            vcpu_count: Some(1),
            mem_size_mib: Some(64),
            network: Some("none".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(vm.name, "from-bundle");
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert!(record.in_use >= 1, "{record:?}");
    let plan = core.prune_stored_images(&[], 0, true).await;
    assert!(plan.removed.is_empty());
    assert!(plan.skipped_in_use.contains(&fixture.manifest_digest));

    core.destroy_vm("from-bundle").await.unwrap();
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(record.in_use, 0);
    server.abort();
}

#[tokio::test]
async fn create_with_unverified_trust_policy_is_refused() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", &kernel_stub());
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, _keypair) = new_signing_key();
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = make_mock_core(dir.path(), policy_config(&public_key, "release-bot"));
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    let err = core
        .create_vm(CreateVmRequest {
            name: "from-bundle".into(),
            image_digest: Some(fixture.manifest_digest.clone()),
            trust_policy: Some("production".into()),
            network: Some("none".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::ImagePolicyUnverified { .. }),
        "{err:?}"
    );
    server.abort();
}

#[tokio::test]
async fn policy_transport_failure_stays_pending_and_retries() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, keypair) = new_signing_key();
    let (payload, signature) = sign_manifest(&keypair, &fixture.manifest_digest);
    registry_state.add_cosign_signature(&fixture.manifest_digest, &payload, &signature);
    *registry_state.fail_signature_manifest.lock().unwrap() = true;
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), policy_config(&public_key, "release-bot"));
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    // Give the background verification time to hit the injected 503, then
    // confirm the check remained pending rather than becoming a denial.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(
        record.policy_checks.get("production").unwrap().state,
        "pending",
        "{record:?}"
    );
    assert_eq!(
        record.policy_checks["production"].code.as_deref(),
        Some("pull_failed")
    );
    *registry_state.fail_signature_manifest.lock().unwrap() = false;
    let outcome = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "verifying"),
        "{outcome:?}"
    );
    wait_record(&core, &fixture.manifest_digest, |r| {
        r.policy_checks
            .get("production")
            .is_some_and(|check| check.state == "verified")
    })
    .await;
    assert!(matches!(
        core.ensure_image(&reference, Some("production"), false)
            .await,
        ImageEnsureOutcome::Ready(_)
    ));
    server.abort();
}

#[tokio::test]
async fn basic_auth_challenge_retries_with_configured_credentials() {
    let mut state = RegistryState::new();
    {
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.basic_only = true;
        inner.basic = Some(("user".into(), "pass".into()));
    }
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&state)).await;
    let dir = TempDir::new().unwrap();
    let mut config = base_config();
    config.registry_credentials.insert(
        host.clone(),
        super::RegistryCredential {
            username: Some("user".into()),
            password: Some("pass".into()),
            token: None,
        },
    );
    let core = test_core(dir.path(), config);
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    let record = wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    assert_eq!(record.state, "present");
    server.abort();
}

#[tokio::test]
async fn concurrent_ensure_requests_singleflight_one_pull() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);
    let (a, b, c, d) = tokio::join!(
        core.ensure_image(&reference, None, false),
        core.ensure_image(&reference, None, false),
        core.ensure_image(&reference, None, false),
        core.ensure_image(&reference, None, false),
    );
    for outcome in [a, b, c, d] {
        assert!(
            matches!(
                outcome,
                ImageEnsureOutcome::Pending { .. } | ImageEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    }
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    assert_eq!(
        registry_state.layer_requests.load(Ordering::SeqCst),
        1,
        "one pull per digest"
    );
    server.abort();
}

#[tokio::test]
async fn prune_cannot_delete_while_create_is_in_flight() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", &kernel_stub());
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let vmm = MockVmm::default();
    let (entered, release) = vmm.install_create_gate();
    let core = make_mock_core_with_vmm(dir.path(), base_config(), vmm);
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;

    let create_core = Arc::clone(&core);
    let digest = fixture.manifest_digest.clone();
    let create_task = tokio::spawn(async move {
        create_core
            .create_vm(CreateVmRequest {
                name: "racing-vm".into(),
                image_digest: Some(digest),
                network: Some("none".into()),
                ..Default::default()
            })
            .await
    });
    entered.notified().await;
    let plan = core.prune_stored_images(&[], 0, true).await;
    assert!(plan.removed.is_empty(), "{plan:?}");
    assert!(plan.skipped_in_use.contains(&fixture.manifest_digest));
    let live = core.prune_stored_images(&[], 0, false).await;
    assert!(live.removed.is_empty(), "{live:?}");
    assert!(core.get_stored_image(&fixture.manifest_digest).is_some());

    release.notify_one();
    let vm = create_task.await.unwrap().unwrap();
    assert_eq!(vm.name, "racing-vm");
    assert!(
        core.get_stored_image(&fixture.manifest_digest)
            .unwrap()
            .in_use
            >= 1
    );
    core.destroy_vm("racing-vm").await.unwrap();
    server.abort();
}

#[tokio::test]
async fn prune_cannot_delete_an_image_being_pulled() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *registry_state.blob_gate.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);
    let outcome = core.ensure_image(&reference, None, false).await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "pulling"),
        "{outcome:?}"
    );
    entered.notified().await;
    assert_eq!(
        core.get_stored_image(&fixture.manifest_digest)
            .unwrap()
            .state,
        "pulling"
    );
    let plan = core.prune_stored_images(&[], 0, true).await;
    assert!(plan.removed.is_empty(), "{plan:?}");
    let live = core.prune_stored_images(&[], 0, false).await;
    assert!(live.removed.is_empty(), "{live:?}");
    assert!(core.get_stored_image(&fixture.manifest_digest).is_some());
    release.notify_one();
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    server.abort();
}

#[tokio::test]
async fn store_full_failure_stays_visible_when_record_save_fails() {
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    let dir = TempDir::new().unwrap();
    let hex = fixture.manifest_digest.strip_prefix("sha256:").unwrap();
    let store_root = dir.path().join("images/store");
    std::fs::create_dir_all(&store_root).unwrap();
    // A plain file where the digest directory would go makes persisting the
    // failed record fail while the disk-full decision still has to be visible.
    std::fs::write(store_root.join(format!("sha256-{hex}")), b"blocker").unwrap();
    let mut config = base_config();
    config.reserve_bytes = u64::MAX;
    let core = test_core(dir.path(), config);
    let reference = format!(
        "oci://127.0.0.1:9/fleet/agent-box@{}",
        fixture.manifest_digest
    );
    let outcome = core.ensure_image(&reference, None, false).await;
    assert!(matches!(
        outcome,
        ImageEnsureOutcome::Failed { failure, .. }
            if failure.code == ImageErrorCode::StoreFull && failure.retryable
    ));
    let record = core
        .get_stored_image(&fixture.manifest_digest)
        .expect("failed record must remain visible after a persist error");
    assert_eq!(record.state, "failed");
    assert_eq!(record.error.unwrap().code, "store_full");
}

#[tokio::test]
async fn pull_deadline_fails_stalled_digest_as_retryable() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *registry_state.blob_gate.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let mut config = base_config();
    config.pull_timeout_secs = 1;
    let core = test_core(dir.path(), config);
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    entered.notified().await;
    let record = wait_record(&core, &fixture.manifest_digest, |r| r.state == "failed").await;
    assert_eq!(record.error.as_ref().unwrap().code, "pull_failed");
    assert!(record.error.as_ref().unwrap().retryable);
    release.notify_one();
    server.abort();
}

#[tokio::test]
async fn retry_while_verified_keeps_policy_usable_through_registry_outage() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", &kernel_stub());
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, keypair) = new_signing_key();
    let (payload, signature) = sign_manifest(&keypair, &fixture.manifest_digest);
    registry_state.add_cosign_signature(&fixture.manifest_digest, &payload, &signature);
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = make_mock_core(dir.path(), policy_config(&public_key, "release-bot"));
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    wait_record(&core, &fixture.manifest_digest, |r| {
        r.policy_checks
            .get("production")
            .is_some_and(|check| check.state == "verified")
    })
    .await;

    *registry_state.fail_signature_manifest.lock().unwrap() = true;
    let outcome = core
        .ensure_image(&reference, Some("production"), true)
        .await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "verifying"),
        "{outcome:?}"
    );
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(record.policy_checks["production"].state, "verified");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(
        record.policy_checks["production"].state, "verified",
        "transient signature outage must not downgrade a verified check"
    );
    let vm = core
        .create_vm(CreateVmRequest {
            name: "trusted-during-recheck".into(),
            image_digest: Some(fixture.manifest_digest.clone()),
            trust_policy: Some("production".into()),
            network: Some("none".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(vm.name, "trusted-during-recheck");
    core.destroy_vm("trusted-during-recheck").await.unwrap();
    *registry_state.fail_signature_manifest.lock().unwrap() = false;
    server.abort();
}

#[tokio::test]
async fn removed_policy_is_not_reported_as_verified() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, keypair) = new_signing_key();
    let (payload, signature) = sign_manifest(&keypair, &fixture.manifest_digest);
    registry_state.add_cosign_signature(&fixture.manifest_digest, &payload, &signature);
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let reference = reference(&host, &fixture.manifest_digest);
    let state = StateStore::open_memory().unwrap();
    let storage = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        state_dir: dir.path().to_path_buf(),
    };
    let core = make_core_with_state(
        state,
        storage.clone(),
        dir.path(),
        policy_config(&public_key, "release-bot"),
    );
    let _ = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    wait_record(&core, &fixture.manifest_digest, |r| {
        r.policy_checks
            .get("production")
            .is_some_and(|check| check.state == "verified")
    })
    .await;
    drop(core);

    let core = make_core_with_state(
        StateStore::open_memory().unwrap(),
        storage,
        dir.path(),
        base_config(),
    );
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert!(
        !record.policy_checks.contains_key("production"),
        "removed policy must not be advertised: {record:?}"
    );
    server.abort();
}

#[tokio::test]
async fn signature_auth_error_is_reported_with_registry_code() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (public_key, _keypair) = new_signing_key();
    *registry_state.fail_signature_auth.lock().unwrap() = true;
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), policy_config(&public_key, "release-bot"));
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core
        .ensure_image(&reference, Some("production"), false)
        .await;
    let record = wait_record(&core, &fixture.manifest_digest, |r| {
        r.state == "present"
            && r.policy_checks
                .get("production")
                .is_some_and(|check| check.state == "pending" && check.code.is_some())
    })
    .await;
    let check = record.policy_checks.get("production").unwrap();
    assert_eq!(check.state, "pending");
    assert_eq!(check.code.as_deref(), Some("registry_auth"));
    server.abort();
}

#[tokio::test]
async fn ensure_missing_file_does_not_delete_in_use_sibling_files() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    let rootfs = PathBuf::from(record.rootfs_path.clone().unwrap());
    let kernel = PathBuf::from(record.kernel_path.clone().unwrap());
    let reservation = core
        .image_store
        .reserve_for_create(&fixture.manifest_digest, None)
        .await
        .unwrap();
    std::fs::remove_file(&rootfs).unwrap();
    let outcome = core.ensure_image(&reference, None, false).await;
    assert!(
        matches!(outcome, ImageEnsureOutcome::Failed { .. }),
        "{outcome:?}"
    );
    assert!(
        kernel.is_file(),
        "in-use sibling kernel file must survive a failed re-check"
    );
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(record.state, "failed");
    let retried = core.ensure_image(&reference, None, true).await;
    assert!(
        matches!(retried, ImageEnsureOutcome::Pending { .. }),
        "{retried:?}"
    );
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    assert!(
        kernel.is_file(),
        "retry must restore/retain in-use sibling files"
    );
    assert!(rootfs.is_file(), "retry restores the missing boot file");
    drop(reservation);
    server.abort();
}

#[tokio::test]
async fn default_config_refuses_loopback_reference() {
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), ImageStoreConfig::default());
    let digest = format!("sha256:{}", "77".repeat(32));
    let reference = format!("oci://127.0.0.1:9/fleet/agent-box@{digest}");
    let outcome = core.ensure_image(&reference, None, false).await;
    assert!(
        matches!(
            outcome,
            ImageEnsureOutcome::Rejected { failure }
                if failure.code == ImageErrorCode::InvalidReference && !failure.retryable
        ),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn retry_without_space_records_store_full() {
    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    let bad_digest = format!("sha256:{}", "88".repeat(32));
    registry_state.add_manifest(&bad_digest, &fixture.oci_manifest);
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let core = test_core(dir.path(), base_config());
    let reference = format!("oci://{host}/fleet/agent-box@{bad_digest}");
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &bad_digest, |r| r.state == "failed").await;
    drop(core);

    let mut full_config = base_config();
    full_config.reserve_bytes = u64::MAX;
    let core = test_core(dir.path(), full_config);
    let before = core.get_stored_image(&bad_digest).unwrap();
    assert_eq!(before.error.as_ref().unwrap().code, "digest_mismatch");
    let outcome = core.ensure_image(&reference, None, true).await;
    assert!(matches!(
        outcome,
        ImageEnsureOutcome::Failed { failure, .. }
            if failure.code == ImageErrorCode::StoreFull && failure.retryable
    ));
    let after = core.get_stored_image(&bad_digest).unwrap();
    assert_eq!(after.error.as_ref().unwrap().code, "store_full");
    server.abort();
}

#[tokio::test]
async fn restart_keeps_in_use_present_directory_missing_ready() {
    use husker_state::{VmLifecycleState, VmRecord};

    let registry_state = RegistryState::new();
    let fixture = make_bundle(b"rootfs-bytes", b"kernel-bytes");
    registry_state.add_bundle(
        &fixture.manifest_digest,
        &fixture.oci_manifest,
        &fixture.layer,
    );
    let (host, server) = spawn_registry(Arc::clone(&registry_state)).await;
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("husker.db");
    let storage = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        state_dir: dir.path().to_path_buf(),
    };
    let core = make_core_with_state(
        StateStore::open(&db_path).unwrap(),
        storage.clone(),
        dir.path(),
        base_config(),
    );
    let reference = reference(&host, &fixture.manifest_digest);
    let _ = core.ensure_image(&reference, None, false).await;
    wait_record(&core, &fixture.manifest_digest, |r| r.state == "present").await;
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    let rootfs = PathBuf::from(record.rootfs_path.unwrap());
    let kernel = PathBuf::from(record.kernel_path.unwrap());
    drop(core);

    let state2 = StateStore::open(&db_path).unwrap();
    let now = jiff::Timestamp::now();
    state2
        .insert_vm(&VmRecord {
            id: Uuid::new_v4(),
            name: "still-running".into(),
            state: VmLifecycleState::Running,
            pid: Some(1),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 50,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: kernel.to_string_lossy().into_owned(),
            rootfs_path: rootfs.to_string_lossy().into_owned(),
            created_at: now,
            updated_at: now,
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: husker_vmm::BackendKind::Firecracker,
            boot_mode: husker_vmm::BootKind::DirectKernel,
            balloon: false,
            volume: None,
            network: crate::NetworkMode::Nat,
            egress_policy: None,
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
        })
        .unwrap();
    drop(state2);
    let store_dir = dir.path().join("images/store").join(format!(
        "sha256-{}",
        fixture.manifest_digest.strip_prefix("sha256:").unwrap()
    ));
    std::fs::remove_file(store_dir.join("ready")).unwrap();

    let core = make_core_with_state(
        StateStore::open(&db_path).unwrap(),
        storage,
        dir.path(),
        base_config(),
    );
    assert!(kernel.is_file(), "restart must not delete in-use files");
    let record = core.get_stored_image(&fixture.manifest_digest).unwrap();
    assert_eq!(record.state, "failed");
    assert_eq!(record.error.as_ref().unwrap().code, "pull_failed");
    server.abort();
}

async fn spawn_https_origin(
    body: Vec<u8>,
    certificate_der: &'static [u8],
    key_der: &'static [u8],
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let certificate = CertificateDer::from(certificate_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let body = body.clone();
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match tls.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                if let Some(line) = request
                    .split(|byte| *byte == b'\r' || *byte == b'\n')
                    .next()
                {
                    recorded
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(line).into_owned());
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(header.as_bytes()).await;
                let _ = tls.write_all(&body).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (format!("127.0.0.1:{}", addr.port()), requests, handle)
}

#[tokio::test]
async fn live_https_bundle_pull_verifies_tls_and_digest() {
    use super::registry::TestRootCertificate;

    const CERTIFICATE_DER: &[u8] = include_bytes!("../../tests/fixtures/test-tls-cert.der");
    const KEY_DER: &[u8] = include_bytes!("../../tests/fixtures/test-tls-key.der");
    const ROOT_DER: &[u8] = include_bytes!("../../tests/fixtures/test-tls-root.der");
    let fixture = make_bundle(b"rootfs-over-tls", b"kernel-over-tls");
    let archive = fixture.layer.clone();
    let archive_digest = sha256_digest(&archive);
    let (origin, requests, server) = spawn_https_origin(archive, CERTIFICATE_DER, KEY_DER).await;
    let mut config = base_config();
    config.allow_public_pulls = false;
    config.allow_loopback_pulls = false;
    config.allowed_https_origins = vec![format!("https://{origin}")];
    let dir = TempDir::new().unwrap();

    {
        let _root = TestRootCertificate::install(ROOT_DER);
        let core = test_core(dir.path(), config.clone());
        let reference = format!("https://{origin}/bundles/agent.tar@{archive_digest}");
        let outcome = core.ensure_image(&reference, None, false).await;
        assert!(
            matches!(outcome, ImageEnsureOutcome::Pending { ref state, .. } if state == "pulling"),
            "{outcome:?}"
        );
        let record = wait_record(&core, &archive_digest, |r| r.state == "present").await;
        assert_eq!(
            std::fs::read(record.rootfs_path.as_ref().unwrap()).unwrap(),
            fixture.rootfs
        );
        assert_eq!(
            std::fs::read(record.kernel_path.as_ref().unwrap()).unwrap(),
            fixture.kernel
        );
        assert_eq!(
            requests.lock().unwrap().as_slice(),
            ["GET /bundles/agent.tar HTTP/1.1"]
        );

        let mismatch_digest = sha256_digest(b"not-the-archive");
        let mismatch_reference = format!("https://{origin}/bundles/agent.tar@{mismatch_digest}");
        let _ = core.ensure_image(&mismatch_reference, None, false).await;
        let record = wait_record(&core, &mismatch_digest, |r| r.state == "failed").await;
        assert_eq!(record.error.as_ref().unwrap().code, "digest_mismatch");
        assert!(!record.error.as_ref().unwrap().retryable);
        assert!(record.rootfs_path.is_none());
    }

    // Without the test trust root, the same self-signed origin is rejected by
    // TLS verification as a retryable pull failure (not a digest success).
    let core = test_core(dir.path(), config);
    let untrusted_digest = sha256_digest(b"untrusted-origin");
    let untrusted_reference = format!("https://{origin}/bundles/agent.tar@{untrusted_digest}");
    let _ = core.ensure_image(&untrusted_reference, None, false).await;
    let record = wait_record(&core, &untrusted_digest, |r| r.state == "failed").await;
    assert_eq!(record.error.as_ref().unwrap().code, "pull_failed");
    assert!(record.error.as_ref().unwrap().retryable);
    assert!(record.rootfs_path.is_none());
    server.abort();
}

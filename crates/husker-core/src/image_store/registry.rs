//! Registry and HTTPS downloads for worker boot bundles.

use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::bundle::valid_sha256_digest;
use super::config::ImageStoreConfig;
use super::reference::{
    BundleTransport, ParsedBundleReference, canonical_registry, is_loopback_host, is_public_host,
};
use super::{ImageErrorCode, ImageFailure};

const EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
const BOOT_BUNDLE_ARTIFACT_TYPE: &str = "application/vnd.husker.boot-bundle.v1+json";
const BOOT_BUNDLE_LAYER_MEDIA_TYPE: &str = "application/vnd.husker.boot-bundle.v1.tar";
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_EMPTY_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
const COSIGN_SIMPLE_SIGNING_MEDIA_TYPE: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const COSIGN_SIGNATURE_ANNOTATION: &str = "dev.cosignproject.cosign/signature";

const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_SIGNATURE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OciManifestDoc {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    #[serde(rename = "artifactType", default)]
    artifact_type: Option<String>,
    config: OciDescriptorDoc,
    layers: Vec<OciDescriptorDoc>,
    #[serde(default, rename = "annotations")]
    _annotations: Option<serde_json::Value>,
    #[serde(default, rename = "subject")]
    _subject: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OciDescriptorDoc {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: Option<u64>,
    #[serde(default, rename = "annotations")]
    _annotations: Option<serde_json::Value>,
    #[serde(default, rename = "urls")]
    _urls: Option<Vec<String>>,
    #[serde(default, rename = "artifactType")]
    _artifact_type: Option<String>,
    #[serde(default, rename = "platform")]
    _platform: Option<serde_json::Value>,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CosignSignatureLayer {
    pub payload: Vec<u8>,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthChallenge {
    scheme: String,
    realm: Option<String>,
    service: Option<String>,
    scope: Option<String>,
}

/// Parse the common `WWW-Authenticate` forms used by OCI registries:
/// `Bearer realm="...",service="...",scope="..."` and `Basic realm="..."`.
fn parse_www_authenticate(header: &str) -> Option<AuthChallenge> {
    let header = header.trim();
    if header.is_empty() {
        return None;
    }
    let split = header.find(char::is_whitespace).unwrap_or(header.len());
    let scheme = header[..split].to_ascii_lowercase();
    if scheme.is_empty() {
        return None;
    }
    let mut rest = header[split..].trim();
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = rest[..eq].trim().to_ascii_lowercase();
        let after = rest[eq + 1..].trim_start();
        let (value, consumed) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut escaped = false;
            let mut end = quoted.len();
            for (index, ch) in quoted.char_indices() {
                if escaped {
                    value.push(ch);
                    escaped = false;
                    continue;
                }
                match ch {
                    '\\' => escaped = true,
                    '"' => {
                        end = index + 1;
                        break;
                    }
                    _ => value.push(ch),
                }
            }
            (value, 1 + end)
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].trim().to_string(), end)
        };
        match key.as_str() {
            "realm" if !value.is_empty() => realm = Some(value),
            "service" if !value.is_empty() => service = Some(value),
            "scope" if !value.is_empty() => scope = Some(value),
            _ => {}
        }
        rest = &after[consumed.min(after.len())..];
    }
    Some(AuthChallenge {
        scheme,
        realm,
        service,
        scope,
    })
}

fn failure(code: ImageErrorCode, retryable: bool) -> ImageFailure {
    ImageFailure { code, retryable }
}

fn manifest_invalid() -> ImageFailure {
    failure(ImageErrorCode::ManifestInvalid, false)
}

fn digest_mismatch() -> ImageFailure {
    failure(ImageErrorCode::DigestMismatch, false)
}

fn store_full() -> ImageFailure {
    failure(ImageErrorCode::StoreFull, true)
}

fn pull_failed(retryable: bool) -> ImageFailure {
    failure(ImageErrorCode::PullFailed, retryable)
}

fn status_failure(status: reqwest::StatusCode) -> ImageFailure {
    match status.as_u16() {
        401 | 403 => failure(ImageErrorCode::RegistryAuth, false),
        404 => failure(ImageErrorCode::RegistryNotFound, false),
        408 | 429 | 500..=599 => pull_failed(true),
        _ => pull_failed(false),
    }
}

fn request_failure(error: reqwest::Error) -> ImageFailure {
    // Network/timeout/TLS errors are transient from the application's point of
    // view. Redirects refused by our policy (downgrade, unlisted host, loop)
    // are configuration/policy failures and must not be retried forever. The
    // message is never surfaced to the caller, so no URL or token can leak
    // through it.
    if error.is_redirect() {
        pull_failed(false)
    } else {
        pull_failed(true)
    }
}

#[derive(Clone)]
struct RedirectSettings {
    max_redirects: usize,
    allowed_registries: Vec<String>,
    allowed_https_origins: Vec<String>,
    allowed_redirect_hosts: Vec<String>,
    allow_public_pulls: bool,
}

impl RedirectSettings {
    fn from_config(config: &ImageStoreConfig) -> Self {
        Self {
            max_redirects: config.max_redirects,
            allowed_registries: config.allowed_registries.clone(),
            allowed_https_origins: config.allowed_https_origins.clone(),
            allowed_redirect_hosts: config.allowed_redirect_hosts.clone(),
            allow_public_pulls: config.allow_public_pulls,
        }
    }
}

fn origin_string(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    }
}

fn host_matches_list(url: &Url, list: &[String]) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_port = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let origin = origin_string(url);
    list.iter().any(|entry| {
        let entry = entry.trim().trim_end_matches('/');
        if entry.is_empty() {
            return false;
        }
        if entry.eq_ignore_ascii_case(&origin)
            || entry.eq_ignore_ascii_case(&host_port)
            || entry.eq_ignore_ascii_case(host)
        {
            return true;
        }
        // Allow entries written as scheme://host[:port]/path.
        Url::parse(entry).ok().is_some_and(|allowed| {
            allowed.host_str().is_some_and(|allowed_host| {
                allowed_host.eq_ignore_ascii_case(host)
                    && (allowed.port() == url.port()
                        || allowed.port().is_none() && url.port().is_none())
            })
        })
    })
}

fn explicit_redirect_allowed(url: &Url, settings: &RedirectSettings) -> bool {
    host_matches_list(url, &settings.allowed_redirect_hosts)
        || host_matches_list(url, &settings.allowed_registries)
        || host_matches_list(url, &settings.allowed_https_origins)
}

fn redirect_allowed(previous: &Url, next: &Url, settings: &RedirectSettings) -> bool {
    if !matches!(next.scheme(), "http" | "https") {
        return false;
    }
    // Never downgrade an HTTPS download to plaintext.
    if previous.scheme() == "https" && next.scheme() == "http" {
        return false;
    }
    if previous.scheme() == next.scheme() && origin_string(previous) == origin_string(next) {
        return true;
    }
    if explicit_redirect_allowed(next, settings) {
        return true;
    }
    if previous.host_str().is_some_and(is_loopback_host) {
        // A local registry must name any different local port it redirects to.
        return false;
    }
    if settings.allow_public_pulls
        && settings.allowed_registries.is_empty()
        && settings.allowed_https_origins.is_empty()
        && settings.allowed_redirect_hosts.is_empty()
        && next.host_str().is_some_and(is_public_host)
    {
        return true;
    }
    false
}

/// `Some(true)` when the token realm may receive the registry's configured
/// username/password, `Some(false)` when the realm is allowed but only for an
/// unauthenticated token request (public mode third-party host), and `None`
/// when the realm is not allowed at all.
fn token_realm_permission(url: &Url, registry: &str, config: &ImageStoreConfig) -> Option<bool> {
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => is_loopback_host(registry) && url.host_str().is_some_and(is_loopback_host),
        _ => false,
    };
    if !scheme_ok || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let target_host = url.host_str()?;
    if host_matches_list(url, &config.allowed_redirect_hosts)
        || host_matches_list(url, &config.allowed_registries)
        || host_matches_list(url, &config.allowed_https_origins)
    {
        return Some(true);
    }
    let registry_host = Url::parse(&format!("http://{registry}"))
        .ok()
        .and_then(|url| url.host_str().map(str::to_string));
    if registry_host
        .as_deref()
        .is_some_and(|host| host.eq_ignore_ascii_case(target_host))
        || (registry == "docker.io" && target_host.eq_ignore_ascii_case("auth.docker.io"))
    {
        return Some(true);
    }
    if config.allow_public_pulls
        && config.allowed_registries.is_empty()
        && config.allowed_https_origins.is_empty()
        && config.allowed_redirect_hosts.is_empty()
        && is_public_host(target_host)
    {
        // Public registries may delegate token issuance to another public
        // host, but never give that third party the registry credentials.
        return Some(false);
    }
    None
}

#[cfg(test)]
fn token_realm_allowed(url: &Url, registry: &str, config: &ImageStoreConfig) -> bool {
    token_realm_permission(url, registry, config).is_some()
}

struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let loopback_name = is_loopback_host(&host);
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;
            let mut public = Vec::new();
            for addr in addrs {
                if !loopback_name && !super::reference::is_public_ip(addr.ip()) {
                    return Err("host resolved to a non-public address".into());
                }
                public.push(addr);
            }
            if public.is_empty() {
                return Err("host resolved to no addresses".into());
            }
            Ok(Box::new(public.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn public_mode(config: &ImageStoreConfig) -> bool {
    config.allow_public_pulls
        && config.allowed_registries.is_empty()
        && config.allowed_https_origins.is_empty()
        && config.allowed_redirect_hosts.is_empty()
}

#[cfg(test)]
thread_local! {
    static TEST_ROOT_CERTIFICATE: std::cell::RefCell<Option<reqwest::Certificate>> =
        const { std::cell::RefCell::new(None) };
}

/// Adds a test-only trusted CA for live HTTPS origin tests without changing
/// production certificate verification. Tests run on their own current-thread
/// runtime, so the thread-local scope covers the spawned pull task too.
#[cfg(test)]
pub(crate) struct TestRootCertificate(Option<Option<reqwest::Certificate>>);

#[cfg(test)]
impl TestRootCertificate {
    pub(crate) fn install(der: &[u8]) -> Self {
        let certificate = reqwest::Certificate::from_der(der).expect("valid test root certificate");
        let previous = TEST_ROOT_CERTIFICATE.with(|slot| slot.replace(Some(certificate)));
        Self(Some(previous))
    }
}

#[cfg(test)]
impl Drop for TestRootCertificate {
    fn drop(&mut self) {
        if let Some(previous) = self.0.take() {
            TEST_ROOT_CERTIFICATE.with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
    }
}

fn build_client(config: &ImageStoreConfig) -> Result<reqwest::Client, ImageFailure> {
    let mut builder = reqwest::Client::builder()
        .user_agent("husker-image-store")
        .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
        // A per-read idle timeout, not a total deadline: a large boot bundle
        // may legitimately take longer than the timeout to stream, while a
        // stalled connection still fails promptly.
        .read_timeout(Duration::from_secs(config.request_timeout_secs));
    #[cfg(test)]
    if let Some(certificate) = TEST_ROOT_CERTIFICATE.with(|slot| slot.borrow().as_ref().cloned()) {
        builder = builder.tls_certs_merge([certificate]);
    }
    if public_mode(config) {
        let resolver: std::sync::Arc<dyn reqwest::dns::Resolve> =
            std::sync::Arc::new(PublicOnlyResolver);
        builder = builder.dns_resolver(resolver);
    }
    builder = if config.allow_redirects {
        let settings = RedirectSettings::from_config(config);
        builder.redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > settings.max_redirects {
                return attempt.error("too many redirects");
            }
            let Some(previous) = attempt.previous().last().cloned() else {
                return attempt.follow();
            };
            if redirect_allowed(&previous, attempt.url(), &settings) {
                attempt.follow()
            } else {
                attempt.error("redirect target is not allowed")
            }
        }))
    } else {
        builder.redirect(reqwest::redirect::Policy::none())
    };
    builder.build().map_err(|_| pull_failed(true))
}

fn store_space_at_least(root: &Path, needed: u64) -> bool {
    let mut cursor = root;
    loop {
        if cursor.exists() {
            return crate::available_bytes(cursor).is_some_and(|available| available >= needed);
        }
        let Some(parent) = cursor.parent() else {
            return false;
        };
        cursor = parent;
    }
}

fn registry_credential(
    config: &ImageStoreConfig,
    registry: &str,
) -> Option<super::RegistryCredential> {
    config
        .registry_credentials
        .get(registry)
        .cloned()
        .or_else(|| {
            let wanted = canonical_registry(registry);
            config
                .registry_credentials
                .iter()
                .find(|(key, _)| canonical_registry(key.trim()) == wanted)
                .map(|(_, credential)| credential.clone())
        })
}

struct OciSession<'a> {
    parsed: &'a ParsedBundleReference,
    config: &'a ImageStoreConfig,
    client: reqwest::Client,
    token: Option<String>,
    used_token_exchange: bool,
    static_token: bool,
    use_basic_auth: bool,
}

impl<'a> OciSession<'a> {
    fn new(
        parsed: &'a ParsedBundleReference,
        config: &'a ImageStoreConfig,
    ) -> Result<Self, ImageFailure> {
        let client = build_client(config)?;
        let token = match &parsed.transport {
            BundleTransport::Oci { registry, .. } => {
                registry_credential(config, registry).and_then(|credential| credential.token)
            }
            BundleTransport::Https { .. } => None,
        };
        let static_token = token.is_some();
        Ok(Self {
            parsed,
            config,
            client,
            token,
            used_token_exchange: false,
            static_token,
            use_basic_auth: false,
        })
    }

    fn oci_registry(&self) -> Option<String> {
        match &self.parsed.transport {
            BundleTransport::Oci { registry, .. } => Some(registry.clone()),
            BundleTransport::Https { .. } => None,
        }
    }

    fn credential(&self) -> Option<super::RegistryCredential> {
        self.oci_registry()
            .and_then(|registry| registry_credential(self.config, &registry))
    }

    fn oci_parts(&self) -> Result<(&str, &str, &str, &str, &str), ImageFailure> {
        match &self.parsed.transport {
            BundleTransport::Oci {
                registry,
                repository,
                registry_base,
                token_url,
                service,
                ..
            } => Ok((
                registry.as_str(),
                repository.as_str(),
                registry_base.as_str(),
                token_url.as_str(),
                service.as_str(),
            )),
            BundleTransport::Https { .. } => Err(manifest_invalid()),
        }
    }

    async fn fetch_token(
        &mut self,
        challenge: Option<&AuthChallenge>,
    ) -> Result<String, ImageFailure> {
        let (registry, repository, token_url, service) = match &self.parsed.transport {
            BundleTransport::Oci {
                registry,
                repository,
                token_url,
                service,
                ..
            } => (
                registry.clone(),
                repository.clone(),
                token_url.clone(),
                service.clone(),
            ),
            BundleTransport::Https { .. } => return Err(manifest_invalid()),
        };
        let credential = registry_credential(self.config, &registry);
        let realm = challenge
            .and_then(|challenge| challenge.realm.clone())
            .unwrap_or(token_url);
        let service = challenge
            .and_then(|challenge| challenge.service.clone())
            .unwrap_or(service);
        let scope = challenge
            .and_then(|challenge| challenge.scope.clone())
            .unwrap_or_else(|| format!("repository:{repository}:pull"));
        let mut url =
            Url::parse(&realm).map_err(|_| failure(ImageErrorCode::RegistryAuth, false))?;
        let credentials_allowed = match token_realm_permission(&url, &registry, self.config) {
            Some(allowed) => allowed,
            None => return Err(failure(ImageErrorCode::RegistryAuth, false)),
        };
        let has_service = url.query_pairs().any(|(key, _)| key == "service");
        let has_scope = url.query_pairs().any(|(key, _)| key == "scope");
        {
            let mut query = url.query_pairs_mut();
            if !has_service && !service.is_empty() {
                query.append_pair("service", &service);
            }
            if !has_scope && !scope.is_empty() {
                query.append_pair("scope", &scope);
            }
        }
        let mut request = self.client.get(url);
        if credentials_allowed
            && let Some(credential) = credential.as_ref()
            && let (Some(username), Some(password)) = (
                credential.username.as_deref(),
                credential.password.as_deref(),
            )
        {
            request = request.basic_auth(username, Some(password));
        }
        let response = request.send().await.map_err(request_failure)?;
        let status = response.status();
        if !status.is_success() {
            if status.as_u16() == 404 && credential.is_none() {
                return Ok(String::new());
            }
            return Err(status_failure(status));
        }
        let body = response.bytes().await.map_err(request_failure)?;
        if body.len() > 64 * 1024 {
            return Err(pull_failed(false));
        }
        let value: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| pull_failed(false))?;
        Ok(value
            .get("token")
            .or_else(|| value.get("access_token"))
            .and_then(|token| token.as_str())
            .unwrap_or("")
            .to_string())
    }

    async fn get(
        &mut self,
        url: &str,
        accept: Option<&str>,
    ) -> Result<reqwest::Response, ImageFailure> {
        let credential = self.credential();
        let mut tried_auth = false;
        let mut tried_basic_fallback = false;
        loop {
            let mut request = self.client.get(url);
            if let Some(accept) = accept {
                request = request.header("Accept", accept);
            }
            if self.use_basic_auth {
                if let Some(credential) = credential.as_ref()
                    && let (Some(username), Some(password)) = (
                        credential.username.as_deref(),
                        credential.password.as_deref(),
                    )
                {
                    request = request.basic_auth(username, Some(password));
                }
            } else if let Some(token) = self.token.as_deref()
                && !token.is_empty()
            {
                request = request.bearer_auth(token);
            }
            let response = request.send().await.map_err(request_failure)?;
            let status = response.status();
            if status.as_u16() == 401 && !self.static_token && !self.used_token_exchange {
                let challenge = response
                    .headers()
                    .get(reqwest::header::WWW_AUTHENTICATE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(parse_www_authenticate);
                if !tried_auth {
                    tried_auth = true;
                    if challenge
                        .as_ref()
                        .is_some_and(|challenge| challenge.scheme == "basic")
                    {
                        if credential
                            .as_ref()
                            .is_some_and(|credential| credential.username.is_some())
                        {
                            self.use_basic_auth = true;
                            continue;
                        }
                        return Err(failure(ImageErrorCode::RegistryAuth, false));
                    }
                    match self.fetch_token(challenge.as_ref()).await {
                        Ok(token) => {
                            self.used_token_exchange = true;
                            if !token.is_empty() {
                                self.token = Some(token);
                            }
                            self.use_basic_auth = false;
                            continue;
                        }
                        Err(_)
                            if credential
                                .as_ref()
                                .is_some_and(|credential| credential.username.is_some())
                                && !self.use_basic_auth =>
                        {
                            self.use_basic_auth = true;
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if !tried_basic_fallback
                    && !self.use_basic_auth
                    && credential
                        .as_ref()
                        .is_some_and(|credential| credential.username.is_some())
                {
                    tried_basic_fallback = true;
                    self.use_basic_auth = true;
                    continue;
                }
            }
            if !status.is_success() {
                return Err(status_failure(status));
            }
            return Ok(response);
        }
    }

    async fn manifest(&mut self, reference: &str) -> Result<Vec<u8>, ImageFailure> {
        let (repository, registry_base) = {
            let (_, repository, registry_base, _, _) = self.oci_parts()?;
            (repository.to_string(), registry_base.to_string())
        };
        let url = format!("{}/v2/{}/manifests/{reference}", registry_base, repository);
        let mut response = self.get(&url, Some(ACCEPT_MANIFESTS)).await?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_failure)? {
            if body.len() + chunk.len() > MAX_MANIFEST_BYTES {
                return Err(manifest_invalid());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn blob_to_file(
        &mut self,
        digest: &str,
        dest: &Path,
        expected_size: u64,
        max_bytes: u64,
    ) -> Result<(), ImageFailure> {
        if !valid_sha256_digest(digest) {
            return Err(manifest_invalid());
        }
        let (repository, registry_base) = {
            let (_, repository, registry_base, _, _) = self.oci_parts()?;
            (repository.to_string(), registry_base.to_string())
        };
        let url = format!("{}/v2/{}/blobs/{digest}", registry_base, repository);
        let mut response = self.get(&url, None).await?;
        if expected_size > max_bytes {
            return Err(manifest_invalid());
        }
        let mut out = tokio::io::BufWriter::new(
            tokio::fs::File::create(dest)
                .await
                .map_err(|_| pull_failed(true))?,
        );
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        while let Some(chunk) = response.chunk().await.map_err(request_failure)? {
            total = total.saturating_add(chunk.len() as u64);
            if total > max_bytes || total > expected_size {
                return Err(digest_mismatch());
            }
            hasher.update(&chunk);
            out.write_all(&chunk).await.map_err(|_| pull_failed(true))?;
        }
        out.flush().await.map_err(|_| pull_failed(true))?;
        if total != expected_size {
            return Err(digest_mismatch());
        }
        let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual != digest {
            return Err(digest_mismatch());
        }
        Ok(())
    }

    async fn blob_to_bytes(
        &mut self,
        digest: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ImageFailure> {
        if !valid_sha256_digest(digest) {
            return Err(manifest_invalid());
        }
        let (repository, registry_base) = {
            let (_, repository, registry_base, _, _) = self.oci_parts()?;
            (repository.to_string(), registry_base.to_string())
        };
        let url = format!("{}/v2/{}/blobs/{digest}", registry_base, repository);
        let mut response = self.get(&url, None).await?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_failure)? {
            if body.len() + chunk.len() > max_bytes {
                return Err(manifest_invalid());
            }
            body.extend_from_slice(&chunk);
        }
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
        if actual != digest {
            return Err(digest_mismatch());
        }
        Ok(body)
    }
}

fn validate_descriptor_data(descriptor: &OciDescriptorDoc) -> Result<(), ImageFailure> {
    let Some(data) = descriptor.data.as_deref() else {
        return Ok(());
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data.trim().as_bytes())
        .map_err(|_| manifest_invalid())?;
    let Some(declared_size) = descriptor.size else {
        return Err(manifest_invalid());
    };
    if bytes.len() as u64 != declared_size {
        return Err(digest_mismatch());
    }
    let actual = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    if actual != descriptor.digest {
        return Err(digest_mismatch());
    }
    Ok(())
}

fn parse_bundle_manifest(
    bytes: &[u8],
    max_download_bytes: u64,
) -> Result<(String, u64), ImageFailure> {
    let doc: OciManifestDoc = serde_json::from_slice(bytes).map_err(|_| manifest_invalid())?;
    if doc.schema_version != 2
        || doc.media_type != OCI_MANIFEST_MEDIA_TYPE
        || doc.artifact_type.as_deref() != Some(BOOT_BUNDLE_ARTIFACT_TYPE)
    {
        return Err(manifest_invalid());
    }
    if doc.config.media_type != OCI_EMPTY_MEDIA_TYPE
        || doc.config.digest != EMPTY_CONFIG_DIGEST
        || doc.config.size != Some(2)
    {
        return Err(manifest_invalid());
    }
    validate_descriptor_data(&doc.config)?;
    if doc.layers.len() != 1 {
        return Err(manifest_invalid());
    }
    let layer = &doc.layers[0];
    if layer.media_type != BOOT_BUNDLE_LAYER_MEDIA_TYPE {
        return Err(manifest_invalid());
    }
    if !valid_sha256_digest(&layer.digest) {
        return Err(manifest_invalid());
    }
    let size = layer.size.ok_or_else(manifest_invalid)?;
    if size == 0 || size > max_download_bytes {
        return Err(manifest_invalid());
    }
    validate_descriptor_data(layer)?;
    Ok((layer.digest.clone(), size))
}

/// Pull a verified OCI boot-bundle manifest and its layer to `layer_dest`.
/// The manifest bytes must hash to the reference's identity digest and carry
/// the boot-bundle artifact media types; the layer is verified against its
/// descriptor digest and size while streaming. After reading the manifest the
/// layer size is checked against the store's free-space reserve before any
/// blob bytes are downloaded.
pub(crate) async fn pull_oci_bundle(
    parsed: &ParsedBundleReference,
    layer_dest: &Path,
    config: &ImageStoreConfig,
    store_root: &Path,
) -> Result<(), ImageFailure> {
    let manifest_digest = match &parsed.transport {
        BundleTransport::Oci {
            manifest_digest, ..
        } => manifest_digest.clone(),
        BundleTransport::Https { .. } => return Err(manifest_invalid()),
    };
    let mut session = OciSession::new(parsed, config)?;
    let manifest_bytes = session.manifest(&manifest_digest).await?;
    let actual_manifest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_bytes)));
    if actual_manifest != manifest_digest {
        return Err(digest_mismatch());
    }
    let (layer_digest, layer_size) =
        parse_bundle_manifest(&manifest_bytes, config.max_download_bytes)?;
    let needed = layer_size
        .saturating_mul(2)
        .saturating_add(config.reserve_bytes);
    if !store_space_at_least(store_root, needed) {
        return Err(store_full());
    }
    session
        .blob_to_file(
            &layer_digest,
            layer_dest,
            layer_size,
            config.max_download_bytes,
        )
        .await
}

/// Download an `https://...@sha256:...` bundle archive and verify its bytes
/// hash to the identity digest before returning.
pub(crate) async fn pull_https_bundle(
    parsed: &ParsedBundleReference,
    dest: &Path,
    config: &ImageStoreConfig,
    store_root: &Path,
) -> Result<(), ImageFailure> {
    let url = match &parsed.transport {
        BundleTransport::Https { url, .. } => url.clone(),
        BundleTransport::Oci { .. } => return Err(manifest_invalid()),
    };
    let expected = parsed.digest.clone();
    if !valid_sha256_digest(&expected) {
        return Err(failure(ImageErrorCode::InvalidReference, false));
    }
    let client = build_client(config)?;
    let response = client.get(&url).send().await.map_err(request_failure)?;
    let status = response.status();
    if !status.is_success() {
        return Err(status_failure(status));
    }
    stream_https_response(response, dest, &expected, config, store_root).await
}

async fn stream_https_response(
    mut response: reqwest::Response,
    dest: &Path,
    expected: &str,
    config: &ImageStoreConfig,
    store_root: &Path,
) -> Result<(), ImageFailure> {
    if let Some(length) = response.content_length() {
        if length > config.max_download_bytes {
            return Err(manifest_invalid());
        }
        let needed = length
            .saturating_mul(2)
            .saturating_add(config.reserve_bytes);
        if !store_space_at_least(store_root, needed) {
            return Err(store_full());
        }
    }
    let mut out = tokio::io::BufWriter::new(
        tokio::fs::File::create(dest)
            .await
            .map_err(|_| pull_failed(true))?,
    );
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut next_space_check = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(request_failure)? {
        total = total.saturating_add(chunk.len() as u64);
        if total > config.max_download_bytes {
            return Err(manifest_invalid());
        }
        hasher.update(&chunk);
        out.write_all(&chunk).await.map_err(|_| pull_failed(true))?;
        if total >= next_space_check {
            let needed = total.saturating_mul(2).saturating_add(config.reserve_bytes);
            if !store_space_at_least(store_root, needed) {
                return Err(store_full());
            }
            next_space_check = total.saturating_add(16 * 1024 * 1024);
        }
    }
    out.flush().await.map_err(|_| pull_failed(true))?;
    let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
    if actual != expected {
        return Err(digest_mismatch());
    }
    Ok(())
}

/// Fetch cosign simple-signing signature layers from the conventional
/// `sha256-<hex>.sig` OCI tag in the bundle's repository.
///
/// A missing signature tag is reported as an empty list; the caller records
/// the policy check as `trust_denied`. Transport/auth errors are returned as
/// errors so the caller can distinguish a transient registry problem from a
/// real trust denial.
pub(crate) async fn fetch_cosign_signatures(
    parsed: &ParsedBundleReference,
    config: &ImageStoreConfig,
) -> Result<Vec<CosignSignatureLayer>, ImageFailure> {
    let manifest_digest = match &parsed.transport {
        BundleTransport::Oci {
            manifest_digest, ..
        } => manifest_digest.clone(),
        BundleTransport::Https { .. } => return Ok(Vec::new()),
    };
    let Some(hex_digest) = manifest_digest.strip_prefix("sha256:") else {
        return Ok(Vec::new());
    };
    let sig_tag = format!("sha256-{hex_digest}.sig");
    let mut session = OciSession::new(parsed, config)?;
    let manifest_bytes = match session.manifest(&sig_tag).await {
        Ok(bytes) => bytes,
        Err(error) if error.code == ImageErrorCode::RegistryNotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).map_err(|_| manifest_invalid())?;
    let Some(layers) = value.get("layers").and_then(|layers| layers.as_array()) else {
        return Ok(Vec::new());
    };
    let mut signatures = Vec::new();
    for layer in layers {
        let Some(digest) = layer.get("digest").and_then(|digest| digest.as_str()) else {
            return Err(manifest_invalid());
        };
        let media_type = layer
            .get("mediaType")
            .and_then(|media_type| media_type.as_str())
            .unwrap_or("");
        if !media_type.is_empty() && media_type != COSIGN_SIMPLE_SIGNING_MEDIA_TYPE {
            continue;
        }
        let Some(signature) = layer
            .get("annotations")
            .and_then(|annotations| annotations.get(COSIGN_SIGNATURE_ANNOTATION))
            .and_then(|signature| signature.as_str())
        else {
            continue;
        };
        if let Some(size) = layer.get("size").and_then(|size| size.as_u64())
            && size > MAX_SIGNATURE_PAYLOAD_BYTES as u64
        {
            return Err(manifest_invalid());
        }
        let payload = session
            .blob_to_bytes(digest, MAX_SIGNATURE_PAYLOAD_BYTES)
            .await?;
        signatures.push(CosignSignatureLayer {
            payload,
            signature: signature.to_string(),
        });
    }
    Ok(signatures)
}

#[cfg(test)]
mod tests {
    use super::super::bundle::sha256_digest;
    use super::*;
    use reqwest::dns::Resolve as _;
    use tempfile::TempDir;

    #[test]
    fn docker_hub_alias_credentials_match_canonical_registry() {
        let mut config = ImageStoreConfig::default();
        config.registry_credentials.insert(
            "index.docker.io".into(),
            crate::RegistryCredential {
                username: Some("u".into()),
                password: Some("p".into()),
                token: None,
            },
        );
        let credential = registry_credential(&config, "docker.io").unwrap();
        assert_eq!(credential.username.as_deref(), Some("u"));
    }

    #[test]
    fn token_realm_requires_safe_https_or_explicit_allowlist() {
        let mut config = ImageStoreConfig {
            allow_public_pulls: false,
            ..ImageStoreConfig::default()
        };
        let registry = "ghcr.io";
        assert!(token_realm_allowed(
            &Url::parse("https://ghcr.io/token").unwrap(),
            registry,
            &config
        ));
        assert!(token_realm_allowed(
            &Url::parse("https://auth.docker.io/token").unwrap(),
            "docker.io",
            &config
        ));
        assert!(!token_realm_allowed(
            &Url::parse("http://ghcr.io/token").unwrap(),
            registry,
            &config
        ));
        assert!(!token_realm_allowed(
            &Url::parse("https://evil.example/token").unwrap(),
            registry,
            &config
        ));
        assert!(!token_realm_allowed(
            &Url::parse("https://169.254.169.254/latest").unwrap(),
            registry,
            &config
        ));
        config.allowed_redirect_hosts.push("auth.example".into());
        assert!(token_realm_allowed(
            &Url::parse("https://auth.example/token").unwrap(),
            registry,
            &config
        ));
        let mut public = ImageStoreConfig {
            allow_public_pulls: true,
            ..ImageStoreConfig::default()
        };
        assert_eq!(
            token_realm_permission(
                &Url::parse("https://auth.example/token").unwrap(),
                registry,
                &public
            ),
            Some(false),
            "public third-party token realms must not receive registry credentials"
        );
        assert!(token_realm_allowed(
            &Url::parse("https://auth.example/token").unwrap(),
            registry,
            &public
        ));
        assert!(!token_realm_allowed(
            &Url::parse("https://10.0.0.2/token").unwrap(),
            registry,
            &public
        ));
        public.allowed_registries.push("ghcr.io".into());
        assert!(!token_realm_allowed(
            &Url::parse("https://auth.example/token").unwrap(),
            registry,
            &public
        ));
        let loopback = "127.0.0.1:5000";
        config.allowed_redirect_hosts.clear();
        assert!(token_realm_allowed(
            &Url::parse("http://127.0.0.1:5000/token").unwrap(),
            loopback,
            &config
        ));
    }

    async fn serve_once(body: std::sync::Arc<Vec<u8>>, content_length: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 256];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = socket.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            let mut headers = String::from("HTTP/1.1 200 OK\r\nConnection: close\r\n");
            if content_length {
                headers.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            headers.push_str("\r\n");
            socket.write_all(headers.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        format!("http://{addr}/bundle.tar")
    }

    #[tokio::test]
    async fn public_resolver_rejects_loopback_hostnames_and_addresses() {
        let resolver = PublicOnlyResolver;
        let loopback = resolver
            .resolve("localhost".parse::<reqwest::dns::Name>().unwrap())
            .await
            .unwrap();
        assert!(loopback.into_iter().all(|addr| addr.ip().is_loopback()));
        let err = resolver
            .resolve("100.64.1.2".parse::<reqwest::dns::Name>().unwrap())
            .await
            .err()
            .expect("CGNAT address must be rejected in public mode");
        assert!(err.to_string().contains("non-public"));
        let public = resolver
            .resolve("8.8.8.8".parse::<reqwest::dns::Name>().unwrap())
            .await
            .unwrap();
        assert!(
            public
                .into_iter()
                .any(|addr| addr.ip() == std::net::IpAddr::from([8, 8, 8, 8]))
        );
    }

    #[tokio::test]
    async fn refused_redirect_is_not_retryable() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 256];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = socket.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            socket
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/blob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let config = ImageStoreConfig {
            allow_public_pulls: true,
            ..ImageStoreConfig::default()
        };
        let client = build_client(&config).unwrap();
        let error = client
            .get(format!("http://{addr}/blob"))
            .send()
            .await
            .unwrap_err();
        let failure = request_failure(error);
        assert_eq!(failure.code, ImageErrorCode::PullFailed);
        assert!(!failure.retryable);
        server.abort();
    }

    #[tokio::test]
    async fn https_stream_maps_oversize_and_space_errors() {
        let body = std::sync::Arc::new(b"0123456789".to_vec());
        let url = serve_once(std::sync::Arc::clone(&body), false).await;
        let dir = TempDir::new().unwrap();
        let mut config = ImageStoreConfig {
            max_download_bytes: 4,
            reserve_bytes: 0,
            ..ImageStoreConfig::default()
        };
        let client = build_client(&config).unwrap();
        let response = client.get(&url).send().await.unwrap();
        let err = stream_https_response(
            response,
            &dir.path().join("bundle.tar"),
            &sha256_digest(&body),
            &config,
            dir.path(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ImageErrorCode::ManifestInvalid);
        assert!(!err.retryable);

        let url = serve_once(std::sync::Arc::clone(&body), false).await;
        config.max_download_bytes = 1024;
        config.reserve_bytes = u64::MAX;
        let client = build_client(&config).unwrap();
        let response = client.get(&url).send().await.unwrap();
        let err = stream_https_response(
            response,
            &dir.path().join("bundle2.tar"),
            &sha256_digest(&body),
            &config,
            dir.path(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ImageErrorCode::StoreFull);
        assert!(err.retryable);
    }

    #[test]
    fn accepts_oras_style_config_data_descriptor_and_rejects_bad_data() {
        let layer = b"tar-bytes";
        let layer_digest = sha256_digest(layer);
        let manifest_with = |data: &str| {
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "artifactType": "application/vnd.husker.boot-bundle.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.empty.v1+json",
                    "digest": EMPTY_CONFIG_DIGEST,
                    "size": 2,
                    "data": data,
                    "artifactType": "application/vnd.example.ignored"
                },
                "layers": [{
                    "mediaType": "application/vnd.husker.boot-bundle.v1.tar",
                    "digest": layer_digest,
                    "size": layer.len(),
                    "platform": {"os": "linux", "architecture": "amd64"}
                }]
            }))
            .unwrap()
        };
        let parsed = parse_bundle_manifest(&manifest_with("e30="), 1024).unwrap();
        assert_eq!(parsed, (layer_digest.clone(), layer.len() as u64));
        assert_eq!(
            parse_bundle_manifest(&manifest_with("eXt4"), 1024)
                .unwrap_err()
                .code,
            ImageErrorCode::DigestMismatch
        );
        assert_eq!(
            parse_bundle_manifest(&manifest_with("!!!"), 1024)
                .unwrap_err()
                .code,
            ImageErrorCode::ManifestInvalid
        );
    }

    #[test]
    fn parses_bearer_and_basic_challenges() {
        let bearer = parse_www_authenticate(
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:a/b:pull""#,
        )
        .unwrap();
        assert_eq!(bearer.scheme, "bearer");
        assert_eq!(bearer.realm.as_deref(), Some("https://auth.example/token"));
        assert_eq!(bearer.service.as_deref(), Some("registry.example"));
        assert_eq!(bearer.scope.as_deref(), Some("repository:a/b:pull"));

        let basic = parse_www_authenticate("Basic realm=\"registry\"").unwrap();
        assert_eq!(basic.scheme, "basic");
        assert_eq!(basic.realm.as_deref(), Some("registry"));
        assert!(basic.service.is_none());

        assert!(parse_www_authenticate("   ").is_none());
    }

    #[test]
    fn redirect_policy_rejects_downgrade_and_unlisted_hosts() {
        let settings = RedirectSettings {
            max_redirects: 5,
            allowed_registries: vec!["ghcr.io".into()],
            allowed_https_origins: Vec::new(),
            allowed_redirect_hosts: Vec::new(),
            allow_public_pulls: false,
        };
        let previous = Url::parse("https://ghcr.io/v2/a/b/blobs/sha256:1").unwrap();
        assert!(redirect_allowed(
            &previous,
            &Url::parse("https://ghcr.io/other").unwrap(),
            &settings
        ));
        assert!(!redirect_allowed(
            &previous,
            &Url::parse("http://ghcr.io/other").unwrap(),
            &settings
        ));
        assert!(!redirect_allowed(
            &previous,
            &Url::parse("https://evil.example/blob").unwrap(),
            &settings
        ));
        assert!(!redirect_allowed(
            &previous,
            &Url::parse("http://169.254.169.254/latest/meta-data").unwrap(),
            &settings
        ));
    }

    #[test]
    fn redirect_policy_allows_explicit_cdn_and_public_mode() {
        let settings = RedirectSettings {
            max_redirects: 5,
            allowed_registries: vec!["ghcr.io".into()],
            allowed_https_origins: Vec::new(),
            allowed_redirect_hosts: vec!["cdn.example".into()],
            allow_public_pulls: false,
        };
        let previous = Url::parse("https://ghcr.io/v2/a/b/blobs/sha256:1").unwrap();
        assert!(redirect_allowed(
            &previous,
            &Url::parse("https://cdn.example/blob").unwrap(),
            &settings
        ));
        assert!(!redirect_allowed(
            &previous,
            &Url::parse("https://169.254.169.254/latest").unwrap(),
            &settings
        ));

        let public = RedirectSettings {
            allowed_registries: Vec::new(),
            allowed_https_origins: Vec::new(),
            allowed_redirect_hosts: Vec::new(),
            allow_public_pulls: true,
            max_redirects: 5,
        };
        assert!(redirect_allowed(
            &previous,
            &Url::parse("https://cdn.example/blob").unwrap(),
            &public
        ));
        assert!(!redirect_allowed(
            &previous,
            &Url::parse("https://127.0.0.1/blob").unwrap(),
            &public
        ));
        assert!(!redirect_allowed(
            &previous,
            &Url::parse("https://10.0.0.5/blob").unwrap(),
            &public
        ));
    }
}

#[tokio::test]
async fn slow_stream_within_idle_timeout_completes_past_total_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        for byte in *b"abc" {
            socket.write_all(&[byte]).await.unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
    });
    let mut config = ImageStoreConfig {
        request_timeout_secs: 1,
        connect_timeout_secs: 1,
        ..ImageStoreConfig::default()
    };
    config.max_download_bytes = 1024 * 1024;
    let client = build_client(&config).unwrap();
    let response = client
        .get(format!("http://{addr}/slow"))
        .send()
        .await
        .unwrap();
    let body = tokio::time::timeout(Duration::from_secs(5), response.bytes())
        .await
        .expect("slow stream should not be cut off by a total deadline")
        .unwrap();
    assert_eq!(&body[..], b"abc");
    server.abort();
}

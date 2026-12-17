//! Configuration for the worker boot-bundle image store and trust policies.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::bundle::sha256_digest;

fn default_max_redirects() -> usize {
    5
}
fn default_connect_timeout_secs() -> u64 {
    15
}
fn default_request_timeout_secs() -> u64 {
    300
}
fn default_pull_timeout_secs() -> u64 {
    3600
}
fn default_max_download_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}
fn default_max_extracted_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}
fn default_max_archive_entries() -> usize {
    16
}
fn default_reserve_bytes() -> u64 {
    256 * 1024 * 1024
}
fn default_retry_rate_limit_per_minute() -> u32 {
    6
}
fn default_local_issuer() -> String {
    "local-key".into()
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct RegistryCredential {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for RegistryCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryCredential")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgorithm {
    #[serde(alias = "ed25519", alias = "ED25519")]
    Ed25519,
    #[serde(alias = "ecdsa-p256", alias = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
}

impl KeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustKeyConfig {
    /// Identity recorded as `policy_checks[policy].subject`.
    pub subject: String,
    /// Identity issuer/source recorded as `policy_checks[policy].issuer`.
    #[serde(default = "default_local_issuer")]
    pub issuer: String,
    pub algorithm: KeyAlgorithm,
    /// Hex-encoded public key: 32 bytes for Ed25519, 65-byte uncompressed
    /// SEC1 point for ECDSA P-256.
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicyConfig {
    #[serde(default)]
    pub keys: Vec<TrustKeyConfig>,
}

impl TrustPolicyConfig {
    /// Canonical key ordering so the fingerprint does not depend on TOML list
    /// ordering or map iteration.
    fn canonical_json(&self, name: &str) -> Vec<u8> {
        let mut keys = self.keys.clone();
        keys.sort_by(|a, b| {
            (
                a.algorithm,
                a.subject.as_str(),
                a.issuer.as_str(),
                a.public_key.as_str(),
            )
                .cmp(&(
                    b.algorithm,
                    b.subject.as_str(),
                    b.issuer.as_str(),
                    b.public_key.as_str(),
                ))
        });
        let canonical = serde_json::json!({
            "name": name,
            "keys": keys,
        });
        serde_json::to_vec(&canonical).expect("canonical policy serializes")
    }

    pub fn fingerprint(&self, name: &str) -> String {
        sha256_digest(&self.canonical_json(name))
    }
}

/// Durable local configuration for the worker boot-bundle image store.
///
/// Registry credentials, URL allowlists, redirects, timeouts, size caps,
/// retry rate limits and named trust policies live here, never in request
/// bodies or image records.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ImageStoreConfig {
    /// Registry hosts allowed for `oci://` pulls. Empty defers to
    /// `allow_public_pulls`.
    pub allowed_registries: Vec<String>,
    /// HTTPS origins allowed for `https://` pulls, matching `scheme://host[:port]`.
    /// Empty defers to `allow_public_pulls`.
    pub allowed_https_origins: Vec<String>,
    /// Extra hosts that may receive HTTP redirects from registry/origin pulls
    /// (for example a registry blob CDN). The original registry/origin and the
    /// explicit allowlists above are always accepted.
    pub allowed_redirect_hosts: Vec<String>,
    /// Whether loopback registries/origins may be pulled when no explicit
    /// allowlist names them. Defaults to false so the image API cannot probe
    /// local services on an unconfigured worker.
    pub allow_loopback_pulls: bool,
    /// Whether non-loopback registries/origins (and redirects to public hosts)
    /// are permitted when no explicit allowlist is configured. Defaults to
    /// false so a worker refuses unconfigured public pulls/redirects.
    pub allow_public_pulls: bool,
    pub registry_credentials: BTreeMap<String, RegistryCredential>,
    pub allow_redirects: bool,
    pub max_redirects: usize,
    pub connect_timeout_secs: u64,
    /// Per-read idle timeout for registry and HTTPS responses (not a total
    /// download deadline), so large boot bundles can finish on slow links.
    pub request_timeout_secs: u64,
    /// Overall deadline for the network download phase of one pull. A server
    /// that trickles bytes within the idle timeout still fails this deadline.
    pub pull_timeout_secs: u64,
    pub max_download_bytes: u64,
    pub max_extracted_bytes: u64,
    pub max_archive_entries: usize,
    /// Minimum free bytes that must remain on the image-store filesystem before
    /// a fresh pull starts. A reserve larger than available space yields
    /// `507 store_full`.
    pub reserve_bytes: u64,
    /// Sliding one-minute cap on `ensure { retry: true }` fresh content pulls.
    pub retry_rate_limit_per_minute: u32,
    pub trust_policies: BTreeMap<String, TrustPolicyConfig>,
}

impl Default for ImageStoreConfig {
    fn default() -> Self {
        Self {
            allowed_registries: Vec::new(),
            allowed_https_origins: Vec::new(),
            allowed_redirect_hosts: Vec::new(),
            allow_loopback_pulls: false,
            allow_public_pulls: false,
            registry_credentials: BTreeMap::new(),
            allow_redirects: true,
            max_redirects: default_max_redirects(),
            connect_timeout_secs: default_connect_timeout_secs(),
            request_timeout_secs: default_request_timeout_secs(),
            pull_timeout_secs: default_pull_timeout_secs(),
            max_download_bytes: default_max_download_bytes(),
            max_extracted_bytes: default_max_extracted_bytes(),
            max_archive_entries: default_max_archive_entries(),
            reserve_bytes: default_reserve_bytes(),
            retry_rate_limit_per_minute: default_retry_rate_limit_per_minute(),
            trust_policies: BTreeMap::new(),
        }
    }
}

/// A validated trust key ready for signature verification.
#[derive(Debug, Clone)]
pub(crate) struct ParsedTrustKey {
    pub subject: String,
    pub issuer: String,
    pub algorithm: KeyAlgorithm,
    pub public_key: Vec<u8>,
}

pub(crate) fn valid_policy_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) fn parse_public_key(algorithm: KeyAlgorithm, hex_key: &str) -> Result<Vec<u8>, String> {
    if !hex_key.len().is_multiple_of(2) || !hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("public_key must be an even-length hex string".into());
    }
    let bytes = hex::decode(hex_key).map_err(|e| format!("public_key is not valid hex: {e}"))?;
    match algorithm {
        KeyAlgorithm::Ed25519 => {
            if bytes.len() != 32 {
                return Err("ed25519 public_key must be 32 bytes".into());
            }
        }
        KeyAlgorithm::EcdsaP256Sha256 => {
            if bytes.len() != 65 || bytes.first() != Some(&0x04) {
                return Err(
                    "ecdsa-p256-sha256 public_key must be a 65-byte uncompressed SEC1 point".into(),
                );
            }
        }
    }
    Ok(bytes)
}

impl ImageStoreConfig {
    /// Validate local policy and registry configuration. Called by the daemon
    /// before it starts serving so a malformed trust policy fails startup
    /// instead of silently becoming unusable.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_redirects == 0 && self.allow_redirects {
            return Err(
                "max_redirects must be greater than zero when redirects are allowed".into(),
            );
        }
        if self.connect_timeout_secs == 0
            || self.request_timeout_secs == 0
            || self.pull_timeout_secs == 0
        {
            return Err("image_store timeouts must be greater than zero".into());
        }
        if self.max_download_bytes == 0
            || self.max_extracted_bytes == 0
            || self.max_archive_entries == 0
        {
            return Err("image_store size limits must be greater than zero".into());
        }
        for (name, policy) in &self.trust_policies {
            if !valid_policy_name(name) {
                return Err(format!(
                    "invalid image trust policy name '{name}' (use 1-63 [A-Za-z0-9_-] characters)"
                ));
            }
            if policy.keys.is_empty() {
                return Err(format!(
                    "image trust policy '{name}' must configure at least one trusted key"
                ));
            }
            for key in &policy.keys {
                if key.subject.is_empty()
                    || key.subject.len() > 256
                    || key.subject.chars().any(char::is_control)
                {
                    return Err(format!(
                        "image trust policy '{name}' has an invalid key subject"
                    ));
                }
                if key.issuer.is_empty()
                    || key.issuer.len() > 256
                    || key.issuer.chars().any(char::is_control)
                {
                    return Err(format!(
                        "image trust policy '{name}' has an invalid key issuer"
                    ));
                }
                parse_public_key(key.algorithm, &key.public_key).map_err(|e| {
                    format!("image trust policy '{name}' key '{}': {e}", key.subject)
                })?;
            }
        }
        let mut seen_credential_hosts = std::collections::BTreeSet::new();
        for (registry, credential) in &self.registry_credentials {
            let canonical = match registry.trim() {
                "docker.io" | "index.docker.io" | "registry-1.docker.io" => "docker.io",
                other => other,
            };
            if !seen_credential_hosts.insert(canonical.to_ascii_lowercase()) {
                return Err(format!(
                    "image_store registry_credentials configures '{registry}' more than once after Docker Hub alias normalization"
                ));
            }
            if registry.is_empty()
                || registry.contains('/')
                || registry.chars().any(char::is_whitespace)
            {
                return Err(format!(
                    "invalid image_store registry_credentials host '{registry}'"
                ));
            }
            if credential.token.is_some()
                && (credential.username.is_some() || credential.password.is_some())
            {
                return Err(format!(
                    "image_store registry_credentials.{registry} sets both token and username/password"
                ));
            }
            if credential.username.is_some() != credential.password.is_some() {
                return Err(format!(
                    "image_store registry_credentials.{registry} must set both username and password"
                ));
            }
        }
        Ok(())
    }
}

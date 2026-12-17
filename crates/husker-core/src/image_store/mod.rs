//! Digest-pinned worker boot-bundle image store and trust-policy surface.

mod bundle;
mod config;
mod reference;
mod registry;
mod store;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::{HuskerCore, VmmBackend};
use serde::{Deserialize, Serialize};

pub use bundle::{BootFile, BootManifest};
pub use config::{
    ImageStoreConfig, KeyAlgorithm, RegistryCredential, TrustKeyConfig, TrustPolicyConfig,
};
pub(crate) use store::ImageStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageContentState {
    Pulling,
    Verifying,
    Present,
    Failed,
}

impl ImageContentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pulling => "pulling",
            Self::Verifying => "verifying",
            Self::Present => "present",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageErrorCode {
    DigestMismatch,
    ManifestInvalid,
    InvalidReference,
    RegistryAuth,
    RegistryNotFound,
    PullFailed,
    StoreFull,
    TrustDenied,
    TrustPolicyUnavailable,
    RetryRateLimited,
    ImageNotPresent,
    ImagePolicyUnverified,
    InvalidRequest,
}

impl ImageErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DigestMismatch => "digest_mismatch",
            Self::ManifestInvalid => "manifest_invalid",
            Self::InvalidReference => "invalid_reference",
            Self::RegistryAuth => "registry_auth",
            Self::RegistryNotFound => "registry_not_found",
            Self::PullFailed => "pull_failed",
            Self::StoreFull => "store_full",
            Self::TrustDenied => "trust_denied",
            Self::TrustPolicyUnavailable => "trust_policy_unavailable",
            Self::RetryRateLimited => "retry_rate_limited",
            Self::ImageNotPresent => "image_not_present",
            Self::ImagePolicyUnverified => "image_policy_unverified",
            Self::InvalidRequest => "invalid_request",
        }
    }

    pub(crate) fn from_record_code(code: &str) -> Self {
        match code {
            "digest_mismatch" => Self::DigestMismatch,
            "manifest_invalid" => Self::ManifestInvalid,
            "invalid_reference" => Self::InvalidReference,
            "registry_auth" => Self::RegistryAuth,
            "registry_not_found" => Self::RegistryNotFound,
            "store_full" => Self::StoreFull,
            _ => Self::PullFailed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFailure {
    pub code: ImageErrorCode,
    pub retryable: bool,
}

impl ImageFailure {
    pub fn body(&self) -> ImageErrorBody {
        ImageErrorBody {
            code: self.code.as_str().to_string(),
            retryable: self.retryable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ImageRecordError {
    pub code: String,
    pub retryable: bool,
}

impl ImageRecordError {
    pub fn body(&self) -> ImageErrorBody {
        ImageErrorBody {
            code: self.code.clone(),
            retryable: self.retryable,
        }
    }
}

/// The application error body shared by worker image endpoints:
/// `{"code": "...", "retryable": bool}` nested under `"error"` by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ImageErrorBody {
    pub code: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PolicyCheck {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl PolicyCheck {
    pub(crate) fn pending(policy_fingerprint: String, manifest_digest: String) -> Self {
        Self {
            state: "pending".into(),
            manifest_digest: Some(manifest_digest),
            subject: None,
            issuer: None,
            verified_at: None,
            policy_fingerprint: Some(policy_fingerprint),
            code: None,
        }
    }

    pub(crate) fn verified(
        policy_fingerprint: String,
        manifest_digest: String,
        subject: String,
        issuer: String,
    ) -> Self {
        Self {
            state: "verified".into(),
            manifest_digest: Some(manifest_digest),
            subject: Some(subject),
            issuer: Some(issuer),
            verified_at: Some(jiff::Timestamp::now().as_second()),
            policy_fingerprint: Some(policy_fingerprint),
            code: None,
        }
    }

    pub(crate) fn pending_with_code(
        policy_fingerprint: String,
        manifest_digest: String,
        code: &str,
    ) -> Self {
        let mut check = Self::pending(policy_fingerprint, manifest_digest);
        check.code = Some(code.into());
        check
    }

    pub(crate) fn failed(policy_fingerprint: String, manifest_digest: String) -> Self {
        Self {
            state: "failed".into(),
            manifest_digest: Some(manifest_digest),
            subject: None,
            issuer: None,
            verified_at: None,
            policy_fingerprint: Some(policy_fingerprint),
            code: Some(ImageErrorCode::TrustDenied.as_str().into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct StoredImageRecord {
    pub digest: String,
    pub reference: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ImageRecordError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_at: Option<i64>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pulled_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    pub in_use: u64,
    #[serde(default)]
    pub policy_checks: BTreeMap<String, PolicyCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ImageEnsureOutcome {
    /// Content present and the requested policy (if any) verified and current:
    /// HTTP 200 `{"state":"present","image":...}`.
    Ready(StoredImageRecord),
    /// Content or the requested policy check is pending: HTTP 202 with the
    /// current outer state (`pulling`/`verifying`).
    Pending {
        state: String,
        record: StoredImageRecord,
    },
    /// A stored content failure is being re-reported (HTTP 422, or 507 for
    /// `store_full`), with `state: "failed"` and the record.
    Failed {
        failure: ImageFailure,
        record: StoredImageRecord,
    },
    /// The cached content is present but the requested policy check failed:
    /// HTTP 422 `trust_denied` with `state: "present"` and the record.
    TrustDenied { record: StoredImageRecord },
    /// A request-level refusal with only the error envelope: `400`
    /// `invalid_reference`, `422` `trust_policy_unavailable`, or `429`
    /// `retry_rate_limited`.
    Rejected { failure: ImageFailure },
}

#[derive(Debug, Clone)]
pub struct ImageInventoryPage {
    pub images: Vec<StoredImageRecord>,
    pub next_cursor: Option<String>,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrunedImage {
    pub digest: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ImagePruneResult {
    pub dry_run: bool,
    pub removed: Vec<PrunedImage>,
    pub freed_bytes: u64,
    pub skipped_in_use: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedImagePaths {
    pub rootfs_path: std::path::PathBuf,
    pub kernel_path: std::path::PathBuf,
    pub initrd_path: Option<std::path::PathBuf>,
}

pub struct ImageReservation {
    pub(crate) store: Arc<ImageStore>,
    pub(crate) digest: String,
    pub(crate) paths: ResolvedImagePaths,
}

impl ImageReservation {
    pub fn paths(&self) -> &ResolvedImagePaths {
        &self.paths
    }
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Configured trust policy names only. Keys, roots and credentials never
    /// leave the daemon configuration.
    pub fn image_policy_names(&self) -> Vec<String> {
        self.image_store
            .config()
            .trust_policies
            .keys()
            .cloned()
            .collect()
    }

    fn decorate_image_record_with_counts(
        &self,
        mut record: StoredImageRecord,
        counts: &HashMap<String, u64>,
    ) -> StoredImageRecord {
        self.image_store.normalize_policy_checks(&mut record);
        record.in_use = counts.get(&record.digest).copied().unwrap_or(0);
        record
    }

    fn decorate_image_record(&self, record: StoredImageRecord) -> StoredImageRecord {
        let counts = self.image_store.in_use_counts(&self.state);
        self.decorate_image_record_with_counts(record, &counts)
    }

    /// Idempotently ensure a digest-pinned boot bundle is cached and, when a
    /// trust policy is requested, verified under that policy.
    pub async fn ensure_image(
        &self,
        reference: &str,
        trust_policy: Option<&str>,
        retry: bool,
    ) -> ImageEnsureOutcome {
        let outcome = self
            .image_store
            .ensure(reference, trust_policy, retry, &self.state)
            .await;
        let counts = self.image_store.in_use_counts(&self.state);
        match outcome {
            ImageEnsureOutcome::Ready(record) => {
                ImageEnsureOutcome::Ready(self.decorate_image_record_with_counts(record, &counts))
            }
            ImageEnsureOutcome::Pending { state, record } => ImageEnsureOutcome::Pending {
                state,
                record: self.decorate_image_record_with_counts(record, &counts),
            },
            ImageEnsureOutcome::Failed { failure, record } => ImageEnsureOutcome::Failed {
                failure,
                record: self.decorate_image_record_with_counts(record, &counts),
            },
            ImageEnsureOutcome::TrustDenied { record } => ImageEnsureOutcome::TrustDenied {
                record: self.decorate_image_record_with_counts(record, &counts),
            },
            ImageEnsureOutcome::Rejected { failure } => ImageEnsureOutcome::Rejected { failure },
        }
    }

    pub fn list_stored_images(&self, cursor: Option<&str>, limit: usize) -> ImageInventoryPage {
        let counts = self.image_store.in_use_counts(&self.state);
        let mut page = self.image_store.list(cursor, limit);
        for record in &mut page.images {
            self.image_store.normalize_policy_checks(record);
            record.in_use = counts.get(&record.digest).copied().unwrap_or(0);
        }
        page
    }

    pub fn get_stored_image(&self, digest: &str) -> Option<StoredImageRecord> {
        self.image_store
            .get(digest)
            .map(|record| self.decorate_image_record(record))
    }

    pub async fn prune_stored_images(
        &self,
        keep: &[String],
        min_age_secs: u64,
        dry_run: bool,
    ) -> ImagePruneResult {
        self.image_store
            .prune(keep, min_age_secs, dry_run, &self.state)
            .await
    }

    pub(crate) async fn reserve_image_for_create(
        &self,
        digest: &str,
        trust_policy: Option<&str>,
    ) -> Result<ImageReservation, ImageFailure> {
        self.image_store
            .reserve_for_create(digest, trust_policy)
            .await
    }
}

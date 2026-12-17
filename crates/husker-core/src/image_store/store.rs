//! On-disk content-addressed worker image store and its state machine.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::bundle::{BootManifest, BundleError, ExtractLimits, extract_boot_bundle};
use super::config::{ImageStoreConfig, ParsedTrustKey, parse_public_key};
use super::reference::{
    BundleTransport, ParsedBundleReference, matching_key, parse_pinned_reference, transport_allowed,
};
use super::registry::{self, CosignSignatureLayer};
use super::{
    ImageContentState, ImageEnsureOutcome, ImageErrorCode, ImageFailure, ImageInventoryPage,
    ImagePruneResult, ImageRecordError, ImageReservation, PolicyCheck, PrunedImage,
    ResolvedImagePaths, StoredImageRecord,
};
use crate::NamedLocks;

fn now_secs() -> i64 {
    jiff::Timestamp::now().as_second()
}

fn digest_dir_name(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(format!("sha256-{hex}"))
}

fn fsync_dir(path: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(path) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRecord {
    digest: String,
    reference: String,
    state: ImageContentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<ImageRecordError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failed_at: Option<i64>,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pulled_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<i64>,
    #[serde(default)]
    policy_checks: BTreeMap<String, PolicyCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest: Option<BootManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inner_manifest_digest: Option<String>,
}

impl StoredRecord {
    fn new_pulling(digest: String, reference: String) -> Self {
        Self {
            digest,
            reference,
            state: ImageContentState::Pulling,
            error: None,
            failed_at: None,
            size_bytes: 0,
            pulled_at: None,
            last_used_at: None,
            policy_checks: BTreeMap::new(),
            manifest: None,
            inner_manifest_digest: None,
        }
    }

    fn public(&self, root: &Path, in_use: u64) -> StoredImageRecord {
        let content_dir = digest_dir_name(&self.digest)
            .map(|name| root.join(name))
            .unwrap_or_else(|| root.join(&self.digest));
        let manifest = self.manifest.as_ref();
        StoredImageRecord {
            digest: self.digest.clone(),
            reference: self.reference.clone(),
            state: self.state.as_str().to_string(),
            error: self.error.clone(),
            failed_at: self.failed_at,
            size_bytes: self.size_bytes,
            pulled_at: self.pulled_at,
            last_used_at: self.last_used_at,
            in_use,
            policy_checks: self.policy_checks.clone(),
            rootfs_path: manifest.map(|m| {
                content_dir
                    .join(&m.rootfs.path)
                    .to_string_lossy()
                    .into_owned()
            }),
            rootfs_digest: manifest.map(|m| m.rootfs.digest.clone()),
            kernel_path: manifest.map(|m| {
                content_dir
                    .join(&m.kernel.path)
                    .to_string_lossy()
                    .into_owned()
            }),
            kernel_digest: manifest.map(|m| m.kernel.digest.clone()),
            initrd_path: manifest
                .and_then(|m| m.initrd.as_ref())
                .map(|i| content_dir.join(&i.path).to_string_lossy().into_owned()),
            initrd_digest: manifest
                .and_then(|m| m.initrd.as_ref())
                .map(|i| i.digest.clone()),
            inner_manifest_digest: self.inner_manifest_digest.clone(),
            marker: manifest.map(|m| m.marker.clone()),
            architecture: manifest.map(|m| m.architecture.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyOutcome {
    Verified,
    Denied,
    /// A registry/config error while fetching signature material; the check
    /// stays pending with the cause code so a later ensure retries.
    Transient(ImageErrorCode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyVerification {
    outcome: PolicyOutcome,
    fingerprint: String,
    subject: Option<String>,
    issuer: Option<String>,
}

pub(crate) struct ImageStore {
    root: PathBuf,
    config: ImageStoreConfig,
    policy_fingerprints: BTreeMap<String, String>,
    records: RwLock<BTreeMap<String, StoredRecord>>,
    locks: NamedLocks<String>,
    verification_in_flight: Mutex<HashSet<(String, String)>>,
    reservations: Mutex<BTreeMap<String, u64>>,
    retry_starts: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl ImageStore {
    pub(crate) fn new(
        root: PathBuf,
        config: ImageStoreConfig,
        state_store: &husker_state::StateStore,
    ) -> Self {
        let mut policy_fingerprints = BTreeMap::new();
        for (name, policy) in &config.trust_policies {
            policy_fingerprints.insert(name.clone(), policy.fingerprint(name));
        }
        let store = Self {
            root,
            config,
            policy_fingerprints,
            records: RwLock::new(BTreeMap::new()),
            locks: NamedLocks::new(),
            verification_in_flight: Mutex::new(HashSet::new()),
            reservations: Mutex::new(BTreeMap::new()),
            retry_starts: Mutex::new(HashMap::new()),
        };
        if let Err(error) = store.load_from_disk(state_store) {
            warn!(error = %error, path = %store.root.display(), "image store could not be fully loaded from disk");
        }
        store
    }

    pub(crate) fn config(&self) -> &ImageStoreConfig {
        &self.config
    }

    fn content_dir(&self, digest: &str) -> Option<PathBuf> {
        digest_dir_name(digest).map(|name| self.root.join(name))
    }

    fn partial_dir(&self, digest: &str) -> Option<PathBuf> {
        digest_dir_name(digest).map(|name| self.root.join("partial").join(name))
    }

    fn load_from_disk(&self, state_store: &husker_state::StateStore) -> std::io::Result<()> {
        fs::create_dir_all(&self.root)?;
        let partial_root = self.root.join("partial");
        if partial_root.exists() {
            // Pulls do not survive a daemon restart; their partial directories
            // are stale and must not be mistaken for content.
            let _ = fs::remove_dir_all(&partial_root);
        }
        let mut loaded = BTreeMap::new();
        let mut stale_dirs = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() || entry.file_name() == "partial" {
                continue;
            }
            let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let dir_digest = file_name
                .strip_prefix("sha256-")
                .map(|hex| format!("sha256:{hex}"));
            let parsed_record = fs::read(entry.path().join("record.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<StoredRecord>(&bytes).ok())
                .filter(|record| digest_dir_name(&record.digest).as_deref() == Some(&file_name));
            let mut keep = false;
            if let Some(record) = parsed_record {
                let ready = entry.path().join("ready").is_file();
                match record.state {
                    ImageContentState::Present => {
                        if ready
                            && record.manifest.is_some()
                            && record_files_exist(&entry.path(), record.manifest.as_ref().unwrap())
                        {
                            loaded.insert(record.digest.clone(), record);
                            keep = true;
                        } else if external_ref_count(&self.root, &record.digest, state_store) > 0 {
                            // A present record lost its ready marker or a file
                            // while VMs/pools still reference this directory:
                            // keep the files and expose a failed record for
                            // prune to clean up once unused.
                            let _ = fs::remove_file(entry.path().join("ready"));
                            let mut failed = record;
                            failed.state = ImageContentState::Failed;
                            failed.error = Some(ImageRecordError {
                                code: ImageErrorCode::PullFailed.as_str().into(),
                                retryable: true,
                            });
                            failed.failed_at = Some(now_secs());
                            failed.manifest = None;
                            failed.inner_manifest_digest = None;
                            failed.policy_checks.clear();
                            let _ = self.persist_failed(&failed);
                            loaded.insert(failed.digest.clone(), failed);
                            keep = true;
                        }
                    }
                    ImageContentState::Failed => {
                        let _ = fs::remove_file(entry.path().join("ready"));
                        loaded.insert(record.digest.clone(), record);
                        keep = true;
                    }
                    ImageContentState::Pulling | ImageContentState::Verifying => {
                        if external_ref_count(&self.root, &record.digest, state_store) > 0 {
                            keep = true;
                        }
                    }
                }
            } else if let Some(digest) = dir_digest.as_deref()
                && external_ref_count(&self.root, digest, state_store) > 0
            {
                keep = true;
            }
            if !keep && file_name.starts_with("sha256-") {
                stale_dirs.push(entry.path());
            }
        }
        for dir in stale_dirs {
            let _ = fs::remove_dir_all(&dir);
        }
        *self.records.write() = loaded;
        Ok(())
    }

    fn available_store_bytes(&self) -> Option<u64> {
        let mut cursor = self.root.as_path();
        loop {
            if cursor.exists() {
                return crate::available_bytes(cursor);
            }
            cursor = cursor.parent()?;
        }
    }

    fn reserve_satisfied(&self) -> bool {
        match self.available_store_bytes() {
            Some(available) => available >= self.config.reserve_bytes,
            // If the host cannot answer the free-space query, fail closed rather
            // than filling the filesystem.
            None => false,
        }
    }

    fn persist_record_in_dir(&self, dir: &Path, record: &StoredRecord) -> Result<(), ImageFailure> {
        fs::create_dir_all(dir).map_err(map_store_io)?;
        let bytes = serde_json::to_vec(record).map_err(|_| ImageFailure {
            code: ImageErrorCode::PullFailed,
            retryable: true,
        })?;
        let temp = dir.join(".record.json.tmp");
        {
            let mut file = fs::File::create(&temp).map_err(map_store_io)?;
            file.write_all(&bytes).map_err(map_store_io)?;
            file.sync_all().map_err(map_store_io)?;
        }
        fs::rename(&temp, dir.join("record.json")).map_err(map_store_io)?;
        fsync_dir(dir);
        Ok(())
    }

    fn persist_present(&self, record: &StoredRecord) -> Result<(), ImageFailure> {
        let dir = self.content_dir(&record.digest).ok_or(ImageFailure {
            code: ImageErrorCode::InvalidReference,
            retryable: false,
        })?;
        self.persist_record_in_dir(&dir, record)
    }

    fn persist_failed(&self, record: &StoredRecord) -> Result<(), ImageFailure> {
        let dir = self.content_dir(&record.digest).ok_or(ImageFailure {
            code: ImageErrorCode::InvalidReference,
            retryable: false,
        })?;
        self.persist_record_in_dir(&dir, record)
    }

    fn policy_fingerprint(&self, policy: &str) -> Option<&str> {
        self.policy_fingerprints.get(policy).map(String::as_str)
    }

    fn parse_policy_keys(&self, policy: &str) -> Option<Vec<ParsedTrustKey>> {
        let definition = self.config.trust_policies.get(policy)?;
        let mut keys = Vec::with_capacity(definition.keys.len());
        for key in &definition.keys {
            let public_key = parse_public_key(key.algorithm, &key.public_key).ok()?;
            keys.push(ParsedTrustKey {
                subject: key.subject.clone(),
                issuer: key.issuer.clone(),
                algorithm: key.algorithm,
                public_key,
            });
        }
        (!keys.is_empty()).then_some(keys)
    }

    fn reservation_count(&self, digest: &str) -> u64 {
        self.reservations.lock().get(digest).copied().unwrap_or(0)
    }

    fn retry_rate_available(&self, digest: &str) -> bool {
        let limit = self.config.retry_rate_limit_per_minute as usize;
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let mut history = self.retry_starts.lock();
        if let Some(entries) = history.get_mut(digest) {
            while entries
                .front()
                .is_some_and(|stamp| now.duration_since(*stamp) >= Duration::from_secs(60))
            {
                entries.pop_front();
            }
            if entries.is_empty() {
                history.remove(digest);
                return true;
            }
            return entries.len() < limit;
        }
        true
    }

    fn record_retry_start(&self, digest: &str) {
        if self.config.retry_rate_limit_per_minute == 0 {
            return;
        }
        self.retry_starts
            .lock()
            .entry(digest.to_string())
            .or_default()
            .push_back(Instant::now());
    }

    pub(crate) fn list(&self, cursor: Option<&str>, limit: usize) -> ImageInventoryPage {
        let records = self.records.read();
        let total = records.len();
        // Cursors are exclusive, so the next page starts after the last digest
        // returned by the previous full page.
        let start = match cursor {
            Some(cursor) => std::ops::Bound::Excluded(cursor.to_string()),
            None => std::ops::Bound::Unbounded,
        };
        let images: Vec<StoredImageRecord> = records
            .range((start, std::ops::Bound::Unbounded))
            .take(limit)
            .map(|(_, record)| record.public(&self.root, 0))
            .collect();
        let next_cursor = if images.len() == limit {
            images.last().and_then(|last| {
                records
                    .keys()
                    .any(|digest| digest.as_str() > last.digest.as_str())
                    .then(|| last.digest.clone())
            })
        } else {
            None
        };
        ImageInventoryPage {
            images,
            next_cursor,
            total,
        }
    }

    pub(crate) fn get(&self, digest: &str) -> Option<StoredImageRecord> {
        let records = self.records.read();
        records
            .get(digest)
            .map(|record| record.public(&self.root, 0))
    }

    /// Recompute policy check state in a public view: a saved check whose
    /// fingerprint no longer matches the daemon's current policy definition is
    /// stale and must not be advertised as verified.
    pub(crate) fn normalize_policy_checks(&self, record: &mut StoredImageRecord) {
        let digest = record.digest.clone();
        let policies: Vec<String> = record.policy_checks.keys().cloned().collect();
        for policy in policies {
            match self.policy_fingerprint(&policy) {
                Some(fingerprint) => {
                    if let Some(check) = record.policy_checks.get_mut(&policy)
                        && check.policy_fingerprint.as_deref() != Some(fingerprint)
                    {
                        *check = PolicyCheck::pending(fingerprint.to_string(), digest.clone());
                    }
                }
                None => {
                    record.policy_checks.remove(&policy);
                }
            }
        }
    }

    fn digest_for_path_in_store(
        &self,
        path: &str,
        dir_map: &HashMap<String, String>,
    ) -> Option<String> {
        let relative = Path::new(path).strip_prefix(&self.root).ok()?;
        let first = relative.components().next()?.as_os_str().to_str()?;
        dir_map.get(first).cloned()
    }

    /// Count in-use references for every record in one pass over state: VMs,
    /// hot pools, and in-flight creates. Used to decorate list pages without
    /// rescanning the state DB for each image.
    pub(crate) fn in_use_counts(
        &self,
        state_store: &husker_state::StateStore,
    ) -> HashMap<String, u64> {
        let records = self.records.read();
        let dir_map: HashMap<String, String> = records
            .keys()
            .filter_map(|digest| digest_dir_name(digest).map(|name| (name, digest.clone())))
            .collect();
        let mut counts: HashMap<String, u64> = records
            .keys()
            .map(|digest| (digest.clone(), self.reservation_count(digest)))
            .collect();
        drop(records);
        if let Ok(vms) = state_store.list_vms() {
            for vm in vms {
                let mut matched = HashSet::new();
                for path in [vm.rootfs_path.as_str(), vm.kernel_path.as_str()] {
                    if let Some(digest) = self.digest_for_path_in_store(path, &dir_map) {
                        matched.insert(digest);
                    }
                }
                for digest in matched {
                    *counts.entry(digest).or_default() += 1;
                }
            }
        }
        if let Ok(pools) = state_store.list_pools() {
            for pool in pools {
                let mut matched = HashSet::new();
                for path in [
                    Some(pool.rootfs_path.as_str()),
                    Some(pool.kernel_path.as_str()),
                    pool.initrd_path.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if let Some(digest) = self.digest_for_path_in_store(path, &dir_map) {
                        matched.insert(digest);
                    }
                }
                for digest in matched {
                    *counts.entry(digest).or_default() += 1;
                }
            }
        }
        counts
    }

    pub(crate) async fn ensure(
        self: &Arc<Self>,
        reference: &str,
        trust_policy: Option<&str>,
        retry: bool,
        state_store: &husker_state::StateStore,
    ) -> ImageEnsureOutcome {
        let parsed = match parse_pinned_reference(reference) {
            Ok(parsed) => parsed,
            Err(_) => {
                return ImageEnsureOutcome::Rejected {
                    failure: ImageFailure {
                        code: ImageErrorCode::InvalidReference,
                        retryable: false,
                    },
                };
            }
        };
        if !transport_allowed(&parsed, &self.config) {
            return ImageEnsureOutcome::Rejected {
                failure: ImageFailure {
                    code: ImageErrorCode::InvalidReference,
                    retryable: false,
                },
            };
        }
        if let Some(policy) = trust_policy
            && self.policy_fingerprint(policy).is_none()
        {
            return ImageEnsureOutcome::Rejected {
                failure: ImageFailure {
                    code: ImageErrorCode::TrustPolicyUnavailable,
                    retryable: false,
                },
            };
        }
        let digest = parsed.digest.clone();
        let digest_guard = self.locks.get(&digest).lock_owned().await;
        let current = self.records.read().get(&digest).cloned();
        let now = now_secs();

        match current {
            None => {
                if !self.reserve_satisfied() {
                    let mut failed =
                        StoredRecord::new_pulling(digest.clone(), reference.to_string());
                    failed.state = ImageContentState::Failed;
                    failed.error = Some(ImageRecordError {
                        code: ImageErrorCode::StoreFull.as_str().into(),
                        retryable: true,
                    });
                    failed.failed_at = Some(now);
                    // Recording the failure in memory matters most when the
                    // disk is full and persisting record.json may fail; GET must
                    // still report the failed record.
                    let _ = self.persist_failed(&failed);
                    self.records.write().insert(digest.clone(), failed.clone());
                    return ImageEnsureOutcome::Failed {
                        failure: ImageFailure {
                            code: ImageErrorCode::StoreFull,
                            retryable: true,
                        },
                        record: failed.public(&self.root, 0),
                    };
                }
                let mut record = StoredRecord::new_pulling(digest.clone(), reference.to_string());
                if let Some(policy) = trust_policy
                    && let Some(fingerprint) = self.policy_fingerprint(policy)
                {
                    record.policy_checks.insert(
                        policy.to_string(),
                        PolicyCheck::pending(fingerprint.to_string(), digest.clone()),
                    );
                }
                self.records.write().insert(digest.clone(), record.clone());
                drop(digest_guard);
                self.spawn_pull(digest, parsed, reference.to_string());
                ImageEnsureOutcome::Pending {
                    state: ImageContentState::Pulling.as_str().to_string(),
                    record: record.public(&self.root, 0),
                }
            }
            Some(record) if record.state == ImageContentState::Failed => {
                if !retry {
                    let failure = record
                        .error
                        .as_ref()
                        .map(|error| ImageFailure {
                            code: ImageErrorCode::from_record_code(&error.code),
                            retryable: error.retryable,
                        })
                        .unwrap_or(ImageFailure {
                            code: ImageErrorCode::PullFailed,
                            retryable: true,
                        });
                    return ImageEnsureOutcome::Failed {
                        failure,
                        record: record.public(&self.root, 0),
                    };
                }
                if !self.reserve_satisfied() {
                    let mut failed = record.clone();
                    failed.state = ImageContentState::Failed;
                    failed.error = Some(ImageRecordError {
                        code: ImageErrorCode::StoreFull.as_str().into(),
                        retryable: true,
                    });
                    failed.failed_at = Some(now);
                    let _ = self.persist_failed(&failed);
                    self.records.write().insert(digest.clone(), failed.clone());
                    return ImageEnsureOutcome::Failed {
                        failure: ImageFailure {
                            code: ImageErrorCode::StoreFull,
                            retryable: true,
                        },
                        record: failed.public(&self.root, 0),
                    };
                }
                if !self.retry_rate_available(&digest) {
                    return ImageEnsureOutcome::Rejected {
                        failure: ImageFailure {
                            code: ImageErrorCode::RetryRateLimited,
                            retryable: true,
                        },
                    };
                }
                if let Some(partial) = self.partial_dir(&digest) {
                    let _ = fs::remove_dir_all(partial);
                }
                // Keep any existing content directory: live VMs/pools may still
                // reference sibling files. The fresh pull extracts into
                // partial/ and commit_present atomically overwrites the verified
                // files in place (same digest means identical bytes), so no
                // referenced path disappears. A stale ready marker is cleared so
                // the new fill-in is observable.
                if let Some(content) = self.content_dir(&digest) {
                    let _ = fs::remove_file(content.join("ready"));
                }
                self.records.write().remove(&digest);
                self.record_retry_start(&digest);
                let mut fresh = StoredRecord::new_pulling(digest.clone(), reference.to_string());
                if let Some(policy) = trust_policy
                    && let Some(fingerprint) = self.policy_fingerprint(policy)
                {
                    fresh.policy_checks.insert(
                        policy.to_string(),
                        PolicyCheck::pending(fingerprint.to_string(), digest.clone()),
                    );
                }
                self.records.write().insert(digest.clone(), fresh.clone());
                drop(digest_guard);
                self.spawn_pull(digest, parsed, reference.to_string());
                ImageEnsureOutcome::Pending {
                    state: ImageContentState::Pulling.as_str().to_string(),
                    record: fresh.public(&self.root, 0),
                }
            }
            Some(record)
                if record.state == ImageContentState::Pulling
                    || record.state == ImageContentState::Verifying =>
            {
                let current = {
                    let mut records = self.records.write();
                    if let Some(stored) = records.get_mut(&digest)
                        && let Some(policy) = trust_policy
                        && let Some(fingerprint) = self.policy_fingerprint(policy)
                    {
                        stored
                            .policy_checks
                            .entry(policy.to_string())
                            .or_insert_with(|| {
                                PolicyCheck::pending(fingerprint.to_string(), digest.clone())
                            });
                    }
                    records.get(&digest).cloned()
                };
                let record = current.unwrap_or(record);
                ImageEnsureOutcome::Pending {
                    state: record.state.as_str().to_string(),
                    record: record.public(&self.root, 0),
                }
            }
            Some(mut record) => {
                // Present content.
                let Some(content_dir) = self.content_dir(&digest) else {
                    return ImageEnsureOutcome::Rejected {
                        failure: ImageFailure {
                            code: ImageErrorCode::InvalidReference,
                            retryable: false,
                        },
                    };
                };
                let manifest = record.manifest.as_ref();
                if !content_dir.join("ready").is_file()
                    || manifest.is_none()
                    || !record_files_exist(&content_dir, manifest.unwrap())
                {
                    let mut failed = record.clone();
                    failed.state = ImageContentState::Failed;
                    failed.error = Some(ImageRecordError {
                        code: ImageErrorCode::PullFailed.as_str().into(),
                        retryable: true,
                    });
                    failed.failed_at = Some(now);
                    failed.manifest = None;
                    failed.inner_manifest_digest = None;
                    failed.policy_checks.clear();
                    record = failed;
                    let in_use = self
                        .reservation_count(&digest)
                        .saturating_add(external_ref_count(&self.root, &digest, state_store));
                    if in_use == 0 {
                        let _ = fs::remove_dir_all(&content_dir);
                    } else {
                        // Live VMs/pools may still reference sibling files;
                        // leave cleanup to prune once the image is unused.
                        let _ = fs::remove_file(content_dir.join("ready"));
                    }
                    let _ = self.persist_failed(&record);
                    self.records.write().insert(digest.clone(), record.clone());
                    return ImageEnsureOutcome::Failed {
                        failure: ImageFailure {
                            code: ImageErrorCode::PullFailed,
                            retryable: true,
                        },
                        record: record.public(&self.root, 0),
                    };
                }

                let Some(policy) = trust_policy else {
                    record.last_used_at = Some(now);
                    let _ = self.persist_present(&record);
                    self.records.write().insert(digest.clone(), record.clone());
                    return ImageEnsureOutcome::Ready(record.public(&self.root, 0));
                };
                let Some(fingerprint) = self.policy_fingerprint(policy).map(str::to_string) else {
                    return ImageEnsureOutcome::Rejected {
                        failure: ImageFailure {
                            code: ImageErrorCode::TrustPolicyUnavailable,
                            retryable: false,
                        },
                    };
                };
                let check = record.policy_checks.get(policy).cloned();
                let verified_current = check.as_ref().is_some_and(|check| {
                    check.state == "verified"
                        && check.policy_fingerprint.as_deref() == Some(fingerprint.as_str())
                });
                if verified_current && !retry {
                    record.last_used_at = Some(now);
                    let _ = self.persist_present(&record);
                    self.records.write().insert(digest.clone(), record.clone());
                    return ImageEnsureOutcome::Ready(record.public(&self.root, 0));
                }
                if verified_current && retry {
                    // Re-verify cached content under the verified check without
                    // replacing it with pending, so creates remain usable while
                    // the re-check runs and a transient registry error leaves the
                    // previously verified state intact.
                    record.last_used_at = Some(now);
                    let _ = self.persist_present(&record);
                    self.records.write().insert(digest.clone(), record.clone());
                    self.start_policy_verification(&digest, policy);
                    return ImageEnsureOutcome::Pending {
                        state: ImageContentState::Verifying.as_str().to_string(),
                        record: record.public(&self.root, 0),
                    };
                }
                let failed_current = check.as_ref().is_some_and(|check| {
                    check.state == "failed"
                        && check.policy_fingerprint.as_deref() == Some(fingerprint.as_str())
                });
                if failed_current && !retry {
                    // Report the current stored policy result without looping,
                    // while starting a background re-check so a fixed signature
                    // can become usable on the next observation.
                    record.last_used_at = Some(now);
                    let _ = self.persist_present(&record);
                    self.records.write().insert(digest.clone(), record.clone());
                    self.start_policy_verification(&digest, policy);
                    return ImageEnsureOutcome::TrustDenied {
                        record: record.public(&self.root, 0),
                    };
                }
                record.last_used_at = Some(now);
                record.policy_checks.insert(
                    policy.to_string(),
                    PolicyCheck::pending(fingerprint, digest.clone()),
                );
                let _ = self.persist_present(&record);
                self.records.write().insert(digest.clone(), record.clone());
                self.start_policy_verification(&digest, policy);
                ImageEnsureOutcome::Pending {
                    state: ImageContentState::Verifying.as_str().to_string(),
                    record: record.public(&self.root, 0),
                }
            }
        }
    }

    fn spawn_pull(
        self: &Arc<Self>,
        digest: String,
        parsed: ParsedBundleReference,
        reference: String,
    ) {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            store.run_pull(digest, parsed, reference).await;
        });
    }

    fn start_policy_verification(self: &Arc<Self>, digest: &str, policy: &str) {
        let key = (digest.to_string(), policy.to_string());
        {
            let mut in_flight = self.verification_in_flight.lock();
            if !in_flight.insert(key.clone()) {
                return;
            }
        }
        let store = Arc::clone(self);
        let digest = digest.to_string();
        let policy = policy.to_string();
        tokio::spawn(async move {
            let result = store.verify_policy(&digest, &policy).await;
            store
                .finish_policy_verification(&digest, &policy, result)
                .await;
        });
    }

    async fn verify_policy(&self, digest: &str, policy: &str) -> PolicyVerification {
        let fingerprint = self
            .policy_fingerprint(policy)
            .unwrap_or_default()
            .to_string();
        let denied = PolicyVerification {
            outcome: PolicyOutcome::Denied,
            fingerprint: fingerprint.clone(),
            subject: None,
            issuer: None,
        };
        let transient = |code: ImageErrorCode| PolicyVerification {
            outcome: PolicyOutcome::Transient(code),
            fingerprint: fingerprint.clone(),
            subject: None,
            issuer: None,
        };
        let Some(record) = self.records.read().get(digest).cloned() else {
            return denied;
        };
        let Ok(parsed) = parse_pinned_reference(&record.reference) else {
            return denied;
        };
        if !matches!(parsed.transport, BundleTransport::Oci { .. }) {
            return denied;
        }
        let Some(keys) = self.parse_policy_keys(policy) else {
            return denied;
        };
        let signatures = match registry::fetch_cosign_signatures(&parsed, &self.config).await {
            Ok(signatures) => signatures,
            Err(error)
                if matches!(
                    error.code,
                    ImageErrorCode::ManifestInvalid
                        | ImageErrorCode::DigestMismatch
                        | ImageErrorCode::InvalidReference
                ) =>
            {
                return denied;
            }
            Err(error) => return transient(error.code),
        };
        let expected_digest = digest.to_string();
        for CosignSignatureLayer { payload, signature } in signatures {
            let Ok(payload_json) = serde_json::from_slice::<serde_json::Value>(&payload) else {
                continue;
            };
            let bound_digest = payload_json
                .pointer("/critical/image/docker-manifest-digest")
                .and_then(|value| value.as_str());
            if bound_digest != Some(expected_digest.as_str()) {
                continue;
            }
            if let Some((subject, issuer)) = matching_key(&keys, &payload, &signature) {
                return PolicyVerification {
                    outcome: PolicyOutcome::Verified,
                    fingerprint,
                    subject: Some(subject),
                    issuer: Some(issuer),
                };
            }
        }
        denied
    }

    async fn finish_policy_verification(
        &self,
        digest: &str,
        policy: &str,
        result: PolicyVerification,
    ) {
        let guard = self.locks.get(digest).lock_owned().await;
        {
            let mut records = self.records.write();
            if let Some(record) = records.get_mut(digest)
                && record.state == ImageContentState::Present
            {
                let update = match result.outcome {
                    PolicyOutcome::Verified => Some(PolicyCheck::verified(
                        result.fingerprint.clone(),
                        digest.to_string(),
                        result.subject.unwrap_or_default(),
                        result.issuer.unwrap_or_default(),
                    )),
                    PolicyOutcome::Denied => Some(PolicyCheck::failed(
                        result.fingerprint.clone(),
                        digest.to_string(),
                    )),
                    PolicyOutcome::Transient(code) => {
                        // Keep a previously verified or failed result intact;
                        // for a pending check attach the transport/config cause
                        // so the operator can see why verification did not
                        // complete.
                        if record
                            .policy_checks
                            .get(policy)
                            .is_some_and(|check| check.state == "pending")
                        {
                            Some(PolicyCheck::pending_with_code(
                                result.fingerprint.clone(),
                                digest.to_string(),
                                code.as_str(),
                            ))
                        } else {
                            None
                        }
                    }
                };
                if let Some(check) = update {
                    record.policy_checks.insert(policy.to_string(), check);
                    if let Err(error) = self.persist_present(record) {
                        warn!(digest, policy, error = ?error.code, "could not persist policy check");
                    }
                }
            }
        }
        self.verification_in_flight
            .lock()
            .remove(&(digest.to_string(), policy.to_string()));
        drop(guard);
    }

    async fn run_pull(
        self: &Arc<Self>,
        digest: String,
        parsed: ParsedBundleReference,
        reference: String,
    ) {
        let Some(partial) = self.partial_dir(&digest) else {
            return;
        };
        let result = self.run_pull_inner(&digest, &parsed, &partial).await;
        match result {
            Ok(manifest) => {
                if let Err(failure) = self
                    .commit_present(&digest, reference, manifest, &partial)
                    .await
                {
                    self.commit_failure(&digest, failure).await;
                }
            }
            Err(failure) => {
                self.commit_failure(&digest, failure).await;
            }
        }
    }

    async fn run_pull_inner(
        &self,
        digest: &str,
        parsed: &ParsedBundleReference,
        partial: &Path,
    ) -> Result<BootManifest, ImageFailure> {
        let _ = fs::remove_dir_all(partial);
        fs::create_dir_all(partial).map_err(map_store_io)?;
        let layer_path = partial.join("bundle.tar");
        let download = async {
            match &parsed.transport {
                BundleTransport::Oci { .. } => {
                    registry::pull_oci_bundle(parsed, &layer_path, &self.config, &self.root).await
                }
                BundleTransport::Https { .. } => {
                    registry::pull_https_bundle(parsed, &layer_path, &self.config, &self.root).await
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(self.config.pull_timeout_secs), download)
            .await
            .map_err(|_| ImageFailure {
                code: ImageErrorCode::PullFailed,
                retryable: true,
            })??;
        {
            let mut records = self.records.write();
            if let Some(record) = records.get_mut(digest) {
                record.state = ImageContentState::Verifying;
            }
        }
        let extract_dir = partial.join("image");
        let _ = fs::remove_dir_all(&extract_dir);
        let limits = ExtractLimits {
            max_entries: self.config.max_archive_entries,
            max_extracted_bytes: self.config.max_extracted_bytes,
        };
        let layer_for_task = layer_path.clone();
        let extract_for_task = extract_dir.clone();
        let manifest = tokio::task::spawn_blocking(move || {
            extract_boot_bundle(&layer_for_task, &extract_for_task, limits)
        })
        .await
        .map_err(|_| ImageFailure {
            code: ImageErrorCode::PullFailed,
            retryable: true,
        })?
        .map_err(map_bundle_error)?;
        let _ = fs::remove_file(&layer_path);
        if !extract_dir.exists() {
            return Err(ImageFailure {
                code: ImageErrorCode::PullFailed,
                retryable: true,
            });
        }
        Ok(manifest)
    }

    async fn commit_present(
        self: &Arc<Self>,
        digest: &str,
        reference: String,
        manifest: BootManifest,
        partial: &Path,
    ) -> Result<(), ImageFailure> {
        let extract_dir = partial.join("image");
        let Some(content_dir) = self.content_dir(digest) else {
            return Err(ImageFailure {
                code: ImageErrorCode::InvalidReference,
                retryable: false,
            });
        };
        let guard = self.locks.get(digest).lock_owned().await;
        // Never overwrite an already-ready present image for the same digest.
        if content_dir.join("ready").is_file() {
            let _ = fs::remove_dir_all(&extract_dir);
            let _ = fs::remove_dir_all(partial);
            if let Ok(bytes) = fs::read(content_dir.join("record.json"))
                && let Ok(existing) = serde_json::from_slice::<StoredRecord>(&bytes)
                && existing.state == ImageContentState::Present
                && existing.manifest.is_some()
                && record_files_exist(&content_dir, existing.manifest.as_ref().unwrap())
            {
                self.records.write().insert(digest.to_string(), existing);
                drop(guard);
                self.start_pending_policy_verifications(digest);
                return Ok(());
            }
            return Err(ImageFailure {
                code: ImageErrorCode::PullFailed,
                retryable: true,
            });
        }
        let now = now_secs();
        let size_bytes = manifest
            .rootfs
            .size_bytes
            .saturating_add(manifest.kernel.size_bytes)
            .saturating_add(manifest.initrd.as_ref().map_or(0, |i| i.size_bytes));
        let mut record =
            self.records.read().get(digest).cloned().unwrap_or_else(|| {
                StoredRecord::new_pulling(digest.to_string(), reference.clone())
            });
        let inherited_checks = std::mem::take(&mut record.policy_checks);
        let mut policy_checks = BTreeMap::new();
        for (policy, check) in inherited_checks {
            if self.policy_fingerprint(&policy).is_some() && check.state == "pending" {
                policy_checks.insert(policy, check);
            }
        }
        let inner_manifest_digest = fs::read(extract_dir.join("manifest.json"))
            .ok()
            .map(|bytes| super::bundle::sha256_digest(&bytes));
        let record = StoredRecord {
            digest: digest.to_string(),
            reference,
            state: ImageContentState::Present,
            error: None,
            failed_at: None,
            size_bytes,
            pulled_at: Some(now),
            last_used_at: Some(now),
            policy_checks,
            manifest: Some(manifest),
            inner_manifest_digest,
        };
        if content_dir.exists() && !content_dir.is_dir() {
            return Err(ImageFailure {
                code: ImageErrorCode::PullFailed,
                retryable: true,
            });
        }
        fs::create_dir_all(&content_dir).map_err(map_store_io)?;
        merge_extracted_files(&extract_dir, &content_dir)?;
        self.persist_record_in_dir(&content_dir, &record)?;
        let ready = content_dir.join("ready");
        {
            let mut marker = fs::File::create_new(&ready).map_err(map_store_io)?;
            marker.write_all(b"1\n").map_err(map_store_io)?;
            marker.sync_all().map_err(map_store_io)?;
        }
        fsync_dir(&content_dir);
        if let Some(parent) = content_dir.parent() {
            fsync_dir(parent);
        }
        self.records.write().insert(digest.to_string(), record);
        let _ = fs::remove_dir_all(partial);
        drop(guard);
        self.start_pending_policy_verifications(digest);
        Ok(())
    }

    fn start_pending_policy_verifications(self: &Arc<Self>, digest: &str) {
        let pending: Vec<String> = self
            .records
            .read()
            .get(digest)
            .map(|record| {
                record
                    .policy_checks
                    .iter()
                    .filter(|(_, check)| check.state == "pending")
                    .map(|(policy, _)| policy.clone())
                    .collect()
            })
            .unwrap_or_default();
        for policy in pending {
            self.start_policy_verification(digest, &policy);
        }
    }

    async fn commit_failure(&self, digest: &str, failure: ImageFailure) {
        let Some(partial) = self.partial_dir(digest) else {
            return;
        };
        let guard = self.locks.get(digest).lock_owned().await;
        let _ = fs::remove_dir_all(&partial);
        let Some(content_dir) = self.content_dir(digest) else {
            return;
        };
        // Never turn an already-present verified image into a failure because a
        // concurrent redundant pull failed.
        if content_dir.join("ready").is_file() {
            if let Ok(bytes) = fs::read(content_dir.join("record.json"))
                && let Ok(existing) = serde_json::from_slice::<StoredRecord>(&bytes)
                && existing.state == ImageContentState::Present
                && existing.manifest.is_some()
                && record_files_exist(&content_dir, existing.manifest.as_ref().unwrap())
            {
                self.records.write().insert(digest.to_string(), existing);
                return;
            }
            // A ready marker with no valid present record (for example a
            // tampered or crashed directory) must not strand the record in a
            // non-terminal state. Keep files in place because live VMs/pools may
            // still reference them; prune removes the directory once unused.
            let _ = fs::remove_file(content_dir.join("ready"));
        }
        let reference = self
            .records
            .read()
            .get(digest)
            .map(|record| record.reference.clone())
            .unwrap_or_default();
        let now = now_secs();
        let mut failed = StoredRecord::new_pulling(digest.to_string(), reference);
        failed.state = ImageContentState::Failed;
        failed.error = Some(ImageRecordError {
            code: failure.code.as_str().to_string(),
            retryable: failure.retryable,
        });
        failed.failed_at = Some(now);
        let _ = self.persist_failed(&failed);
        self.records.write().insert(digest.to_string(), failed);
        drop(guard);
    }

    pub(crate) async fn prune(
        self: &Arc<Self>,
        keep: &[String],
        min_age_secs: u64,
        dry_run: bool,
        state_store: &husker_state::StateStore,
    ) -> ImagePruneResult {
        let keep_set: HashSet<&str> = keep.iter().map(String::as_str).collect();
        let now = now_secs();
        let digests: Vec<String> = self.records.read().keys().cloned().collect();
        let mut removed = Vec::new();
        let mut skipped_in_use = Vec::new();
        let mut freed_bytes = 0u64;

        for digest in digests {
            if keep_set.contains(digest.as_str()) {
                continue;
            }
            let _guard = self.locks.get(&digest).lock_owned().await;
            let Some(record) = self.records.read().get(&digest).cloned() else {
                continue;
            };
            if record.state == ImageContentState::Pulling
                || record.state == ImageContentState::Verifying
                || self
                    .verification_in_flight
                    .lock()
                    .iter()
                    .any(|(in_flight_digest, _)| in_flight_digest == &digest)
            {
                continue;
            }
            let in_use = self
                .reservation_count(&digest)
                .saturating_add(external_ref_count(&self.root, &digest, state_store));
            if in_use > 0 {
                skipped_in_use.push(digest.clone());
                continue;
            }
            let age_anchor = match record.state {
                ImageContentState::Present => record
                    .pulled_at
                    .unwrap_or(0)
                    .max(record.last_used_at.unwrap_or(0)),
                ImageContentState::Failed => record.failed_at.unwrap_or(0),
                _ => now,
            };
            let min_age = i64::try_from(min_age_secs).unwrap_or(i64::MAX);
            if now.saturating_sub(age_anchor) < min_age {
                continue;
            }
            let size_bytes = record.size_bytes;
            if !dry_run {
                if let Some(content_dir) = self.content_dir(&digest)
                    && fs::remove_dir_all(&content_dir).is_err()
                    && content_dir.exists()
                {
                    warn!(digest = %digest, "failed to remove image content directory");
                    continue;
                }
                if let Some(partial) = self.partial_dir(&digest) {
                    let _ = fs::remove_dir_all(partial);
                }
                self.records.write().remove(&digest);
                self.retry_starts.lock().remove(&digest);
            }
            removed.push(PrunedImage { digest, size_bytes });
            freed_bytes = freed_bytes.saturating_add(size_bytes);
        }
        ImagePruneResult {
            dry_run,
            removed,
            freed_bytes,
            skipped_in_use,
        }
    }

    pub(crate) async fn reserve_for_create(
        self: &Arc<Self>,
        digest: &str,
        trust_policy: Option<&str>,
    ) -> Result<ImageReservation, ImageFailure> {
        let guard = self.locks.get(digest).lock_owned().await;
        let records = self.records.read();
        let Some(record) = records.get(digest) else {
            return Err(ImageFailure {
                code: ImageErrorCode::ImageNotPresent,
                retryable: false,
            });
        };
        let Some(manifest) = record.manifest.as_ref() else {
            return Err(ImageFailure {
                code: ImageErrorCode::ImageNotPresent,
                retryable: false,
            });
        };
        let Some(content_dir) = self.content_dir(digest) else {
            return Err(ImageFailure {
                code: ImageErrorCode::ImageNotPresent,
                retryable: false,
            });
        };
        if record.state != ImageContentState::Present
            || !content_dir.join("ready").is_file()
            || !record_files_exist(&content_dir, manifest)
        {
            return Err(ImageFailure {
                code: ImageErrorCode::ImageNotPresent,
                retryable: false,
            });
        }
        if let Some(policy) = trust_policy {
            let current = self.policy_fingerprint(policy);
            let verified = record.policy_checks.get(policy).is_some_and(|check| {
                check.state == "verified"
                    && current.is_some()
                    && check.policy_fingerprint.as_deref() == current
            });
            if !verified {
                return Err(ImageFailure {
                    code: ImageErrorCode::ImagePolicyUnverified,
                    retryable: false,
                });
            }
        }
        *self
            .reservations
            .lock()
            .entry(digest.to_string())
            .or_insert(0) += 1;
        let paths = ResolvedImagePaths {
            rootfs_path: content_dir.join(&manifest.rootfs.path),
            kernel_path: content_dir.join(&manifest.kernel.path),
            initrd_path: manifest
                .initrd
                .as_ref()
                .map(|initrd| content_dir.join(&initrd.path)),
        };
        drop(records);
        // Persist last_used so prune's aging survives a restart even before the
        // next policy/ensure touch.
        let mut records = self.records.write();
        if let Some(record) = records.get_mut(digest) {
            record.last_used_at = Some(now_secs());
            let _ = self.persist_present(record);
        }
        drop(records);
        drop(guard);
        Ok(ImageReservation {
            store: Arc::clone(self),
            digest: digest.to_string(),
            paths,
        })
    }
}

fn merge_extracted_files(source: &Path, dest: &Path) -> Result<(), ImageFailure> {
    fs::create_dir_all(dest).map_err(map_store_io)?;
    for entry in fs::read_dir(source).map_err(map_store_io)? {
        let entry = entry.map_err(map_store_io)?;
        let file_type = entry.file_type().map_err(map_store_io)?;
        let target = dest.join(entry.file_name());
        if file_type.is_dir() {
            merge_extracted_files(&entry.path(), &target)?;
        } else if file_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(map_store_io)?;
            }
            // `rename` replaces the destination atomically on Unix, preserving
            // the path for live VMs while swapping in the verified bytes.
            fs::rename(entry.path(), &target).map_err(map_store_io)?;
        } else {
            return Err(ImageFailure {
                code: ImageErrorCode::ManifestInvalid,
                retryable: false,
            });
        }
    }
    Ok(())
}

fn map_store_io(error: std::io::Error) -> ImageFailure {
    #[cfg(unix)]
    let full = error.raw_os_error() == Some(libc::ENOSPC);
    #[cfg(not(unix))]
    let full = false;
    let _ = &error;
    if full {
        ImageFailure {
            code: ImageErrorCode::StoreFull,
            retryable: true,
        }
    } else {
        ImageFailure {
            code: ImageErrorCode::PullFailed,
            retryable: true,
        }
    }
}

fn map_bundle_error(error: BundleError) -> ImageFailure {
    match error {
        BundleError::ManifestInvalid(_) => ImageFailure {
            code: ImageErrorCode::ManifestInvalid,
            retryable: false,
        },
        BundleError::DigestMismatch(_) => ImageFailure {
            code: ImageErrorCode::DigestMismatch,
            retryable: false,
        },
        BundleError::Io(error) => map_store_io(error),
    }
}

fn record_files_exist(content_dir: &Path, manifest: &BootManifest) -> bool {
    let files = std::iter::once(&manifest.rootfs)
        .chain(std::iter::once(&manifest.kernel))
        .chain(manifest.initrd.iter());
    files.into_iter().all(|file| {
        content_dir
            .join(&file.path)
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() == file.size_bytes)
    })
}

impl Drop for ImageReservation {
    fn drop(&mut self) {
        let mut reservations = self.store.reservations.lock();
        if let Some(count) = reservations.get_mut(&self.digest) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                reservations.remove(&self.digest);
            }
        }
    }
}

/// Counts VMs and hot pools whose stored boot paths live inside the image's
/// content directory. Called under the per-digest lock during prune.
pub(crate) fn external_ref_count(
    root: &Path,
    digest: &str,
    state_store: &husker_state::StateStore,
) -> u64 {
    let Some(content_dir) = digest_dir_name(digest).map(|name| root.join(name)) else {
        return 0;
    };
    let references_dir = |path: &str| Path::new(path).starts_with(&content_dir);
    let mut count = 0u64;
    match state_store.list_vms() {
        Ok(vms) => {
            for vm in vms {
                if references_dir(&vm.rootfs_path) || references_dir(&vm.kernel_path) {
                    count = count.saturating_add(1);
                }
            }
        }
        Err(_) => return u64::MAX,
    }
    match state_store.list_pools() {
        Ok(pools) => {
            for pool in pools {
                if references_dir(&pool.rootfs_path)
                    || references_dir(&pool.kernel_path)
                    || pool.initrd_path.as_deref().is_some_and(references_dir)
                {
                    count = count.saturating_add(1);
                }
            }
        }
        Err(_) => return u64::MAX,
    }
    count
}

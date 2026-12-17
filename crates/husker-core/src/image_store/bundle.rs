//! Boot-bundle manifest validation and strict tar extraction.
//!
//! A worker boot bundle is a deterministic tar containing `manifest.json` and
//! the boot files it declares. Extraction is deliberately narrow: only regular
//! files at the declared relative paths are accepted, every physical size and
//! digest is verified while bytes are written, and no partial file is exposed
//! outside the caller's private staging directory.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum bytes of the inner `manifest.json` document.
pub const MAX_BUNDLE_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Maximum characters of the informational marker string.
const MAX_MARKER_CHARS: usize = 256;
/// Maximum length of one declared relative path.
const MAX_PATH_BYTES: usize = 240;

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("bundle manifest invalid: {0}")]
    ManifestInvalid(String),
    #[error("bundle digest mismatch: {0}")]
    DigestMismatch(String),
    #[error("bundle I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootFile {
    pub path: String,
    pub digest: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootManifest {
    pub schema: u32,
    pub os: String,
    pub architecture: String,
    pub rootfs: BootFile,
    pub kernel: BootFile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<BootFile>,
    pub marker: String,
}

/// Caps applied to one archive extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_entries: usize,
    pub max_extracted_bytes: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: 16,
            max_extracted_bytes: 16 * 1024 * 1024 * 1024,
        }
    }
}

/// Lowercase hex SHA-256 of `bytes`, prefixed with `sha256:`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Whether `digest` is a lowercase `sha256:<64 hex>` identifier.
pub fn valid_sha256_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// Validate and canonicalize a relative bundle path.
fn canonical_bundle_path(raw: &Path) -> Option<String> {
    if raw.as_os_str().is_empty() || raw.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str()?;
                if part.is_empty() || part.contains('\\') || part.chars().any(char::is_control) {
                    return None;
                }
                parts.push(part);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("/");
    (joined.len() <= MAX_PATH_BYTES).then_some(joined)
}

/// Architecture string used in boot-bundle manifests for this host.
pub fn bundle_host_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Parse the raw inner manifest strictly and check its schema invariants.
pub fn parse_boot_manifest(
    bytes: &[u8],
    limits: ExtractLimits,
) -> Result<BootManifest, BundleError> {
    let manifest: BootManifest = serde_json::from_slice(bytes)
        .map_err(|e| BundleError::ManifestInvalid(format!("invalid manifest.json: {e}")))?;
    validate_boot_manifest(manifest, limits)
}

/// Validate a decoded boot manifest and return its canonical form.
pub fn validate_boot_manifest(
    manifest: BootManifest,
    limits: ExtractLimits,
) -> Result<BootManifest, BundleError> {
    let invalid = |message: &str| BundleError::ManifestInvalid(message.to_string());
    if manifest.schema != 1 {
        return Err(invalid("unsupported bundle schema (expected 1)"));
    }
    if manifest.os != "linux" {
        return Err(invalid("bundle os must be linux"));
    }
    if !matches!(manifest.architecture.as_str(), "x64" | "arm64") {
        return Err(invalid("bundle architecture must be x64 or arm64"));
    }
    if manifest.architecture != bundle_host_architecture() {
        return Err(invalid(
            "bundle architecture does not match this worker host",
        ));
    }
    if manifest.marker.is_empty()
        || manifest.marker.len() > MAX_MARKER_CHARS
        || manifest.marker.chars().any(char::is_control)
    {
        return Err(invalid("bundle marker must be 1-256 printable characters"));
    }

    let mut manifest = manifest;
    let mut total = 0u64;
    let mut seen = std::collections::BTreeSet::new();
    let files = std::iter::once(&mut manifest.rootfs)
        .chain(std::iter::once(&mut manifest.kernel))
        .chain(manifest.initrd.iter_mut());
    for file in files {
        let raw_path = Path::new(&file.path);
        let canonical = canonical_bundle_path(raw_path)
            .ok_or_else(|| invalid("bundle path must be a relative path without '..'"))?;
        if canonical != file.path {
            return Err(invalid("bundle path must be in canonical relative form"));
        }
        if canonical.split('/').next().is_some_and(|first| {
            matches!(
                first,
                "manifest.json" | "ready" | "record.json" | ".record.json.tmp"
            )
        }) {
            return Err(invalid(
                "boot file path conflicts with image-store metadata",
            ));
        }
        if !valid_sha256_digest(&file.digest) {
            return Err(invalid(
                "boot file digest must be sha256:<64 lowercase hex>",
            ));
        }
        if file.size_bytes == 0 {
            return Err(invalid("boot file size_bytes must be greater than zero"));
        }
        if !seen.insert(canonical) {
            return Err(invalid("duplicate boot file path"));
        }
        total = total.saturating_add(file.size_bytes);
        if total > limits.max_extracted_bytes {
            return Err(invalid(
                "declared bundle files exceed the unpacked size limit",
            ));
        }
    }
    let paths: Vec<&String> = seen.iter().collect();
    for (index, first) in paths.iter().enumerate() {
        for second in paths.iter().skip(index + 1) {
            if second.starts_with(&format!("{first}/")) || first.starts_with(&format!("{second}/"))
            {
                return Err(invalid(
                    "declared bundle file paths must not be directory prefixes of each other",
                ));
            }
        }
    }
    Ok(manifest)
}

enum EntryRole {
    Manifest,
    Rootfs,
    Kernel,
    Initrd,
}

fn read_manifest_pass(
    archive_path: &Path,
    limits: ExtractLimits,
) -> Result<(BootManifest, Vec<u8>), BundleError> {
    let file = File::open(archive_path)?;
    let mut archive = tar::Archive::new(file);
    let mut entries = 0usize;
    let mut declared_total = 0u64;
    let mut manifest_bytes: Option<Vec<u8>> = None;

    for entry in archive.entries()? {
        let mut entry = entry?;
        entries += 1;
        if entries > limits.max_entries {
            return Err(BundleError::ManifestInvalid(
                "bundle contains more entries than allowed".into(),
            ));
        }
        if !matches!(entry.header().entry_type(), tar::EntryType::Regular) {
            return Err(BundleError::ManifestInvalid(
                "bundle entries must be regular files".into(),
            ));
        }
        let path = entry
            .path()
            .map_err(|e| BundleError::ManifestInvalid(format!("invalid tar entry path: {e}")))?;
        let Some(canonical) = canonical_bundle_path(&path) else {
            return Err(BundleError::ManifestInvalid(
                "bundle entry path is unsafe".into(),
            ));
        };
        let size = entry.size();
        if size > limits.max_extracted_bytes {
            return Err(BundleError::ManifestInvalid(
                "bundle entry exceeds the unpacked size limit".into(),
            ));
        }
        declared_total = declared_total.saturating_add(size);
        if declared_total
            > limits
                .max_extracted_bytes
                .saturating_add(MAX_BUNDLE_MANIFEST_BYTES)
        {
            return Err(BundleError::ManifestInvalid(
                "bundle entries exceed the unpacked size limit".into(),
            ));
        }
        if canonical == "manifest.json" {
            if manifest_bytes.is_some() {
                return Err(BundleError::ManifestInvalid(
                    "bundle contains more than one manifest.json".into(),
                ));
            }
            if size > MAX_BUNDLE_MANIFEST_BYTES {
                return Err(BundleError::ManifestInvalid(
                    "manifest.json is larger than allowed".into(),
                ));
            }
            let mut bytes = Vec::with_capacity(size.min(64 * 1024) as usize);
            (&mut entry)
                .take(MAX_BUNDLE_MANIFEST_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(BundleError::ManifestInvalid(
                    "manifest.json size does not match its tar header".into(),
                ));
            }
            manifest_bytes = Some(bytes);
        }
    }

    let bytes = manifest_bytes
        .ok_or_else(|| BundleError::ManifestInvalid("bundle is missing manifest.json".into()))?;
    let manifest = parse_boot_manifest(&bytes, limits)?;
    Ok((manifest, bytes))
}

/// Extract a boot bundle archive into a fresh `dest_dir`, validating the
/// manifest, every declared path, every entry type and every file digest.
///
/// The caller is responsible for putting `dest_dir` on the same filesystem as
/// its final destination and removing it on error. On success `dest_dir`
/// contains `manifest.json` and the declared boot files, and the returned
/// manifest is the validated inner manifest.
pub fn extract_boot_bundle(
    archive_path: &Path,
    dest_dir: &Path,
    limits: ExtractLimits,
) -> Result<BootManifest, BundleError> {
    let (manifest, manifest_bytes) = read_manifest_pass(archive_path, limits)?;
    fs::create_dir_all(dest_dir)?;

    {
        let manifest_path = dest_dir.join("manifest.json");
        let mut out = File::create_new(&manifest_path)?;
        out.write_all(&manifest_bytes)?;
        out.sync_all()?;
    }
    let manifest_digest = sha256_digest(&manifest_bytes);

    let file = File::open(archive_path)?;
    let mut archive = tar::Archive::new(file);
    let mut seen_manifest = false;
    let mut seen_rootfs = false;
    let mut seen_kernel = false;
    let mut seen_initrd = false;
    let mut extracted_bytes = 0u64;
    let mut entry_count = 0usize;

    for entry in archive.entries()? {
        let mut entry = entry?;
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(BundleError::ManifestInvalid(
                "bundle contains more entries than allowed".into(),
            ));
        }
        if !matches!(entry.header().entry_type(), tar::EntryType::Regular) {
            return Err(BundleError::ManifestInvalid(
                "bundle entries must be regular files".into(),
            ));
        }
        let raw_path = entry
            .path()
            .map_err(|e| BundleError::ManifestInvalid(format!("invalid tar entry path: {e}")))?;
        let canonical = canonical_bundle_path(&raw_path)
            .ok_or_else(|| BundleError::ManifestInvalid("bundle entry path is unsafe".into()))?;

        let (role, declared) = if canonical == "manifest.json" {
            (EntryRole::Manifest, None)
        } else if canonical == manifest.rootfs.path {
            (EntryRole::Rootfs, Some(&manifest.rootfs))
        } else if canonical == manifest.kernel.path {
            (EntryRole::Kernel, Some(&manifest.kernel))
        } else if manifest
            .initrd
            .as_ref()
            .is_some_and(|initrd| canonical == initrd.path)
        {
            (EntryRole::Initrd, manifest.initrd.as_ref())
        } else {
            return Err(BundleError::ManifestInvalid(format!(
                "bundle contains undeclared entry '{canonical}'"
            )));
        };

        match role {
            EntryRole::Manifest => {
                if seen_manifest {
                    return Err(BundleError::ManifestInvalid(
                        "bundle contains duplicate manifest.json".into(),
                    ));
                }
                if entry.size() != manifest_bytes.len() as u64 {
                    return Err(BundleError::DigestMismatch(
                        "manifest.json size differs from the parsed manifest".into(),
                    ));
                }
                let mut hasher = Sha256::new();
                let mut bytes = Vec::with_capacity(manifest_bytes.len());
                entry.read_to_end(&mut bytes)?;
                hasher.update(&bytes);
                if format!("sha256:{}", hex::encode(hasher.finalize())) != manifest_digest {
                    return Err(BundleError::DigestMismatch(
                        "manifest.json changed between passes".into(),
                    ));
                }
                seen_manifest = true;
            }
            EntryRole::Rootfs | EntryRole::Kernel | EntryRole::Initrd => {
                let declared = declared.expect("boot file role has descriptor");
                let flag = match role {
                    EntryRole::Rootfs => &mut seen_rootfs,
                    EntryRole::Kernel => &mut seen_kernel,
                    EntryRole::Initrd => &mut seen_initrd,
                    EntryRole::Manifest => unreachable!(),
                };
                if *flag {
                    return Err(BundleError::ManifestInvalid(format!(
                        "bundle contains duplicate entry '{}'",
                        declared.path
                    )));
                }
                if entry.size() != declared.size_bytes {
                    return Err(BundleError::DigestMismatch(format!(
                        "entry '{}' size does not match manifest",
                        declared.path
                    )));
                }
                *flag = true;
                let out_path = dest_dir.join(&declared.path);
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out = File::create_new(&out_path)?;
                let mut hasher = Sha256::new();
                let mut read_total = 0u64;
                let mut buffer = [0u8; 64 * 1024];
                loop {
                    let read = entry.read(&mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    read_total = read_total.saturating_add(read as u64);
                    extracted_bytes = extracted_bytes.saturating_add(read as u64);
                    if read_total > declared.size_bytes
                        || extracted_bytes > limits.max_extracted_bytes
                    {
                        return Err(BundleError::DigestMismatch(format!(
                            "entry '{}' exceeded its declared size",
                            declared.path
                        )));
                    }
                    hasher.update(&buffer[..read]);
                    out.write_all(&buffer[..read])?;
                }
                if read_total != declared.size_bytes {
                    return Err(BundleError::DigestMismatch(format!(
                        "entry '{}' ended before its declared size",
                        declared.path
                    )));
                }
                let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
                if actual != declared.digest {
                    return Err(BundleError::DigestMismatch(format!(
                        "entry '{}' digest does not match manifest",
                        declared.path
                    )));
                }
                out.sync_all()?;
            }
        }
    }

    if !seen_manifest {
        return Err(BundleError::ManifestInvalid(
            "bundle is missing manifest.json".into(),
        ));
    }
    let required = [
        ("rootfs", &manifest.rootfs, seen_rootfs),
        ("kernel", &manifest.kernel, seen_kernel),
    ];
    for (name, file, seen) in required {
        if !seen {
            return Err(BundleError::ManifestInvalid(format!(
                "bundle is missing declared {name} file '{}'",
                file.path
            )));
        }
    }
    if let Some(initrd) = &manifest.initrd
        && !seen_initrd
    {
        return Err(BundleError::ManifestInvalid(format!(
            "bundle is missing declared initrd file '{}'",
            initrd.path
        )));
    }
    Ok(manifest)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::io::Write;

    pub(crate) fn build_bundle(
        files: &[(&str, &[u8])],
        manifest: &BootManifest,
        extra_entries: &[(&str, &[u8], u8)],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut out);
            let manifest_bytes = serde_json::to_vec(manifest).unwrap();
            append_regular(&mut builder, "manifest.json", &manifest_bytes);
            for (path, bytes) in files {
                append_regular(&mut builder, path, bytes);
            }
            for (path, bytes, kind) in extra_entries {
                let mut header = tar::Header::new_ustar();
                header.set_path(path).unwrap();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_mtime(0);
                header.set_entry_type(tar::EntryType::new(*kind));
                header.set_cksum();
                builder.append(&header, *bytes).unwrap();
            }
            builder.finish().unwrap();
        }
        out
    }

    fn append_regular(builder: &mut tar::Builder<&mut Vec<u8>>, path: &str, bytes: &[u8]) {
        let mut header = tar::Header::new_ustar();
        header.set_path(path).unwrap();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder.append(&header, bytes).unwrap();
    }

    pub(crate) fn sample_manifest(rootfs: &[u8], kernel: &[u8]) -> BootManifest {
        BootManifest {
            schema: 1,
            os: "linux".into(),
            architecture: bundle_host_architecture().into(),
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
        }
    }

    pub(crate) fn write_archive(bytes: &[u8], dir: &Path) -> std::path::PathBuf {
        let path = dir.join("bundle.tar");
        let mut file = File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        path
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn extracts_valid_bundle_and_verifies_files() {
        let dir = tempdir().unwrap();
        let rootfs = b"rootfs-bytes";
        let kernel = b"kernel-bytes";
        let manifest = sample_manifest(rootfs, kernel);
        let bytes = build_bundle(
            &[("disk/rootfs.ext4", rootfs), ("boot/vmlinux", kernel)],
            &manifest,
            &[],
        );
        let archive = write_archive(&bytes, dir.path());
        let dest = dir.path().join("out");
        let parsed = extract_boot_bundle(&archive, &dest, ExtractLimits::default()).unwrap();
        assert_eq!(parsed, manifest);
        assert_eq!(fs::read(dest.join("disk/rootfs.ext4")).unwrap(), rootfs);
        assert_eq!(fs::read(dest.join("boot/vmlinux")).unwrap(), kernel);
        assert!(!fs::read(dest.join("manifest.json")).unwrap().is_empty());
    }

    #[test]
    fn rejects_unknown_manifest_fields_and_bad_schema() {
        let limits = ExtractLimits::default();
        let raw = br#"{"schema":1,"os":"linux","architecture":"x64","rootfs":{"path":"disk/rootfs.ext4","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size_bytes":1},"kernel":{"path":"boot/vmlinux","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size_bytes":1},"marker":"m","extra":true}"#;
        assert!(matches!(
            parse_boot_manifest(raw, limits),
            Err(BundleError::ManifestInvalid(_))
        ));
        let mut manifest = sample_manifest(b"r", b"k");
        manifest.schema = 2;
        assert!(validate_boot_manifest(manifest, limits).is_err());
        let mut manifest = sample_manifest(b"r", b"k");
        manifest.os = "macos".into();
        assert!(validate_boot_manifest(manifest, limits).is_err());
        let mut manifest = sample_manifest(b"r", b"k");
        manifest.architecture = if bundle_host_architecture() == "x64" {
            "arm64".into()
        } else {
            "x64".into()
        };
        assert!(matches!(
            validate_boot_manifest(manifest, limits),
            Err(BundleError::ManifestInvalid(_))
        ));
        let mut manifest = sample_manifest(b"r", b"k");
        manifest.rootfs.path = "../rootfs".into();
        assert!(validate_boot_manifest(manifest, limits).is_err());
        let mut manifest = sample_manifest(b"r", b"k");
        manifest.rootfs.digest = manifest.rootfs.digest.to_uppercase();
        assert!(validate_boot_manifest(manifest, limits).is_err());
    }

    #[test]
    fn rejects_reserved_paths_and_directory_prefix_conflicts() {
        let limits = ExtractLimits::default();
        for reserved in [
            "ready",
            "record.json",
            ".record.json.tmp",
            "manifest.json",
            "ready/rootfs.ext4",
            "record.json/kernel",
            "manifest.json/nested",
        ] {
            let mut manifest = sample_manifest(b"r", b"k");
            manifest.rootfs.path = reserved.into();
            assert!(
                matches!(
                    validate_boot_manifest(manifest, limits),
                    Err(BundleError::ManifestInvalid(_))
                ),
                "reserved path {reserved} must be refused"
            );
        }
        let mut manifest = sample_manifest(b"r", b"k");
        manifest.rootfs.path = "files".into();
        manifest.kernel.path = "files/boot".into();
        assert!(matches!(
            validate_boot_manifest(manifest, limits),
            Err(BundleError::ManifestInvalid(_))
        ));

        let dir = tempdir().unwrap();
        let rootfs = b"rootfs-bytes";
        let kernel = b"kernel-bytes";
        let mut manifest = sample_manifest(rootfs, kernel);
        manifest.rootfs.path = "ready".into();
        let bytes = build_bundle(
            &[("disk/rootfs.ext4", rootfs), ("boot/vmlinux", kernel)],
            &manifest,
            &[],
        );
        let archive = write_archive(&bytes, dir.path());
        assert!(matches!(
            extract_boot_bundle(&archive, &dir.path().join("out"), limits),
            Err(BundleError::ManifestInvalid(_))
        ));
    }

    #[test]
    fn rejects_symlink_extra_entry_and_digest_mismatch() {
        let dir = tempdir().unwrap();
        let rootfs = b"rootfs-bytes";
        let kernel = b"kernel-bytes";
        let manifest = sample_manifest(rootfs, kernel);

        let symlink = build_bundle(
            &[("disk/rootfs.ext4", rootfs), ("boot/vmlinux", kernel)],
            &manifest,
            &[("evil", b"", b'2')],
        );
        let symlink_path = dir.path().join("symlink.tar");
        fs::write(&symlink_path, symlink).unwrap();
        assert!(matches!(
            extract_boot_bundle(
                &symlink_path,
                &dir.path().join("o1"),
                ExtractLimits::default()
            ),
            Err(BundleError::ManifestInvalid(_))
        ));

        let extra = build_bundle(
            &[("disk/rootfs.ext4", rootfs), ("boot/vmlinux", kernel)],
            &manifest,
            &[("extra", b"x", b'0')],
        );
        let extra_path = dir.path().join("extra.tar");
        fs::write(&extra_path, extra).unwrap();
        assert!(matches!(
            extract_boot_bundle(
                &extra_path,
                &dir.path().join("o2"),
                ExtractLimits::default()
            ),
            Err(BundleError::ManifestInvalid(_))
        ));

        let mismatch = build_bundle(
            &[
                ("disk/rootfs.ext4", b"other-rootfs"),
                ("boot/vmlinux", kernel),
            ],
            &manifest,
            &[],
        );
        let mismatch_path = dir.path().join("mismatch.tar");
        fs::write(&mismatch_path, mismatch).unwrap();
        assert!(matches!(
            extract_boot_bundle(
                &mismatch_path,
                &dir.path().join("o3"),
                ExtractLimits::default()
            ),
            Err(BundleError::DigestMismatch(_))
        ));
    }
}

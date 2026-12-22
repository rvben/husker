#![cfg(all(target_os = "linux", feature = "linux-net"))]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use futures_util::StreamExt;

// `husker fork` overrides the host TAP and the vsock socket on `/snapshot/load`
// (`network_overrides`, 1.12.0, and `vsock_override`, 1.16.0). 1.16.2 is the
// first release without the restore defects `husker_vmm::firecracker::restore_warning`
// describes. A release refuses snapshots of another major format version (1.16.0
// and 1.16.1 write 10, 1.16.2 writes 11). The pin is only downloaded when a host
// has no Firecracker, so raising it strands no suspended VM.
pub const FIRECRACKER_VERSION: &str = "v1.16.2";

// SHA-256 of the pinned release tarballs, taken from the official per-asset
// `firecracker-v1.16.2-<arch>.tgz.sha256.txt` published on the GitHub release.
// The downloaded tarball is verified against these before it is extracted and
// executed as the hypervisor process for every VM. Update both when bumping
// FIRECRACKER_VERSION.
const FIRECRACKER_SHA256_X86_64: &str =
    "32e3cdcd4081f91fe2b024a266f57dcb3b4e5fec5033e0cb22467ad7f7820bda";
const FIRECRACKER_SHA256_AARCH64: &str =
    "751365040ca3dde7616c5a1d97cc1304674fae469ce02993104eab22f5961950";

/// Pinned tarball checksum for the current architecture, or `None` on an arch
/// Firecracker does not ship (in which case the download URL would 404 anyway).
fn expected_tarball_sha256() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some(FIRECRACKER_SHA256_X86_64),
        "aarch64" => Some(FIRECRACKER_SHA256_AARCH64),
        _ => None,
    }
}

fn binary_name() -> String {
    format!(
        "firecracker-{}-{}",
        FIRECRACKER_VERSION,
        std::env::consts::ARCH
    )
}

pub fn firecracker_download_url() -> String {
    format!(
        "https://github.com/firecracker-microvm/firecracker/releases/download/{v}/{n}.tgz",
        v = FIRECRACKER_VERSION,
        n = binary_name(),
    )
}

/// Download the pinned Firecracker release, verify it against the pinned
/// SHA-256, extract the `firecracker` binary, and install it at
/// `data_dir/bin/firecracker`. Returns the installed path.
pub async fn install(data_dir: &Path) -> Result<PathBuf> {
    let url = firecracker_download_url();
    let bin_dir = data_dir.join("bin");
    tokio::fs::create_dir_all(&bin_dir)
        .await
        .with_context(|| format!("creating {}", bin_dir.display()))?;
    let dest = bin_dir.join("firecracker");

    eprintln!("Downloading {url}");
    let response = crate::http::client(crate::http::HttpTimeouts::default())?
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !response.status().is_success() {
        return Err(anyhow!(
            "download failed: HTTP {} for {url}",
            response.status()
        ));
    }

    // Collect into memory — Firecracker tgz is ~2 MiB.
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("reading response chunk")?;
        anyhow::ensure!(
            body.len() as u64 + chunk.len() as u64 <= crate::archive::MAX_FIRECRACKER_ARCHIVE_BYTES,
            "firecracker download exceeds its size limit"
        );
        body.extend_from_slice(&chunk);
    }

    // Verify the download against the pinned checksum BEFORE extracting and
    // executing it. This binary becomes the hypervisor process for every VM, so a
    // substituted tarball (compromised release/CDN, or a MITM on a host with
    // broken TLS validation) must be rejected rather than run.
    let Some(expected) = expected_tarball_sha256() else {
        return Err(anyhow!(
            "no pinned firecracker checksum for architecture {}",
            std::env::consts::ARCH
        ));
    };
    let got = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&body);
        hex::encode(hasher.finalize())
    };
    if got != expected {
        return Err(anyhow!(
            "firecracker download checksum mismatch for {url}: expected {expected}, got {got}"
        ));
    }

    let binary = crate::archive::firecracker_binary(body, binary_name()).await?;
    // Publish only a completely validated executable. Replacing the directory
    // entry never follows a pre-existing destination symlink.
    let bin_dir_clone = bin_dir.clone();
    let dest_clone = dest.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::io::Write as _;
        let mut staged = tempfile::NamedTempFile::new_in(bin_dir_clone)?;
        staged.write_all(&binary)?;
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
        staged.as_file().sync_all()?;
        staged
            .persist(dest_clone)
            .context("installing firecracker executable")?;
        Ok(())
    })
    .await
    .context("installation task join")??;

    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_checksums_are_well_formed() {
        for sha in [FIRECRACKER_SHA256_X86_64, FIRECRACKER_SHA256_AARCH64] {
            assert_eq!(sha.len(), 64, "sha256 must be 64 hex chars: {sha}");
            assert!(
                sha.chars().all(|c| c.is_ascii_hexdigit()),
                "non-hex in {sha}"
            );
        }
    }

    #[test]
    fn the_pinned_release_restores_guests_reliably() {
        let mut parts = FIRECRACKER_VERSION
            .trim_start_matches('v')
            .split('.')
            .map(|part| part.parse().unwrap());
        let version = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        assert_eq!(husker_vmm::firecracker::restore_warning(version), None);
    }

    /// The end-to-end gates install their own Firecracker. A different release
    /// there would test something users do not run.
    #[test]
    fn the_end_to_end_gates_use_the_pinned_release() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/actions/kvm-host/action.yml");
        let action = std::fs::read_to_string(&path).unwrap();
        for line in [
            format!("FIRECRACKER_VERSION: {FIRECRACKER_VERSION}"),
            format!("FIRECRACKER_SHA256: {FIRECRACKER_SHA256_X86_64}"),
        ] {
            assert!(
                action.lines().any(|candidate| candidate.trim() == line),
                "{} lacks `{line}`",
                path.display()
            );
        }
    }

    #[test]
    fn expected_checksum_present_for_supported_arch() {
        // Firecracker ships x86_64 and aarch64 only; both must be pinned.
        if matches!(std::env::consts::ARCH, "x86_64" | "aarch64") {
            assert!(expected_tarball_sha256().is_some());
        }
    }
}

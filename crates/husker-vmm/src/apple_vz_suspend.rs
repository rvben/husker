//! Host-side bookkeeping for Apple VZ suspend/resume that needs no framework
//! calls: the hardware identity a restore must reproduce, the disk
//! fingerprints that detect a changed disk, the per-VM shape check, and the
//! 0600 slot file that carries all of it.
//!
//! `restoreMachineStateFrom` fails with an opaque "invalid argument" unless
//! the MAC address, machine identifier and device topology equal the saved
//! ones, and it reads the disk as it was at save time. So the slot stores the
//! full [`VmConfig`], the identity and the disk fingerprints, and restore
//! rebuilds the machine from them.

use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{BootMode, VmConfig, VmmError};

/// Hardware identity that must survive a save/restore cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VzIdentity {
    /// Colon-separated MAC address of the NAT NIC.
    pub mac: String,
    /// Hex of `VZGenericMachineIdentifier.dataRepresentation`.
    pub machine_id_hex: String,
}

impl VzIdentity {
    pub(crate) fn machine_id_bytes(&self) -> Result<Vec<u8>, VmmError> {
        decode_hex(&self.machine_id_hex).ok_or_else(|| {
            VmmError::InvalidConfig("saved machine identifier is not valid hex".into())
        })
    }

    pub(crate) fn from_parts(mac: String, machine_id: &[u8]) -> Self {
        Self {
            mac,
            machine_id_hex: encode_hex(machine_id),
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

/// Identity of a disk image's contents as far as the host can tell cheaply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DiskFingerprint {
    pub path: PathBuf,
    pub len: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
}

impl DiskFingerprint {
    pub(crate) fn of(path: &Path) -> Result<Self, VmmError> {
        let metadata = std::fs::metadata(path)
            .map_err(|e| VmmError::ProcessError(format!("stat disk {}: {e}", path.display())))?;
        Ok(Self {
            path: path.to_path_buf(),
            len: metadata.len(),
            mtime_secs: metadata.mtime(),
            mtime_nanos: metadata.mtime_nsec(),
        })
    }

    /// Error naming the disk when it no longer matches this fingerprint.
    pub(crate) fn verify(&self) -> Result<(), VmmError> {
        let now = Self::of(&self.path)?;
        if now != *self {
            return Err(VmmError::InvalidConfig(format!(
                "disk {} changed since the VM was suspended (saved {} bytes at {}.{:09}, now {} bytes at {}.{:09}); \
                 the saved memory no longer matches it",
                self.path.display(),
                self.len,
                self.mtime_secs,
                self.mtime_nanos,
                now.len,
                now.mtime_secs,
                now.mtime_nanos,
            )));
        }
        Ok(())
    }
}

/// The disks a VM config attaches, in attachment order.
pub(crate) fn config_disks(config: &VmConfig) -> Vec<&Path> {
    let mut disks = vec![config.rootfs_path.as_path()];
    disks.extend(config.volume_path.as_deref());
    disks.extend(config.seed_path.as_deref());
    disks
}

/// Why a VM of this shape can never be suspended, if so. Shapes the spike and
/// the end-to-end tests have not proven stay refused rather than risk a state
/// file that restores into a different machine.
pub(crate) fn shape_blocker(config: &VmConfig) -> Option<String> {
    let boot = match &config.boot {
        BootMode::DirectKernel => crate::BootKind::DirectKernel,
        BootMode::Efi { .. } => crate::BootKind::Efi,
        BootMode::MacOs { .. } => crate::BootKind::MacOs,
        BootMode::Uefi { .. } => crate::BootKind::Uefi,
    };
    crate::SuspendShape {
        boot,
        has_host_shares: !config.host_shares.is_empty(),
        has_volume: config.volume_path.is_some(),
    }
    .blocker(crate::BackendKind::AppleVz)
}

/// Everything a restore needs besides the VZ state file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SavedVz {
    pub config: VmConfig,
    pub identity: VzIdentity,
    pub disks: Vec<DiskFingerprint>,
}

impl SavedVz {
    /// Capture the saved description. Call after the state file is written, so
    /// the fingerprints describe the disks as the saved memory expects them.
    pub(crate) fn capture(config: VmConfig, identity: VzIdentity) -> Result<Self, VmmError> {
        let disks = config_disks(&config)
            .into_iter()
            .map(DiskFingerprint::of)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            config,
            identity,
            disks,
        })
    }

    pub(crate) fn verify_disks(&self) -> Result<(), VmmError> {
        self.disks.iter().try_for_each(DiskFingerprint::verify)
    }

    /// Write the slot file with mode 0600, replacing any previous one.
    pub(crate) fn write(&self, path: &Path) -> Result<(), VmmError> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| VmmError::ProcessError(format!("encode suspend config: {e}")))?;
        let _ = std::fs::remove_file(path);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| VmmError::ProcessError(format!("create {}: {e}", path.display())))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| VmmError::ProcessError(format!("write {}: {e}", path.display())))
    }

    pub(crate) fn read(path: &Path) -> Result<Self, VmmError> {
        let bytes = std::fs::read(path)
            .map_err(|e| VmmError::ProcessError(format!("read {}: {e}", path.display())))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            VmmError::InvalidConfig(format!("suspend config {} is corrupt: {e}", path.display()))
        })
    }
}

/// Restrict a file created by the framework to the owner.
pub(crate) fn restrict_to_owner(path: &Path) -> Result<(), VmmError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| VmmError::ProcessError(format!("chmod {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostShare;

    fn config(dir: &Path) -> VmConfig {
        VmConfig {
            requested_id: None,
            name: "t".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            kernel_path: dir.join("kernel"),
            rootfs_path: dir.join("rootfs.img"),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 3,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        }
    }

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes);
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("zz").is_none());
        assert!(decode_hex("é").is_none());
    }

    #[test]
    fn direct_kernel_without_extras_has_no_blocker() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(shape_blocker(&config(dir.path())), None);
    }

    #[test]
    fn unproven_shapes_name_their_reason() {
        let dir = tempfile::tempdir().unwrap();
        let mut efi = config(dir.path());
        efi.boot = BootMode::Efi {
            variable_store: dir.path().join("nvram"),
        };
        assert!(shape_blocker(&efi).unwrap().contains("EFI"));

        let mut shares = config(dir.path());
        shares.host_shares = vec![HostShare {
            host: dir.path().to_path_buf(),
            guest: "/mnt".into(),
            read_only: true,
            tag: "fs0".into(),
        }];
        assert!(shape_blocker(&shares).unwrap().contains("host mounts"));

        let mut volume = config(dir.path());
        volume.volume_path = Some(dir.path().join("vol.img"));
        assert!(shape_blocker(&volume).unwrap().contains("volume"));
    }

    #[test]
    fn fingerprint_detects_a_changed_disk_and_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("rootfs.img");
        std::fs::write(&disk, b"one").unwrap();
        let saved = DiskFingerprint::of(&disk).unwrap();
        saved.verify().unwrap();
        std::fs::write(&disk, b"three").unwrap();
        let error = saved.verify().unwrap_err().to_string();
        assert!(error.contains("rootfs.img"), "{error}");
        assert!(error.contains("changed"), "{error}");
    }

    #[test]
    fn saved_file_is_owner_only_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rootfs.img"), b"disk").unwrap();
        let saved = SavedVz::capture(
            config(dir.path()),
            VzIdentity::from_parts("02:11:22:33:44:55".into(), &[9, 8, 7]),
        )
        .unwrap();
        let path = dir.path().join("config.json");
        saved.write(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back = SavedVz::read(&path).unwrap();
        assert_eq!(back.identity, saved.identity);
        assert_eq!(back.identity.machine_id_bytes().unwrap(), [9, 8, 7]);
        assert_eq!(back.disks, saved.disks);
        back.verify_disks().unwrap();
        // Rewriting replaces the file and keeps the mode.
        saved.write(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn corrupt_saved_file_is_an_error_not_a_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(matches!(
            SavedVz::read(&path),
            Err(VmmError::InvalidConfig(_))
        ));
    }

    #[test]
    fn capture_fails_when_a_disk_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            SavedVz::capture(config(dir.path()), VzIdentity::from_parts("m".into(), &[])).is_err()
        );
    }
}

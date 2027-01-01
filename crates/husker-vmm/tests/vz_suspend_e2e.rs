//! Apple VZ suspend/resume on a real VM: the saved state restores into a
//! running guest, the slot files are owner-only, a corrupt state file fails
//! the restore instead of half-starting, a changed disk is refused with its
//! name, and the cold boot that core falls back to brings the VM back.
//!
//! Needs a real VM, so the test binary must carry the
//! `com.apple.security.virtualization` entitlement; run it through
//! `make test-vz-suspend-e2e-gated`, which signs it first.
#![cfg(target_os = "macos")]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use husker_vmm::apple_vz::AppleVzBackend;
use husker_vmm::{BootMode, RestoreTarget, SnapshotPaths, VmConfig, VmState, VmmBackend, VmmError};
use uuid::Uuid;

const GATE: &str = "HUSKER_RUN_VZ_SUSPEND_E2E";

fn required_path(var: &str) -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os(var).unwrap_or_else(|| panic!("{GATE}=1 also requires {var}")),
    );
    assert!(path.is_file(), "{var}={} is not a file", path.display());
    path
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

struct Fixture {
    backend: AppleVzBackend,
    config: VmConfig,
    _work: tempfile::TempDir,
    slot_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let kernel = required_path("HUSKER_VZ_KERNEL");
        let initrd = required_path("HUSKER_VZ_INITRD");
        let image = required_path("HUSKER_VZ_ROOTFS");
        let work = tempfile::tempdir().expect("tempdir");
        let rootfs = work.path().join("rootfs.ext4");
        std::fs::copy(&image, &rootfs).expect("clone the rootfs");
        let runtime = work.path().join("run");
        std::fs::create_dir(&runtime).unwrap();
        let slot_root = work.path().join("slots");
        std::fs::create_dir(&slot_root).unwrap();
        let config = VmConfig {
            requested_id: Some(Uuid::new_v4()),
            name: "vz-suspend-e2e".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            kernel_path: kernel,
            rootfs_path: rootfs,
            kernel_args: Some(husker_vmm::VZ_DIRECT_KERNEL_ARGS.into()),
            initrd_path: Some(initrd),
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
        };
        Self {
            backend: AppleVzBackend::new(runtime),
            config,
            _work: work,
            slot_root,
        }
    }

    fn target(&self) -> RestoreTarget {
        RestoreTarget::Resume {
            id: self.config.requested_id.unwrap(),
            name: self.config.name.clone(),
            vcpu_count: self.config.vcpu_count,
            mem_size_mib: self.config.mem_size_mib,
            vsock_cid: self.config.vsock_cid,
            private_rootfs: None,
        }
    }

    /// Boot, pause, save into a fresh slot, destroy: the daemon's suspend.
    async fn suspend_fresh(&self, label: &str) -> SnapshotPaths {
        let id = self.config.requested_id.unwrap();
        let selection = self
            .backend
            .select_backend_for_config(&self.config)
            .expect("select");
        self.backend
            .create_vm(selection, self.config.clone())
            .await
            .expect("boot");
        tokio::time::sleep(Duration::from_secs(3)).await;
        self.backend.suspend_support(id).await.expect("suspendable");
        self.backend.pause_vm(id).await.expect("pause");
        let slot_dir = self.slot_root.join(label);
        std::fs::create_dir(&slot_dir).unwrap();
        let slot = SnapshotPaths::in_dir(&slot_dir);
        let meta = self.backend.snapshot_vm(id, &slot).await.expect("save");
        assert_eq!(meta.backend, "apple_vz");
        self.backend.destroy_vm(id).await.expect("destroy");
        slot
    }
}

fn gated() -> bool {
    if std::env::var(GATE).as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipping: set {GATE}=1");
    false
}

#[tokio::test]
#[ignore = "gated: run via `make test-vz-suspend-e2e-gated`"]
async fn saved_vm_restores_running_and_slot_files_are_owner_only() {
    if !gated() {
        return;
    }
    let fixture = Fixture::new();
    let id = fixture.config.requested_id.unwrap();
    let slot = fixture.suspend_fresh("restore").await;
    assert_eq!(mode(&slot.vmstate), 0o600);
    assert_eq!(mode(&slot.config), 0o600);
    assert_eq!(mode(&slot.dir), 0o700);

    let info = fixture
        .backend
        .restore_vm(&slot, fixture.target())
        .await
        .expect("restore");
    assert_eq!(info.id, id);
    assert_eq!(info.state, VmState::Running);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        fixture.backend.vm_info(id).await.unwrap().state,
        VmState::Running,
        "the restored guest keeps running"
    );
    fixture.backend.destroy_vm(id).await.expect("destroy");
}

#[tokio::test]
#[ignore = "gated: run via `make test-vz-suspend-e2e-gated`"]
async fn corrupt_state_fails_restore_and_cold_boot_recovers() {
    if !gated() {
        return;
    }
    let fixture = Fixture::new();
    let id = fixture.config.requested_id.unwrap();
    let slot = fixture.suspend_fresh("corrupt").await;
    std::fs::write(&slot.vmstate, b"corrupt").unwrap();

    let error = fixture
        .backend
        .restore_vm(&slot, fixture.target())
        .await
        .expect_err("a corrupt state file must not restore");
    assert!(
        !matches!(error, VmmError::Unsupported(_)),
        "unexpected: {error}"
    );
    fixture.backend.abort_create(id).await.expect("abort");

    let info = fixture
        .backend
        .cold_boot_from_snapshot(&slot, fixture.target())
        .await
        .expect("cold boot");
    assert_eq!(info.state, VmState::Running);
    fixture.backend.destroy_vm(id).await.expect("destroy");
}

#[tokio::test]
#[ignore = "gated: run via `make test-vz-suspend-e2e-gated`"]
async fn changed_disk_is_refused_by_name_before_any_vm_exists() {
    if !gated() {
        return;
    }
    let fixture = Fixture::new();
    let id = fixture.config.requested_id.unwrap();
    let slot = fixture.suspend_fresh("disk").await;
    let mut disk = std::fs::OpenOptions::new()
        .append(true)
        .open(&fixture.config.rootfs_path)
        .unwrap();
    std::io::Write::write_all(&mut disk, b"x").unwrap();
    drop(disk);

    let error = fixture
        .backend
        .restore_vm(&slot, fixture.target())
        .await
        .expect_err("a changed disk must not restore");
    assert!(error.to_string().contains("rootfs.ext4"), "{error}");
    assert!(
        matches!(
            fixture.backend.vm_info(id).await,
            Err(VmmError::VmNotFound(_))
        ),
        "the refusal must not register a VM"
    );
}

/// Pids of the framework's per-VM helper processes.
fn vz_helper_pids() -> std::collections::BTreeSet<u32> {
    let out = std::process::Command::new("pgrep")
        .args(["-f", "com.apple.Virtualization.VirtualMachine"])
        .output()
        .expect("pgrep");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// The framework keeps a machine, and its helper process, until a pending
/// save answers: no stop is accepted and dropping every reference does not end
/// it. A teardown must say so and keep the machine registered, then succeed
/// once the save has finished.
#[tokio::test]
#[ignore = "gated: run via `make test-vz-suspend-e2e-gated`"]
async fn teardown_of_a_machine_caught_in_a_save_is_refused_until_the_save_ends() {
    if !gated() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.config.mem_size_mib = 4096;
    let id = fixture.config.requested_id.unwrap();
    let before = vz_helper_pids();
    let selection = fixture
        .backend
        .select_backend_for_config(&fixture.config)
        .expect("select");
    fixture
        .backend
        .create_vm(selection, fixture.config.clone())
        .await
        .expect("boot");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let ours: Vec<_> = vz_helper_pids().difference(&before).copied().collect();
    // Helpers of other VMs on the host can appear meanwhile, and a helper has
    // no link to its VM, so every new one is tracked: ours is among them.
    assert!(!ours.is_empty(), "booting a VM started no helper process");
    fixture.backend.pause_vm(id).await.expect("pause");

    let slot_dir = fixture.slot_root.join("saving");
    std::fs::create_dir(&slot_dir).unwrap();
    let slot = SnapshotPaths::in_dir(&slot_dir);
    let backend = std::sync::Arc::new(fixture.backend);
    let saver = {
        let backend = backend.clone();
        tokio::spawn(async move { backend.snapshot_vm(id, &slot).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !saver.is_finished(),
        "the save ended before the teardown ran"
    );

    let refused = backend
        .destroy_vm(id)
        .await
        .expect_err("a machine in a save cannot be torn down");
    assert!(matches!(refused, VmmError::Wedged(_)), "{refused}");
    let alive = vz_helper_pids();
    assert!(
        ours.iter().all(|pid| alive.contains(pid)),
        "the helper must outlive a refused teardown: {ours:?} vs {alive:?}"
    );
    assert!(
        backend.vm_info(id).await.is_ok(),
        "a refused teardown must keep the machine registered"
    );

    saver.await.unwrap().expect("the save finishes on its own");
    backend
        .destroy_vm(id)
        .await
        .expect("destroy after the save");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let alive = vz_helper_pids();
    assert!(
        ours.iter().any(|pid| !alive.contains(pid)),
        "the helper must be gone after the teardown: {ours:?} vs {alive:?}"
    );
}

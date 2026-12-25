//! Suspend/resume round-trip tests for HuskerCore.
//!
//! Uses a RecordingVmm that tracks which VMM calls were made and writes
//! real snapshot artifacts to a tempdir, so the full suspend->resume code
//! path executes without a real Firecracker process.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use husker_core::{
    BackendKind, CoreError, CreatePoolRequest, CreateSnapshotRequest, HuskerCore, NetworkMode,
    VmLifecycleState,
};
use husker_vmm::{
    CreatedVm, RestoreTarget, SnapshotMeta, SnapshotPaths, VmConfig, VmInfo, VmState, VmmBackend,
    VmmError,
};
use uuid::Uuid;

const DEFAULT_STUCK_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Default)]
struct Calls {
    paused: Vec<Uuid>,
    snapshot: Vec<Uuid>,
    restore: Vec<Uuid>,
    cold_boot: Vec<Uuid>,
    legacy_disks: Vec<(std::path::PathBuf, std::path::PathBuf)>,
    destroyed: Vec<Uuid>,
}

/// Why a restored guest's agent refuses connections.
#[derive(Clone, Copy)]
enum AgentRefusal {
    /// The guest ended (a kernel panic, say) and took its VMM process along.
    GuestEnded,
    /// The guest ended, and the backend answers one inspection that says so.
    GuestEndedThenHung,
    /// The guest runs, but its agent does not answer.
    AgentSilent,
    /// The agent does not answer and the backend cannot vouch for the VM.
    BackendUnsure,
    /// Neither the agent nor the backend answers.
    BackendHung,
}

struct RecordingVmm {
    /// When set, `vsock_connect` is refused for this reason.
    agent_refusal: Mutex<Option<AgentRefusal>>,
    vms: Mutex<HashMap<Uuid, VmInfo>>,
    calls: Mutex<Calls>,
    snapshot_gate: Mutex<Option<Arc<SnapshotGate>>>,
    /// Holds the next `destroy_vm` between taking effect and answering.
    destroy_gate: Mutex<Option<Arc<SnapshotGate>>>,
    /// VMs whose save never completes, as when a completion handler is lost.
    hung_snapshots: Mutex<std::collections::HashSet<Uuid>>,
    /// VMs the hypervisor still holds inside an operation: teardown refuses
    /// with `Wedged` and leaves them registered, as VZ does while saving.
    wedged_vms: Mutex<std::collections::HashSet<Uuid>>,
    /// Called when core connects to the guest agent, to observe what core had
    /// recorded by then.
    vsock_observer: Mutex<Option<Box<dyn Fn() + Send>>>,
    restore_gate: Mutex<Option<Arc<SnapshotGate>>>,
    /// When set, `snapshot_vm` returns an error, to exercise capture-failure
    /// rollback in suspend.
    fail_snapshot: std::sync::atomic::AtomicBool,
    /// When set, `restore_vm` fails after registering the attempt, as
    /// Firecracker does when its snapshot load fails after spawning a child.
    fail_restore: std::sync::atomic::AtomicBool,
    /// When set, the backend can cold boot a VM from a suspend slot.
    cold_boot_supported: std::sync::atomic::AtomicBool,
    /// When set, the cold boot itself fails.
    fail_cold_boot: std::sync::atomic::AtomicBool,
    /// Per-VM refusal returned by `suspend_support`.
    suspend_refusal: Mutex<Option<String>>,
    /// Slot layout of a single-state-file backend (Apple VZ): a `vmstate` and
    /// a `config`, no `memory` file.
    single_file_slot: std::sync::atomic::AtomicBool,
    /// When set, a failed restore is ambiguous (a timeout) instead of the
    /// backend's confirmed refusal of the saved state.
    restore_failure_is_ambiguous: std::sync::atomic::AtomicBool,
    /// Number of upcoming `destroy_vm` calls that fail after the VM was
    /// brought down (see `failed_destroy_stops_vm`).
    destroy_failures_left: std::sync::atomic::AtomicUsize,
    /// A failing `destroy_vm` leaves the VM stopped (true) or still paused.
    failed_destroy_stops_vm: std::sync::atomic::AtomicBool,
    /// `resume_vm` fails, as VZ does while it is still saving.
    fail_resume: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct SnapshotGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl RecordingVmm {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            agent_refusal: Mutex::new(None),
            vms: Mutex::new(HashMap::new()),
            calls: Mutex::new(Calls::default()),
            snapshot_gate: Mutex::new(None),
            destroy_gate: Mutex::new(None),
            hung_snapshots: Mutex::new(std::collections::HashSet::new()),
            wedged_vms: Mutex::new(std::collections::HashSet::new()),
            vsock_observer: Mutex::new(None),
            restore_gate: Mutex::new(None),
            fail_snapshot: std::sync::atomic::AtomicBool::new(false),
            fail_restore: std::sync::atomic::AtomicBool::new(false),
            cold_boot_supported: std::sync::atomic::AtomicBool::new(false),
            fail_cold_boot: std::sync::atomic::AtomicBool::new(false),
            suspend_refusal: Mutex::new(None),
            single_file_slot: std::sync::atomic::AtomicBool::new(false),
            restore_failure_is_ambiguous: std::sync::atomic::AtomicBool::new(false),
            destroy_failures_left: std::sync::atomic::AtomicUsize::new(0),
            failed_destroy_stops_vm: std::sync::atomic::AtomicBool::new(false),
            fail_resume: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn block_next_snapshot(&self) -> Arc<SnapshotGate> {
        let gate = Arc::new(SnapshotGate::default());
        *self.snapshot_gate.lock().unwrap() = Some(Arc::clone(&gate));
        gate
    }
}

/// Host network whose operations succeed unless told otherwise. Resuming a suspended NAT VM
/// reattaches its TAP and re-applies its egress policy before the guest runs;
/// these tests cover the suspend/resume state machine, not the host network.
#[cfg(feature = "linux-net")]
#[derive(Default)]
struct AcceptingHostNetwork {
    /// The forward rules in place, by the key the real driver counts them under.
    rules: std::sync::Mutex<std::collections::HashSet<String>>,
    rules_added: std::sync::atomic::AtomicUsize,
    fail_next_forward: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "linux-net")]
impl AcceptingHostNetwork {
    fn fail_next_forward(&self) {
        self.fail_next_forward
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn rule_count(&self) -> usize {
        self.rules.lock().unwrap().len()
    }

    fn rules_added(&self) -> usize {
        self.rules_added.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(feature = "linux-net")]
impl husker_net::HostNetwork for AcceptingHostNetwork {
    fn create_tap<'a>(&'a self, _name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn delete_tap<'a>(&'a self, _name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn attach_to_bridge<'a>(
        &'a self,
        _tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn add_port_forward<'a>(
        &'a self,
        host_port: u16,
        _guest_ip: std::net::Ipv4Addr,
        _guest_port: u16,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        use std::sync::atomic::Ordering::SeqCst;
        Box::pin(async move {
            if self.fail_next_forward.swap(false, SeqCst) {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "nft -f -".into(),
                    message: "injected forward failure".into(),
                });
            }
            self.rules_added.fetch_add(1, SeqCst);
            self.rules
                .lock()
                .unwrap()
                .insert(format!("husker-pf:{tap_name}:{host_port}"));
            Ok(())
        })
    }

    fn remove_port_forward<'a>(
        &'a self,
        host_port: u16,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            self.rules
                .lock()
                .unwrap()
                .remove(&format!("husker-pf:{tap_name}:{host_port}"));
            Ok(())
        })
    }

    fn remove_all_port_forwards<'a>(
        &'a self,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            let of_this_tap = format!("husker-pf:{tap_name}:");
            self.rules
                .lock()
                .unwrap()
                .retain(|rule| !rule.starts_with(&of_this_tap));
            Ok(())
        })
    }

    fn read_all_port_forward_counters<'a>(
        &'a self,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, HashMap<String, (u64, u64)>> {
        Box::pin(async {
            let rules = self.rules.lock().unwrap();
            Ok(rules.iter().map(|rule| (rule.clone(), (0, 0))).collect())
        })
    }

    fn apply_egress_policy<'a>(
        &'a self,
        _tap_name: &'a str,
        _bridge_name: &'a str,
        _gateway: std::net::Ipv4Addr,
        _resolvers: &'a [std::net::Ipv4Addr],
        _rules: &'a [husker_net::EgressRule],
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Newtype so we can implement `VmmBackend` for a shared `Arc<RecordingVmm>`
/// without violating the orphan rule (Arc is foreign, VmmBackend is foreign).
struct SharedRecordingVmm(Arc<RecordingVmm>);

impl VmmBackend for SharedRecordingVmm {
    type VsockStream = tokio::net::UnixStream;

    async fn create_vm(
        &self,
        _selection: husker_vmm::BackendSelection,
        _config: VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        Err(VmmError::Unsupported("not used".into()))
    }

    async fn stop_vm(&self, _id: Uuid) -> Result<(), VmmError> {
        Ok(())
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        use std::sync::atomic::Ordering::SeqCst;
        self.0.calls.lock().unwrap().destroyed.push(id);
        if self.0.wedged_vms.lock().unwrap().contains(&id) {
            return Err(VmmError::Wedged("held by the hypervisor".into()));
        }
        let failing = self.0.destroy_failures_left.load(SeqCst) > 0;
        if failing {
            self.0.destroy_failures_left.fetch_sub(1, SeqCst);
        }
        if failing {
            if self.0.failed_destroy_stops_vm.load(SeqCst)
                && let Some(info) = self.0.vms.lock().unwrap().get_mut(&id)
            {
                info.state = VmState::Stopped;
            }
            return Err(VmmError::ProcessError("injected teardown failure".into()));
        }
        self.0.vms.lock().unwrap().remove(&id);
        let gate = { self.0.destroy_gate.lock().unwrap().take() };
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        Ok(())
    }

    async fn abort_create(&self, id: Uuid) -> Result<(), VmmError> {
        self.destroy_vm(id).await
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        let refusal = *self.0.agent_refusal.lock().unwrap();
        if matches!(refusal, Some(AgentRefusal::BackendHung)) {
            std::future::pending::<()>().await;
        }
        if matches!(refusal, Some(AgentRefusal::GuestEndedThenHung)) {
            *self.0.agent_refusal.lock().unwrap() = Some(AgentRefusal::BackendHung);
        }
        self.0
            .vms
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or(VmmError::VmNotFound(id))
    }

    async fn pause_vm(&self, id: Uuid) -> Result<(), VmmError> {
        self.0.calls.lock().unwrap().paused.push(id);
        if let Some(i) = self.0.vms.lock().unwrap().get_mut(&id) {
            i.state = VmState::Paused;
        }
        Ok(())
    }

    async fn resume_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if self.0.fail_resume.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(VmmError::ProcessError("injected resume failure".into()));
        }
        if let Some(i) = self.0.vms.lock().unwrap().get_mut(&id) {
            i.state = VmState::Running;
        }
        Ok(())
    }

    async fn bind_fork_rootfs(&self, id: Uuid, rootfs: &std::path::Path) -> Result<(), VmmError> {
        assert_eq!(self.vm_info(id).await?.state, VmState::Paused);
        if !rootfs.is_file() {
            return Err(VmmError::InvalidConfig("missing private root disk".into()));
        }
        Ok(())
    }

    async fn snapshot_vm(&self, id: Uuid, dst: &SnapshotPaths) -> Result<SnapshotMeta, VmmError> {
        self.0.calls.lock().unwrap().snapshot.push(id);
        if self.0.hung_snapshots.lock().unwrap().contains(&id) {
            std::future::pending::<()>().await;
        }
        let gate = { self.0.snapshot_gate.lock().unwrap().take() };
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        if self
            .0
            .fail_snapshot
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(VmmError::ProcessError("injected snapshot failure".into()));
        }
        std::fs::create_dir_all(&dst.dir).unwrap();
        if self
            .0
            .single_file_slot
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            std::fs::write(&dst.vmstate, b"state").unwrap();
            std::fs::write(&dst.config, b"{}").unwrap();
            return Ok(SnapshotMeta {
                backend: "apple_vz".into(),
                vmm_version: "test".into(),
            });
        }
        std::fs::write(&dst.memory, b"mem").unwrap();
        std::fs::write(&dst.vmstate, b"state").unwrap();
        Ok(SnapshotMeta {
            backend: "firecracker".into(),
            vmm_version: "test".into(),
        })
    }

    async fn suspend_support(&self, _id: Uuid) -> Result<(), VmmError> {
        match self.0.suspend_refusal.lock().unwrap().clone() {
            Some(reason) => Err(VmmError::Unsupported(reason)),
            None => Ok(()),
        }
    }

    async fn cold_boot_from_snapshot(
        &self,
        _src: &SnapshotPaths,
        target: RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        use std::sync::atomic::Ordering::SeqCst;
        if !self.0.cold_boot_supported.load(SeqCst) {
            return Err(VmmError::Unsupported("no cold boot".into()));
        }
        if self.0.fail_cold_boot.load(SeqCst) {
            return Err(VmmError::ProcessError("injected cold boot failure".into()));
        }
        let RestoreTarget::Resume {
            id,
            name,
            vcpu_count,
            mem_size_mib,
            vsock_cid,
            ..
        } = target
        else {
            panic!("cold boot is only for in-place resumes");
        };
        let info = VmInfo {
            id,
            name,
            state: VmState::Running,
            pid: Some(4321),
            vcpu_count,
            mem_size_mib,
            vsock_cid,
        };
        let mut vms = self.0.vms.lock().unwrap();
        assert!(
            !vms.contains_key(&id),
            "the failed restore attempt must be aborted before the cold boot"
        );
        vms.insert(id, info.clone());
        self.0.calls.lock().unwrap().cold_boot.push(id);
        Ok(info)
    }

    async fn restore_vm(
        &self,
        src: &SnapshotPaths,
        target: RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        assert!(
            src.memory.exists() || src.config.exists(),
            "restore must see the captured state"
        );
        let gate = self.0.restore_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        if let RestoreTarget::Fork {
            new_allocation: false,
            source_rootfs,
            fork_rootfs,
            ..
        } = &target
        {
            self.0
                .calls
                .lock()
                .unwrap()
                .legacy_disks
                .push((source_rootfs.clone(), fork_rootfs.clone()));
        }
        let (RestoreTarget::Resume {
            id,
            name,
            vcpu_count,
            mem_size_mib,
            vsock_cid,
            ..
        }
        | RestoreTarget::Fork {
            id,
            name,
            vcpu_count,
            mem_size_mib,
            vsock_cid,
            ..
        }) = target;
        let failing = self
            .0
            .fail_restore
            .load(std::sync::atomic::Ordering::SeqCst);
        let info = VmInfo {
            id,
            name,
            state: if failing {
                VmState::Failed
            } else {
                VmState::Running
            },
            pid: Some(1234),
            vcpu_count,
            mem_size_mib,
            vsock_cid,
        };
        let mut vms = self.0.vms.lock().unwrap();
        if vms.contains_key(&id) {
            return Err(VmmError::ProcessError(
                "restore VM UUID is already allocated".into(),
            ));
        }
        vms.insert(id, info.clone());
        self.0.calls.lock().unwrap().restore.push(id);
        if failing {
            let message = "injected snapshot load failure".to_string();
            return Err(
                if self
                    .0
                    .restore_failure_is_ambiguous
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    VmmError::ProcessError(message)
                } else {
                    VmmError::SavedStateUnusable(message)
                },
            );
        }
        Ok(info)
    }

    async fn vsock_connect(&self, id: Uuid, _port: u32) -> Result<Self::VsockStream, VmmError> {
        if let Some(observer) = self.0.vsock_observer.lock().unwrap().as_ref() {
            observer();
        }
        let Some(refusal) = *self.0.agent_refusal.lock().unwrap() else {
            return Err(VmmError::VmNotFound(id));
        };
        let observed = match refusal {
            AgentRefusal::GuestEnded | AgentRefusal::GuestEndedThenHung => Some(VmState::Stopped),
            AgentRefusal::BackendUnsure => Some(VmState::Failed),
            AgentRefusal::AgentSilent | AgentRefusal::BackendHung => None,
        };
        if let Some(state) = observed
            && let Some(info) = self.0.vms.lock().unwrap().get_mut(&id)
        {
            info.state = state;
            info.pid = None;
        }
        Err(VmmError::ProcessError("connection refused".into()))
    }

    async fn set_balloon(&self, _id: Uuid, _amount_mib: u32) -> Result<(), VmmError> {
        Ok(())
    }
}

/// Build a core backed by RecordingVmm with a pre-populated running VM record.
///
/// Mirrors the body of `mock_core_with_vm` from `tests/state_transitions.rs`,
/// replacing MockVmm with SharedRecordingVmm (a newtype over Arc<RecordingVmm>)
/// and using a real tempdir for data_dir so suspend-slot writes succeed.
fn core_with_running_vm(
    name: &str,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    Uuid,
    tempfile::TempDir,
) {
    core_with_running_vm_backend(name, "firecracker")
}

/// Like `core_with_running_vm` but lets the test pick the persisted backend kind
/// (`"firecracker"`, `"qemu"`, `"apple_vz"`), which drives capability gating.
fn core_with_running_vm_backend(
    name: &str,
    vmm_kind: &str,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    Uuid,
    tempfile::TempDir,
) {
    core_with_lineage(name, vmm_kind, None)
}

fn core_with_lineage(
    name: &str,
    vmm_kind: &str,
    forked_from: Option<Uuid>,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    Uuid,
    tempfile::TempDir,
) {
    core_with_options(name, vmm_kind, forked_from, None)
}

/// `core_with_running_vm` whose stuck-operation threshold is `threshold`.
fn core_with_stuck_threshold(
    name: &str,
    threshold: std::time::Duration,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    Uuid,
    tempfile::TempDir,
) {
    core_with_options(name, "firecracker", None, Some(threshold))
}

fn core_with_options(
    name: &str,
    vmm_kind: &str,
    forked_from: Option<Uuid>,
    stuck_threshold: Option<std::time::Duration>,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    Uuid,
    tempfile::TempDir,
) {
    let tmp = tempfile::tempdir().unwrap();
    let inner = RecordingVmm::new();
    let vmm = SharedRecordingVmm(Arc::clone(&inner));
    let state_store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    let storage = husker_storage::StorageConfig {
        data_dir: tmp.path().to_path_buf(),
        state_dir: tmp.path().to_path_buf(),
    };

    let now = jiff::Timestamp::now();
    let id = Uuid::new_v4();
    let record = husker_state::VmRecord {
        id,
        name: name.into(),
        state: VmLifecycleState::Running,
        pid: Some(9999),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 3,
        // A NAT VM keeps its TAP name across suspend; resume reattaches it.
        tap_device: Some(format!("tap-{name}")),
        host_ip: None,
        guest_ip: None,
        kernel_path: "/boot/vmlinux".into(),
        rootfs_path: "/images/rootfs.ext4".into(),
        created_at: now,
        updated_at: now,
        userdata: None,
        userdata_status: None,
        userdata_env: None,
        service_id: None,
        service_ordinal: None,
        vmm: vmm_kind.parse().expect("test backend kind must be valid"),
        boot_mode: husker_core::BootKind::DirectKernel,
        balloon: false,
        volume: None,
        network: NetworkMode::Nat,
        egress_policy: None,
        last_activity_at: now,
        suspended_at: None,
        idle_timeout_secs: None,
        suspend_ttl_secs: None,
        auto_resume: true,
        forked_from,
    };
    state_store.insert_vm(&record).unwrap();

    // Also insert the VM into the recording VMM so it can find it by ID.
    let vm_info = VmInfo {
        id,
        name: name.into(),
        state: VmState::Running,
        pid: Some(9999),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 3,
    };
    inner.vms.lock().unwrap().insert(id, vm_info);

    #[cfg(feature = "linux-net")]
    let core = Arc::new(
        HuskerCore::new(
            vmm,
            state_store,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec!["8.8.8.8".into(), "1.1.1.1".into()],
            tmp.path().join("run"),
        )
        .with_host_network(Arc::new(AcceptingHostNetwork::default()))
        .with_stuck_operation_threshold(stuck_threshold.unwrap_or(DEFAULT_STUCK_THRESHOLD)),
    );
    #[cfg(not(feature = "linux-net"))]
    let core = Arc::new(
        HuskerCore::new(vmm, state_store, storage, tmp.path().join("run"))
            .with_stuck_operation_threshold(stuck_threshold.unwrap_or(DEFAULT_STUCK_THRESHOLD)),
    );

    (core, inner, id, tmp)
}

/// Build a core plus a handle to its state store and a Firecracker VM in an
/// arbitrary persisted `state`, so reconciliation/recovery paths can be set up
/// directly.
fn core_store_with_vm(
    name: &str,
    state: &str,
) -> (Arc<HuskerCore<SharedRecordingVmm>>, Uuid, tempfile::TempDir) {
    core_store_with_vm_on(name, state, BackendKind::Firecracker)
}

/// `core_store_with_vm` with the VM persisted as running on `backend`.
fn core_store_with_vm_on(
    name: &str,
    state: &str,
    backend: BackendKind,
) -> (Arc<HuskerCore<SharedRecordingVmm>>, Uuid, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let inner = RecordingVmm::new();
    let vmm = SharedRecordingVmm(Arc::clone(&inner));
    let state_store = husker_state::StateStore::open_memory().unwrap();
    let storage = husker_storage::StorageConfig {
        data_dir: tmp.path().to_path_buf(),
        state_dir: tmp.path().to_path_buf(),
    };
    let now = jiff::Timestamp::now();
    let id = Uuid::new_v4();
    let record = husker_state::VmRecord {
        id,
        name: name.into(),
        state: state.parse().expect("test fixture uses a known VM state"),
        pid: Some(4242),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 3,
        tap_device: None,
        host_ip: None,
        guest_ip: None,
        kernel_path: "/boot/vmlinux".into(),
        rootfs_path: "/images/rootfs.ext4".into(),
        created_at: now,
        updated_at: now,
        userdata: None,
        userdata_status: None,
        userdata_env: None,
        service_id: None,
        service_ordinal: None,
        vmm: backend,
        boot_mode: husker_core::BootKind::DirectKernel,
        balloon: false,
        volume: None,
        network: NetworkMode::Nat,
        egress_policy: None,
        last_activity_at: now,
        suspended_at: None,
        idle_timeout_secs: None,
        suspend_ttl_secs: None,
        auto_resume: true,
        forked_from: None,
    };
    state_store.insert_vm(&record).unwrap();

    #[cfg(feature = "linux-net")]
    let core = Arc::new(HuskerCore::new(
        vmm,
        state_store,
        husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
        storage,
        "husker0".into(),
        vec!["8.8.8.8".into()],
        tmp.path().join("run"),
    ));
    #[cfg(not(feature = "linux-net"))]
    let core = Arc::new(HuskerCore::new(
        vmm,
        state_store,
        storage,
        tmp.path().join("run"),
    ));
    (core, id, tmp)
}

/// Read a VM's persisted state via the core's plain (non-refreshed) listing.
fn vm_state(core: &HuskerCore<SharedRecordingVmm>, id: Uuid) -> String {
    core.list_vms()
        .unwrap()
        .into_iter()
        .find(|v| v.id == id)
        .map(|v| v.state.to_string())
        .unwrap_or_else(|| "<missing>".into())
}

/// Write a valid suspend slot (manifest + vmstate + memory) for `id`.
fn write_valid_suspend_slot(data_dir: &std::path::Path, id: Uuid) {
    let slot = data_dir.join("suspend").join(id.to_string());
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(slot.join("memory"), b"mem").unwrap();
    std::fs::write(slot.join("vmstate"), b"state").unwrap();
    std::fs::write(
        slot.join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "kind": "full",
            "backend": "firecracker",
            "vmm_version": "test",
            "vcpu_count": 1,
            "mem_size_mib": 128,
            "vsock_cid": 3,
            "rootfs_path": "/images/rootfs.ext4",
        }))
        .unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn legacy_resume_uses_the_original_generation_then_survives_parent_deletion() {
    let parent_id = Uuid::new_v4();
    let (core, vmm, id, tmp) = core_with_lineage("child", "firecracker", Some(parent_id));
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    let mut parent = core.get_vm("child").unwrap();
    parent.id = parent_id;
    parent.name = "parent".into();
    parent.forked_from = None;
    parent.vsock_cid += 1;
    parent.tap_device = Some("tap-parent".into());
    parent.state = VmLifecycleState::Suspended;
    store.insert_vm(&parent).unwrap();
    let private_disk = tmp.path().join("vms/child/rootfs.ext4");
    let source_disk = tmp.path().join("vms/parent/rootfs.ext4");
    std::fs::create_dir_all(private_disk.parent().unwrap()).unwrap();
    std::fs::write(&private_disk, b"child").unwrap();
    core.suspend_vm("child").await.unwrap();
    write_valid_suspend_slot(tmp.path(), id);
    #[cfg(feature = "linux-net")]
    assert!(
        core.fork_vm("child", "grandchild")
            .await
            .unwrap_err()
            .to_string()
            .contains("resume and suspend")
    );
    core.resume_vm("child").await.unwrap();
    assert_eq!(
        vmm.calls.lock().unwrap().legacy_disks,
        [(source_disk, private_disk)]
    );
    core.suspend_vm("child").await.unwrap();
    core.destroy_vm("parent").await.unwrap();
    core.resume_vm("child").await.unwrap();
    assert_eq!(vmm.calls.lock().unwrap().legacy_disks.len(), 1);
    assert_eq!(core.get_vm("child").unwrap().forked_from, Some(parent_id));
}

#[tokio::test]
async fn cancelled_resume_finishes_before_another_request_can_restore_the_same_child() {
    let (core, vmm, id, tmp) = core_with_lineage("child", "firecracker", Some(Uuid::new_v4()));
    let disk = tmp.path().join("vms/child/rootfs.ext4");
    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::write(&disk, b"child").unwrap();
    core.suspend_vm("child").await.unwrap();
    let gate = Arc::new(SnapshotGate::default());
    *vmm.restore_gate.lock().unwrap() = Some(gate.clone());
    let caller = core.clone();
    let request = tokio::spawn(async move { caller.resume_vm("child").await });
    gate.entered.notified().await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    gate.release.notify_one();
    assert!(
        !core.resume_vm("child").await.unwrap(),
        "first restore must finish"
    );
    assert_eq!(vmm.calls.lock().unwrap().restore, [id]);
    assert_eq!(vm_state(&core, id), "running");
}

#[tokio::test]
async fn fork_checkpoint_requires_its_private_disk_and_preserves_unverifiable_slots() {
    let parent_id = Uuid::new_v4();
    let (core, vmm, id, tmp) = core_with_lineage("child", "firecracker", Some(parent_id));
    let disk = tmp.path().join("vms/child/rootfs.ext4");
    let paths = SnapshotPaths::in_dir(tmp.path().join("suspend").join(id.to_string()));
    let error = core.suspend_vm("child").await.unwrap_err();
    assert!(error.to_string().contains("missing private root disk"));
    assert_eq!(vmm.vms.lock().unwrap()[&id].state, VmState::Paused);
    assert_eq!(vm_state(&core, id), "paused");
    assert!(core.resume_vm("child").await.is_err());
    assert_eq!(vmm.vms.lock().unwrap()[&id].state, VmState::Paused);
    assert!(vmm.calls.lock().unwrap().snapshot.is_empty());
    assert!(!paths.manifest.exists());

    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::write(&disk, b"child's disk").unwrap();
    core.resume_vm("child").await.unwrap();
    core.suspend_vm("child").await.unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&paths.manifest).unwrap()).unwrap();
    assert_eq!(manifest["fork_rootfs_owner"], serde_json::json!(id));
    for owner in [
        Some(serde_json::json!(parent_id)),
        Some(serde_json::Value::Null),
        None,
    ] {
        let message = if let Some(owner) = owner {
            manifest["fork_rootfs_owner"] = owner;
            "owner does not match"
        } else {
            manifest
                .as_object_mut()
                .unwrap()
                .remove("fork_rootfs_owner");
            "requires original source"
        };
        std::fs::write(&paths.manifest, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let error = core.resume_vm("child").await.unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        assert!(vmm.calls.lock().unwrap().restore.is_empty());
        assert_eq!(vm_state(&core, id), "suspended");
        assert!(paths.memory.exists() && paths.vmstate.exists());
        assert_eq!(std::fs::read(&disk).unwrap(), b"child's disk");
    }
}

#[tokio::test]
async fn reconcile_completes_interrupted_suspend() {
    // A daemon crash after the memory is freed but before the state write leaves
    // the VM in "suspending" with a valid slot. Reconciliation must finish the
    // transition to "suspended" so the VM stays resumable (not unrecoverable).
    let (core, id, tmp) = core_store_with_vm("vmint", "suspending");
    write_valid_suspend_slot(tmp.path(), id);

    let n = core.reconcile_suspended_vms().await.unwrap();
    assert_eq!(n, 1, "one interrupted suspend should be reconciled");

    assert_eq!(
        vm_state(&core, id),
        "suspended",
        "a 'suspending' VM with a valid slot must become 'suspended'"
    );
    let recovered = core.get_vm("vmint").unwrap();
    assert_eq!(
        recovered.pid, None,
        "completed suspend recovery must retire the interrupted VMM identity"
    );
}

#[tokio::test]
async fn reconcile_drops_suspending_without_slot() {
    // "suspending" with no valid slot means the snapshot never completed; the
    // memory state is unrecoverable, so the VM must fall back to "stopped"
    // (consistent, re-runnable) rather than be stuck in "suspending" forever.
    let (core, id, _tmp) = core_store_with_vm("vmnoslot", "suspending");

    let n = core.reconcile_suspended_vms().await.unwrap();
    assert_eq!(n, 1, "the orphaned suspending VM should be reconciled");

    assert_eq!(
        vm_state(&core, id),
        "stopped",
        "a 'suspending' VM without a valid slot must fall back to 'stopped'"
    );
    let recovered = core.get_vm("vmnoslot").unwrap();
    assert_eq!(
        recovered.pid, None,
        "failed suspend recovery must retire the interrupted VMM identity"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn interrupted_suspend_preserves_slot_when_storage_cannot_be_inspected() {
    let (core, id, tmp) = core_store_with_vm("unreadable", "suspending");
    write_valid_suspend_slot(tmp.path(), id);
    let slot = tmp.path().join("suspend").join(id.to_string());
    let memory = slot.join("memory");
    std::fs::rename(&memory, slot.join("preserved-memory")).unwrap();
    std::os::unix::fs::symlink("memory", &memory).unwrap();
    let error = core.reconcile_suspended_vms().await.unwrap_err();
    assert!(error.to_string().contains("inspect suspend slot"));
    assert_eq!(vm_state(&core, id), "suspending");
    assert!(slot.join("preserved-memory").is_file());
    std::fs::remove_file(&memory).unwrap();
    std::fs::rename(slot.join("preserved-memory"), memory).unwrap();
    core.reconcile_suspended_vms().await.unwrap();
    assert_eq!(vm_state(&core, id), "suspended");
}

/// Lay out the disk shape a fork leaves when it crashes mid-load under
/// `data_dir`: the VM's `rootfs.ext4` is a symlink to the fork clone and the
/// real disk sits in `rootfs.ext4.fork-src-bak`. Returns the rootfs and backup
/// paths.
fn strand_fork_source(
    data_dir: &std::path::Path,
    name: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let vm_dir = data_dir.join("vms").join(name);
    std::fs::create_dir_all(&vm_dir).unwrap();
    let rootfs = vm_dir.join("rootfs.ext4");
    let clone = data_dir.join(format!("{name}-clone.ext4"));
    let backup = vm_dir.join("rootfs.ext4.fork-src-bak");
    std::fs::write(&clone, b"fork-disk").unwrap();
    std::fs::write(&backup, b"real-source-disk").unwrap();
    std::os::unix::fs::symlink(&clone, &rootfs).unwrap();
    (rootfs, backup)
}

#[tokio::test]
async fn startup_preserves_stranded_fork_and_blocks_source_resume_and_deletion() {
    // No process receipt proves the old fork has exited. A missing in-memory
    // instance must not restore the source path or delete either disk.
    let (core, _id, tmp) = core_store_with_vm("vmsrc", "suspended");
    let (rootfs, backup) = strand_fork_source(tmp.path(), "vmsrc");
    let clone = std::fs::read_link(&rootfs).unwrap();
    assert_eq!(core.inspect_stranded_fork_rootfs(), 1);
    assert_eq!(std::fs::read_link(&rootfs).unwrap(), clone);
    assert!(
        core.resume_vm("vmsrc")
            .await
            .unwrap_err()
            .to_string()
            .contains("fork source reconciliation pending")
    );
    assert!(
        core.destroy_vm("vmsrc")
            .await
            .unwrap_err()
            .to_string()
            .contains("fork source reconciliation pending")
    );
    assert!(
        core.stop_vm("vmsrc")
            .await
            .unwrap_err()
            .to_string()
            .contains("fork source reconciliation pending")
    );
    assert_eq!(std::fs::read(&backup).unwrap(), b"real-source-disk");
    assert_eq!(std::fs::read(&clone).unwrap(), b"fork-disk");
    assert_eq!(std::fs::read_link(&rootfs).unwrap(), clone);
    // Dangling backup links are also ownership markers and fail closed.
    std::fs::remove_file(&backup).unwrap();
    std::os::unix::fs::symlink("missing", &backup).unwrap();
    assert!(
        core.resume_vm("vmsrc")
            .await
            .unwrap_err()
            .to_string()
            .contains("fork source reconciliation pending")
    );
}

#[tokio::test]
async fn the_runbook_restore_of_a_stranded_fork_source_lifts_the_block() {
    // docs/operations/runbooks.md restores the source offline by renaming the
    // backup over the alias. That must be all the daemon needs to accept the
    // VM again, with the original disk in place and the clone kept.
    let (core, _id, tmp) = core_store_with_vm("vmsrc", "stopped");
    let (rootfs, backup) = strand_fork_source(tmp.path(), "vmsrc");
    let clone = std::fs::read_link(&rootfs).unwrap();
    assert_eq!(core.inspect_stranded_fork_rootfs(), 1);

    std::fs::rename(&backup, &rootfs).unwrap();

    assert_eq!(core.inspect_stranded_fork_rootfs(), 0);
    assert_eq!(std::fs::read(&rootfs).unwrap(), b"real-source-disk");
    assert_eq!(std::fs::read(&clone).unwrap(), b"fork-disk");
    core.destroy_vm("vmsrc").await.unwrap();
}

#[tokio::test]
async fn stranded_fork_source_cannot_be_snapshotted() {
    // The source's rootfs path is an alias for the fork's clone until it is
    // reconciled, so a snapshot copied through it would hold the fork's disk
    // under the source's name. It must be refused and leave the disks as
    // they are.
    let (core, _id, tmp) = core_store_with_vm("vmsrc", "stopped");
    let (rootfs, backup) = strand_fork_source(tmp.path(), "vmsrc");
    let clone = std::fs::read_link(&rootfs).unwrap();

    let err = core
        .create_snapshot(CreateSnapshotRequest {
            name: "snap-of-src".into(),
            vm: "vmsrc".into(),
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("fork source reconciliation pending"),
        "{err}"
    );

    assert!(core.list_snapshots().unwrap().is_empty());
    assert_eq!(std::fs::read(&backup).unwrap(), b"real-source-disk");
    assert_eq!(std::fs::read(&clone).unwrap(), b"fork-disk");
    assert_eq!(std::fs::read_link(&rootfs).unwrap(), clone);
}

#[tokio::test]
async fn stranded_fork_inspection_ignores_backends_without_fork() {
    // The stranded layout is a Firecracker fork artifact, and fork is refused
    // on a backend without the capability, so a backup of that name beside
    // another backend's disk was never written by husker. It must neither be
    // reported as stranded nor touched.
    let (core, _id, tmp) = core_store_with_vm_on("vmvz", "stopped", BackendKind::AppleVz);
    let (rootfs, backup) = strand_fork_source(tmp.path(), "vmvz");

    let n = core.inspect_stranded_fork_rootfs();
    assert_eq!(n, 0, "a backend without fork has no stranded fork source");
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        b"real-source-disk",
        "the backup must be left where it was"
    );
    assert!(
        std::fs::symlink_metadata(&rootfs)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the rootfs must be left as it was"
    );
}

#[tokio::test]
async fn suspend_capture_failure_restores_original_state() {
    // If capture fails after the VM is moved to the transient "suspending" state,
    // suspend must roll the state back (and resume the VMM) so the VM is left
    // exactly as it was - never stranded in "suspending" with no slot.
    let (core, vmm, id, tmp) = core_with_running_vm("vmfail");
    vmm.fail_snapshot
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let err = core.suspend_vm("vmfail").await.unwrap_err();
    assert!(
        err.to_string().contains("injected"),
        "expected the injected snapshot failure, got: {err}"
    );

    assert_eq!(
        vm_state(&core, id),
        "running",
        "a failed suspend must restore the original 'running' state, not leave 'suspending'"
    );
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(
        !slot.exists(),
        "a failed suspend must not leave a slot behind"
    );
    assert!(
        vmm.calls.lock().unwrap().paused.contains(&id),
        "the VM was paused during the attempt"
    );
}

#[tokio::test]
async fn suspend_then_resume_round_trips() {
    let (core, vmm, id, tmp) = core_with_running_vm("vm1");

    core.suspend_vm("vm1").await.unwrap();

    let rec = core
        .list_vms()
        .unwrap()
        .into_iter()
        .find(|v| v.id == id)
        .unwrap();
    assert_eq!(rec.state, "suspended");

    // Suspend slot must exist after suspend.
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(slot.exists(), "suspend slot should exist after suspend");

    // VMM recorded one snapshot and one destroy (to terminate the process).
    {
        let calls = vmm.calls.lock().unwrap();
        assert_eq!(calls.snapshot.len(), 1, "snapshot should be called once");
        assert!(
            calls.destroyed.contains(&id),
            "destroy should be called during suspend"
        );
    }

    core.resume_vm("vm1").await.unwrap();

    let rec = core
        .list_vms()
        .unwrap()
        .into_iter()
        .find(|v| v.id == id)
        .unwrap();
    assert_eq!(rec.state, "running");

    // Slot must be cleaned up after resume.
    assert!(
        !slot.exists(),
        "suspend slot should be removed after resume"
    );

    // VMM recorded one restore.
    let calls = vmm.calls.lock().unwrap();
    assert_eq!(
        calls.restore.len(),
        1,
        "restore should be called once during resume"
    );
}

#[tokio::test]
async fn failed_resume_releases_the_restore_attempt_and_stays_retryable() {
    let (core, vmm, id, tmp) = core_with_running_vm("vmretry");
    core.suspend_vm("vmretry").await.unwrap();
    vmm.fail_restore
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let err = core.resume_vm("vmretry").await.unwrap_err();
    assert!(
        err.to_string().contains("injected snapshot load failure"),
        "expected the injected load failure, got: {err}"
    );
    assert_eq!(vm_state(&core, id), "suspended");
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(slot.exists(), "a failed resume must keep the snapshot");
    assert!(
        !vmm.vms.lock().unwrap().contains_key(&id),
        "a failed resume must not leave the restore attempt registered"
    );

    vmm.fail_restore
        .store(false, std::sync::atomic::Ordering::SeqCst);
    core.resume_vm("vmretry").await.unwrap();
    assert_eq!(vm_state(&core, id), "running");
    assert_eq!(vmm.calls.lock().unwrap().restore.len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn stop_waiting_behind_suspend_retires_the_suspended_generation() {
    let (core, vmm, id, tmp) = core_with_running_vm("stop-suspend-race");
    let gate = vmm.block_next_snapshot();

    let suspending_core = Arc::clone(&core);
    let suspend =
        tokio::spawn(async move { suspending_core.suspend_vm("stop-suspend-race").await });
    gate.entered.notified().await;

    let stopping_core = Arc::clone(&core);
    let stop = tokio::spawn(async move { stopping_core.stop_vm("stop-suspend-race").await });
    tokio::task::yield_now().await;

    gate.release.notify_one();
    suspend.await.unwrap().unwrap();
    stop.await.unwrap().unwrap();

    let stopped = core.get_vm("stop-suspend-race").unwrap();
    assert_eq!(stopped.id, id);
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.pid, None);
    assert_eq!(stopped.suspended_at, None);
    assert!(
        !tmp.path().join("suspend").join(id.to_string()).exists(),
        "the later stop must discard the completed suspend slot"
    );
}

#[tokio::test]
async fn suspend_on_unsupported_backend_fails_fast() {
    // QEMU has no full-state snapshot, so suspend must be rejected *before* the
    // VM is paused or any snapshot is attempted - not discovered mid-flight after
    // a pause that then has to be rolled back.
    let (core, vmm, id, _tmp) = core_with_running_vm_backend("vmq", "qemu");

    let err = core.suspend_vm("vmq").await.unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("suspend") && (msg.contains("not support") || msg.contains("unsupported")),
        "expected a clear suspend-unsupported message, got: {err}"
    );

    {
        let calls = vmm.calls.lock().unwrap();
        assert!(
            calls.paused.is_empty(),
            "VM must not be paused on a fail-fast suspend rejection"
        );
        assert!(
            calls.snapshot.is_empty(),
            "snapshot must not be attempted on an unsupported backend"
        );
    }

    // The VM is untouched and still running.
    let rec = core
        .list_vms()
        .unwrap()
        .into_iter()
        .find(|v| v.id == id)
        .unwrap();
    assert_eq!(
        rec.state, "running",
        "VM must remain running after a rejected suspend"
    );
}

#[tokio::test]
async fn stop_on_suspended_discards_slot() {
    let (core, vmm, id, tmp) = core_with_running_vm("vm2");

    core.suspend_vm("vm2").await.unwrap();
    core.stop_vm("vm2").await.unwrap();

    let rec = core
        .list_vms()
        .unwrap()
        .into_iter()
        .find(|v| v.id == id)
        .unwrap();
    assert_eq!(rec.state, "stopped");

    // Slot must be cleaned up after stop.
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(!slot.exists(), "suspend slot should be removed after stop");

    // Snapshot was called once (during suspend); restore was never called.
    let calls = vmm.calls.lock().unwrap();
    assert_eq!(calls.snapshot.len(), 1, "snapshot should be called once");
    assert_eq!(
        calls.restore.len(),
        0,
        "restore should not be called on stop"
    );
}

#[tokio::test]
async fn destroy_on_suspended_cleans_up() {
    let (core, _vmm, id, tmp) = core_with_running_vm("vm3");
    core.suspend_vm("vm3").await.unwrap();
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(slot.exists(), "slot should exist after suspend");
    core.destroy_vm("vm3").await.unwrap();
    assert!(
        core.list_vms().unwrap().iter().all(|v| v.id != id),
        "VM should be gone after destroy"
    );
    assert!(!slot.exists(), "slot should be removed by destroy");
}

// ── Hot pools ──────────────────────────────────────────────────────────────
// The warm + fork happy path of create_pool/checkout_pool needs a live agent and
// a real create_vm, which the RecordingVmm stubs out (that path is covered by the
// real-Firecracker pool e2e gate). These cover the orchestration the mock CAN
// reach: CRUD, error mapping, and the delete teardown.

/// Build a core with a hot pool already recorded: a suspended template VM named
/// after the pool plus the pool row pointing at it.
fn core_with_pool(
    pool_name: &str,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    tempfile::TempDir,
) {
    core_with_named_pool_template(pool_name, pool_name)
}

fn core_with_named_pool_template(
    pool_name: &str,
    template_name: &str,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    tempfile::TempDir,
) {
    let tmp = tempfile::tempdir().unwrap();
    let inner = RecordingVmm::new();
    let vmm = SharedRecordingVmm(Arc::clone(&inner));
    let state_store = husker_state::StateStore::open_memory().unwrap();
    let storage = husker_storage::StorageConfig {
        data_dir: tmp.path().to_path_buf(),
        state_dir: tmp.path().to_path_buf(),
    };
    let now = jiff::Timestamp::now();
    let template_id = Uuid::new_v4();
    let template = husker_state::VmRecord {
        id: template_id,
        name: template_name.into(),
        state: VmLifecycleState::Suspended,
        pid: None,
        vcpu_count: 1,
        mem_size_mib: 512,
        vsock_cid: 3,
        tap_device: None,
        host_ip: None,
        guest_ip: None,
        kernel_path: "/boot/vmlinux".into(),
        rootfs_path: "/images/base.ext4".into(),
        created_at: now,
        updated_at: now,
        userdata: None,
        userdata_status: None,
        userdata_env: None,
        service_id: None,
        service_ordinal: None,
        vmm: BackendKind::Firecracker,
        boot_mode: husker_core::BootKind::DirectKernel,
        balloon: false,
        volume: None,
        network: NetworkMode::Nat,
        egress_policy: None,
        last_activity_at: now,
        suspended_at: None,
        idle_timeout_secs: None,
        suspend_ttl_secs: None,
        auto_resume: true,
        forked_from: None,
    };
    state_store.insert_vm(&template).unwrap();
    state_store
        .insert_pool(&husker_state::PoolRecord {
            id: Uuid::new_v4(),
            name: pool_name.into(),
            template_vm_id: template_id,
            readiness: None,
            rootfs_path: "/images/base.ext4".into(),
            kernel_path: "/boot/vmlinux".into(),
            initrd_path: None,
            vcpu_count: Some(1),
            mem_size_mib: Some(512),
            created_at: now,
            updated_at: now,
        })
        .unwrap();
    inner.vms.lock().unwrap().insert(
        template_id,
        VmInfo {
            id: template_id,
            name: template_name.into(),
            state: VmState::Running,
            pid: Some(1),
            vcpu_count: 1,
            mem_size_mib: 512,
            vsock_cid: 3,
        },
    );

    #[cfg(feature = "linux-net")]
    let core = Arc::new(HuskerCore::new(
        vmm,
        state_store,
        husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
        storage,
        "husker0".into(),
        vec!["8.8.8.8".into()],
        tmp.path().join("run"),
    ));
    #[cfg(not(feature = "linux-net"))]
    let core = Arc::new(HuskerCore::new(
        vmm,
        state_store,
        storage,
        tmp.path().join("run"),
    ));
    (core, inner, tmp)
}

fn create_pool_req(name: &str) -> CreatePoolRequest {
    CreatePoolRequest {
        readiness: None,
        name: name.into(),
        rootfs_path: Some("/images/base.ext4".into()),
        kernel_path: None,
        initrd_path: None,
        vcpu_count: None,
        mem_size_mib: None,
    }
}

#[tokio::test]
async fn pool_get_and_list() {
    let (core, _vmm, _tmp) = core_with_pool("web");
    let got = core.get_pool("web").unwrap();
    assert_eq!(got.name, "web");
    assert_eq!(got.rootfs_path, "/images/base.ext4");
    assert_eq!(core.list_pools().unwrap().len(), 1);
    assert!(matches!(core.get_pool("nope"), Err(CoreError::PoolNotFound(n)) if n == "nope"));
}

#[tokio::test]
async fn create_pool_rejects_duplicate_name() {
    let (core, _vmm, _tmp) = core_with_pool("web");
    // The duplicate guard fires before the VMM is touched, so this is reachable
    // even though create_vm is stubbed.
    let err = core.create_pool(create_pool_req("web")).await.unwrap_err();
    assert!(matches!(err, CoreError::PoolAlreadyExists(n) if n == "web"));
}

#[tokio::test]
async fn delete_pool_destroys_template_and_removes_record() {
    let (core, vmm, _tmp) = core_with_pool("web");
    core.delete_pool("web").await.unwrap();
    assert!(matches!(
        core.get_pool("web"),
        Err(CoreError::PoolNotFound(_))
    ));
    assert!(core.list_pools().unwrap().is_empty());
    assert_eq!(
        vmm.calls.lock().unwrap().destroyed.len(),
        1,
        "the template VM must be destroyed when the pool is deleted"
    );
}

#[tokio::test]
async fn a_pool_deletion_whose_caller_disconnects_still_finishes() {
    let (core, vmm, _tmp) = core_with_pool("web");
    let gate = Arc::new(SnapshotGate::default());
    *vmm.destroy_gate.lock().unwrap() = Some(Arc::clone(&gate));

    tokio::select! {
        result = core.delete_pool("web") => panic!("finished while held: {result:?}"),
        () = gate.entered.notified() => {}
    }
    assert!(core.get_pool("web").is_ok(), "abandoned mid-deletion");
    gate.release.notify_one();

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while core.get_pool("web").is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the pool must be deleted without its caller");
    assert!(matches!(core.get_vm("web"), Err(CoreError::VmNotFound(_))));
}

#[tokio::test]
async fn direct_destroy_cannot_orphan_a_pool_template() {
    let (core, vmm, _tmp) = core_with_pool("web");

    let error = core.destroy_vm("web").await.unwrap_err();

    assert!(
        matches!(error, CoreError::PoolTemplateOwned { ref vm, ref pool }
            if vm == "web" && pool == "web"),
        "got {error:?}"
    );
    assert_eq!(core.get_pool("web").unwrap().name, "web");
    assert_eq!(core.get_vm("web").unwrap().state, "suspended");
    assert!(vmm.calls.lock().unwrap().destroyed.is_empty());
}

#[tokio::test]
async fn direct_stop_and_resume_cannot_mutate_a_pool_template() {
    let (core, vmm, _tmp) = core_with_pool("web");

    let stop_error = core.stop_vm("web").await.unwrap_err();
    assert!(matches!(stop_error, CoreError::PoolTemplateOwned { .. }));
    let resume_error = core.resume_vm("web").await.unwrap_err();
    assert!(matches!(resume_error, CoreError::PoolTemplateOwned { .. }));

    assert_eq!(core.get_vm("web").unwrap().state, "suspended");
    let calls = vmm.calls.lock().unwrap();
    assert!(calls.destroyed.is_empty());
    assert!(calls.restore.is_empty());
}

/// No connection may wake a template, so a forward to it would only hold the
/// host port.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_pool_template_takes_no_port_forward() {
    let (core, _vmm, _tmp) = core_with_named_pool_template("fwd-pool", "fwd-template");
    let error = core
        .add_port_forward("fwd-template", unused_port(), 80, None)
        .await
        .unwrap_err();
    assert!(
        matches!(error, husker_core::CoreError::PoolTemplateOwned { .. }),
        "{error}"
    );
    assert!(core.list_port_forwards("fwd-template").unwrap().is_empty());
}

#[tokio::test]
async fn delete_pool_targets_its_stored_template_identity() {
    let (core, vmm, _tmp) = core_with_named_pool_template("web", "template-generation-7");

    core.delete_pool("web").await.unwrap();

    assert!(matches!(
        core.get_pool("web"),
        Err(CoreError::PoolNotFound(_))
    ));
    assert!(matches!(
        core.get_vm("template-generation-7"),
        Err(CoreError::VmNotFound(_))
    ));
    assert_eq!(vmm.calls.lock().unwrap().destroyed.len(), 1);
}

#[tokio::test]
async fn delete_pool_unknown_is_not_found() {
    let (core, _vmm, _tmp) = core_with_pool("web");
    assert!(matches!(
        core.delete_pool("nope").await,
        Err(CoreError::PoolNotFound(n)) if n == "nope"
    ));
}

#[tokio::test]
async fn backend_refusal_is_reported_with_its_reason_before_any_pause() {
    // Apple VZ advertises snapshot support per backend kind but refuses
    // particular VMs (host mounts, volumes, EFI guests). The reason must reach
    // the caller and the VM must be untouched.
    let (core, vmm, id, _tmp) = core_with_running_vm_backend("vzblocked", "apple_vz");
    *vmm.suspend_refusal.lock().unwrap() = Some("VMs with host mounts cannot be suspended".into());

    let err = core.suspend_vm("vzblocked").await.unwrap_err();
    assert!(
        err.to_string().contains("host mounts cannot be suspended"),
        "the backend's reason must reach the caller: {err}"
    );
    let calls = vmm.calls.lock().unwrap();
    assert!(calls.paused.is_empty() && calls.snapshot.is_empty());
    drop(calls);
    assert_eq!(vm_state(&core, id), "running");
}

#[tokio::test]
async fn single_state_file_slot_is_complete_and_round_trips() {
    // Apple VZ writes `vmstate` + `config` and no `memory` file; a slot is
    // complete by the backend's own artifact list, not Firecracker's.
    let (core, vmm, id, tmp) = core_with_running_vm_backend("vzslot", "apple_vz");
    vmm.single_file_slot
        .store(true, std::sync::atomic::Ordering::SeqCst);
    core.suspend_vm("vzslot").await.unwrap();
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(!slot.join("memory").exists() && slot.join("vmstate").exists());
    assert_eq!(vm_state(&core, id), "suspended");
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(slot.join("manifest.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the manifest must be owner-only");
    }

    assert!(core.resume_vm("vzslot").await.unwrap());
    assert_eq!(vm_state(&core, id), "running");
    assert!(!slot.exists(), "a restored VM discards its slot");
}

#[tokio::test]
async fn reconcile_judges_a_suspending_slot_by_its_backend_files() {
    for (backend, files, expected) in [
        (
            "apple_vz",
            &["manifest.json", "vmstate", "config.json"][..],
            "suspended",
        ),
        ("apple_vz", &["manifest.json", "vmstate"][..], "stopped"),
        (
            "firecracker",
            &["manifest.json", "vmstate", "memory"][..],
            "suspended",
        ),
        ("firecracker", &["manifest.json", "vmstate"][..], "stopped"),
    ] {
        let kind: BackendKind = backend.parse().unwrap();
        let (core, id, tmp) = core_store_with_vm_on("rec", "suspending", kind);
        let slot = tmp.path().join("suspend").join(id.to_string());
        std::fs::create_dir_all(&slot).unwrap();
        for file in files {
            let content = if *file == "manifest.json" {
                format!("{{\"backend\":\"{backend}\"}}")
            } else {
                "x".into()
            };
            std::fs::write(slot.join(file), content).unwrap();
        }
        assert_eq!(core.reconcile_suspended_vms().await.unwrap(), 1);
        assert_eq!(vm_state(&core, id), expected, "{backend} with {files:?}");
    }
}

#[tokio::test]
async fn failed_restore_cold_boots_and_reports_why() {
    let (core, vmm, id, tmp) = core_with_running_vm_backend("vzcold", "apple_vz");
    vmm.single_file_slot
        .store(true, std::sync::atomic::Ordering::SeqCst);
    core.suspend_vm("vzcold").await.unwrap();
    vmm.fail_restore
        .store(true, std::sync::atomic::Ordering::SeqCst);
    vmm.cold_boot_supported
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let outcome = core.resume_vm_reported("vzcold").await.unwrap();
    let husker_core::ResumeOutcome::ColdBooted { reason } = outcome else {
        panic!("expected a cold boot, got {outcome:?}");
    };
    assert!(
        reason.contains("injected snapshot load failure"),
        "{reason}"
    );
    assert_eq!(vm_state(&core, id), "running");
    let calls = vmm.calls.lock().unwrap();
    assert_eq!((calls.restore.len(), calls.cold_boot.len()), (1, 1));
    drop(calls);
    let slot = tmp.path().join("suspend").join(id.to_string());
    assert!(
        !slot.exists(),
        "the stale slot must go once the VM runs again"
    );
}

/// A restore can fail long after it started, when the daemon no longer waits
/// for it.
#[tokio::test]
async fn a_restore_that_fails_during_shutdown_is_not_cold_booted() {
    let (core, vmm, id, tmp) = core_with_running_vm_backend("vzlate", "apple_vz");
    arm(&vmm.single_file_slot);
    core.suspend_vm("vzlate").await.unwrap();
    arm(&vmm.fail_restore);
    arm(&vmm.cold_boot_supported);
    let gate = Arc::new(SnapshotGate::default());
    *vmm.restore_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let resume = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.resume_vm_reported("vzlate").await }
    });
    gate.entered.notified().await;
    core.quiesce_shutdown_ingress();
    gate.release.notify_one();

    let error = resume.await.unwrap().unwrap_err().to_string();
    assert!(error.contains("shutting down"), "{error}");
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(vmm.calls.lock().unwrap().cold_boot.is_empty());
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn failed_restore_and_failed_cold_boot_stay_suspended_with_both_errors() {
    let (core, vmm, id, tmp) = core_with_running_vm_backend("vzboth", "apple_vz");
    vmm.single_file_slot
        .store(true, std::sync::atomic::Ordering::SeqCst);
    core.suspend_vm("vzboth").await.unwrap();
    vmm.fail_restore
        .store(true, std::sync::atomic::Ordering::SeqCst);
    vmm.cold_boot_supported
        .store(true, std::sync::atomic::Ordering::SeqCst);
    vmm.fail_cold_boot
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let err = core
        .resume_vm_reported("vzboth")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("injected snapshot load failure"), "{err}");
    assert!(err.contains("injected cold boot failure"), "{err}");
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn resume_outcomes_distinguish_restore_unpause_and_noop() {
    let (core, _vmm, _id, _tmp) = core_with_running_vm("outcomes");
    assert_eq!(
        core.resume_vm_reported("outcomes").await.unwrap(),
        husker_core::ResumeOutcome::AlreadyRunning
    );
    core.pause_vm("outcomes").await.unwrap();
    assert_eq!(
        core.resume_vm_reported("outcomes").await.unwrap(),
        husker_core::ResumeOutcome::Unpaused
    );
    core.suspend_vm("outcomes").await.unwrap();
    assert_eq!(
        core.resume_vm_reported("outcomes").await.unwrap(),
        husker_core::ResumeOutcome::Restored
    );
}

fn arm(flag: &std::sync::atomic::AtomicBool) {
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn suspended_vz(
    name: &str,
) -> (
    Arc<RecordingVmm>,
    Arc<HuskerCore<SharedRecordingVmm>>,
    Uuid,
    tempfile::TempDir,
) {
    let (core, vmm, id, tmp) = core_with_running_vm_backend(name, "apple_vz");
    arm(&vmm.single_file_slot);
    arm(&vmm.cold_boot_supported);
    (vmm, core, id, tmp)
}

#[tokio::test]
async fn implicit_wake_never_cold_boots_over_a_refused_state() {
    let (vmm, core, id, tmp) = suspended_vz("implicit");
    core.suspend_vm("implicit").await.unwrap();
    arm(&vmm.fail_restore);

    let err = core.resume_vm("implicit").await.unwrap_err();
    assert!(
        err.to_string().contains("injected snapshot load failure"),
        "{err}"
    );
    assert!(
        vmm.calls.lock().unwrap().cold_boot.is_empty(),
        "an implicit wake must not discard the guest's memory by cold booting"
    );
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn ambiguous_restore_failure_is_never_cold_booted_even_when_explicit() {
    let (vmm, core, id, tmp) = suspended_vz("ambiguous");
    core.suspend_vm("ambiguous").await.unwrap();
    arm(&vmm.fail_restore);
    arm(&vmm.restore_failure_is_ambiguous);

    let err = core.resume_vm_reported("ambiguous").await.unwrap_err();
    assert!(
        err.to_string().contains("injected snapshot load failure"),
        "{err}"
    );
    assert!(
        vmm.calls.lock().unwrap().cold_boot.is_empty(),
        "a timeout or an already-registered VM does not prove the state is unusable"
    );
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn teardown_error_after_the_vm_stopped_keeps_the_checkpoint() {
    let (core, vmm, id, tmp) = core_with_running_vm("tdstopped");
    vmm.destroy_failures_left
        .store(1, std::sync::atomic::Ordering::SeqCst);
    arm(&vmm.failed_destroy_stops_vm);

    core.suspend_vm("tdstopped").await.unwrap();
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(
        tmp.path().join("suspend").join(id.to_string()).exists(),
        "the checkpoint is the only copy of the guest's memory"
    );
}

#[tokio::test]
async fn teardown_error_with_the_vm_alive_resumes_it_and_reports() {
    let (core, vmm, id, tmp) = core_with_running_vm("tdalive");
    vmm.destroy_failures_left
        .store(1, std::sync::atomic::Ordering::SeqCst);

    let err = core.suspend_vm("tdalive").await.unwrap_err();
    assert!(
        err.to_string().contains("injected teardown failure"),
        "{err}"
    );
    assert_eq!(vm_state(&core, id), "running");
    assert!(!tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn teardown_error_with_an_unresumable_vm_keeps_the_checkpoint_for_startup_reconcile() {
    let (core, vmm, id, tmp) = core_with_running_vm("tdstuck");
    vmm.destroy_failures_left
        .store(1, std::sync::atomic::Ordering::SeqCst);
    arm(&vmm.fail_resume);

    let err = core.suspend_vm("tdstuck").await.unwrap_err();
    assert!(err.to_string().contains("stays suspending"), "{err}");
    // Startup converts "paused" rows to "stopped" before reconciliation, which
    // reads only "suspending" rows, so the row must not be "paused".
    assert_eq!(vm_state(&core, id), "suspending");
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());

    assert_eq!(core.reconcile_suspended_vms().await.unwrap(), 1);
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn unconfirmed_teardown_keeps_the_vm_suspending_instead_of_reporting_success() {
    let (core, vmm, id, tmp) = core_with_running_vm("tdunsure");
    // The first teardown fails and the backend reports the VM stopped (as VZ
    // does while it is still stopping); the retry fails as well.
    vmm.destroy_failures_left
        .store(2, std::sync::atomic::Ordering::SeqCst);
    arm(&vmm.failed_destroy_stops_vm);

    let err = core.suspend_vm("tdunsure").await.unwrap_err();
    assert!(err.to_string().contains("teardown is unconfirmed"), "{err}");
    assert_eq!(vm_state(&core, id), "suspending");
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn a_liveness_probe_that_lost_a_race_does_not_orphan_the_new_checkpoint() {
    let (core, _vmm, id, tmp) = core_with_running_vm("probe");
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    // A `list` read the row while the VM was running ...
    let stale = store.get_vm(id).unwrap();
    // ... and the suspend finished before its probe ran.
    core.suspend_vm("probe").await.unwrap();
    assert_eq!(vm_state(&core, id), "suspended");

    let seen = core.refresh_vm_liveness(&stale).await;
    assert_eq!(
        vm_state(&core, id),
        "suspended",
        "the checkpoint was orphaned"
    );
    assert_eq!(seen.state, husker_state::VmLifecycleState::Suspended);
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

/// Make SQLite reject every write that would record a VM as running.
fn reject_running_writes(tmp: &tempfile::TempDir) {
    rusqlite::Connection::open(tmp.path().join("test.db"))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_running BEFORE UPDATE ON vms
             WHEN NEW.state = 'running'
             BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;",
        )
        .unwrap();
}

#[tokio::test]
async fn a_cold_boot_whose_running_state_cannot_be_recorded_is_torn_down() {
    let (core, vmm, id, tmp) = core_with_running_vm_backend("coldpub", "apple_vz");
    arm(&vmm.single_file_slot);
    core.suspend_vm("coldpub").await.unwrap();
    arm(&vmm.fail_restore);
    arm(&vmm.cold_boot_supported);
    reject_running_writes(&tmp);

    core.resume_vm_reported("coldpub").await.unwrap_err();

    assert_eq!(vm_state(&core, id), "suspended");
    assert!(
        vmm.vms.lock().unwrap().get(&id).is_none(),
        "a guest is still running behind a suspended row"
    );
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

#[tokio::test]
async fn a_restore_whose_running_state_cannot_be_recorded_is_torn_down() {
    let (core, vmm, id, tmp) = core_with_running_vm_backend("restpub", "apple_vz");
    arm(&vmm.single_file_slot);
    core.suspend_vm("restpub").await.unwrap();
    reject_running_writes(&tmp);

    core.resume_vm_reported("restpub").await.unwrap_err();

    assert_eq!(vm_state(&core, id), "suspended");
    assert!(
        vmm.vms.lock().unwrap().get(&id).is_none(),
        "a guest is still running behind a suspended row"
    );
    assert!(tmp.path().join("suspend").join(id.to_string()).exists());
}

/// A second running VM next to the one `core_with_running_vm` made, written
/// through a second handle on the same database.
fn add_running_vm(
    store: &husker_state::StateStore,
    vmm: &RecordingVmm,
    first: Uuid,
    name: &str,
) -> Uuid {
    let mut record = store.get_vm(first).unwrap();
    record.id = Uuid::new_v4();
    record.name = name.into();
    record.vsock_cid += 1;
    record.tap_device = Some(format!("tap-{name}"));
    store.insert_vm(&record).unwrap();
    vmm.vms.lock().unwrap().insert(
        record.id,
        VmInfo {
            id: record.id,
            name: name.into(),
            state: VmState::Running,
            pid: Some(9998),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: record.vsock_cid,
        },
    );
    record.id
}

#[tokio::test]
async fn a_slow_idle_suspend_does_not_hold_up_the_other_vms() {
    let (core, vmm, first, tmp) = core_with_running_vm("idle-a");
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    let second = add_running_vm(&store, &vmm, first, "idle-b");
    for id in [first, second] {
        store.set_idle_policy(id, Some(1), Some(0), true).unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

    let gate = Arc::new(SnapshotGate::default());
    *vmm.snapshot_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let entered = gate.entered.notified();
    let handles = core.idle_policy_sweep().await;
    assert_eq!(handles.len(), 2);
    entered.await;

    // One save is stuck inside the backend; the other VM must still suspend.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let states = [vm_state(&core, first), vm_state(&core, second)];
        if states.iter().filter(|s| *s == "suspended").count() == 1 {
            assert!(states.iter().any(|s| s == "suspending"), "{states:?}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the second VM waited behind the slow save: {states:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        core.idle_policy_sweep().await.is_empty(),
        "a VM with an action in flight must not get another"
    );

    gate.release.notify_one();
    for handle in handles {
        handle.await.unwrap();
    }
    assert_eq!(vm_state(&core, first), "suspended");
    assert_eq!(vm_state(&core, second), "suspended");
}

#[tokio::test]
async fn a_client_that_gives_up_does_not_abandon_a_suspend_mid_save() {
    let (core, vmm, id, _tmp) = core_with_running_vm("abandoned");
    let gate = Arc::new(SnapshotGate::default());
    *vmm.snapshot_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let entered = gate.entered.notified();

    let waiting = tokio::spawn({
        let core = Arc::clone(&core);
        async move {
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                core.suspend_vm("abandoned"),
            )
            .await
        }
    });
    entered.await;
    assert!(
        waiting.await.unwrap().is_err(),
        "the request is dropped mid-save"
    );

    gate.release.notify_one();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while vm_state(&core, id) != "suspended" {
        assert!(
            std::time::Instant::now() < deadline,
            "the save was abandoned with the request: {}",
            vm_state(&core, id)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn hang_snapshot(vmm: &RecordingVmm, id: Uuid) {
    vmm.hung_snapshots.lock().unwrap().insert(id);
}

async fn wait_until_save_is_in_the_backend(vmm: &RecordingVmm, id: Uuid) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !vmm.calls.lock().unwrap().snapshot.contains(&id) {
        assert!(
            std::time::Instant::now() < deadline,
            "the save never started"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn stop_takes_over_a_save_the_backend_never_completes() {
    let (core, vmm, id, tmp) =
        core_with_stuck_threshold("wedged-stop", std::time::Duration::from_millis(300));
    hang_snapshot(&vmm, id);
    let saving = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.suspend_vm("wedged-stop").await }
    });
    wait_until_save_is_in_the_backend(&vmm, id).await;

    // Before the threshold the save is still a legitimate wait: the stop
    // queues behind it like any other operation.
    let early = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        core.stop_vm("wedged-stop"),
    )
    .await;
    assert!(early.is_err(), "taken over before the threshold");
    assert_eq!(vm_state(&core, id), "suspending");

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.stop_vm("wedged-stop"),
    )
    .await
    .expect("the stop queued behind the stuck save")
    .unwrap();

    assert_eq!(vm_state(&core, id), "stopped");
    assert!(
        vmm.calls.lock().unwrap().destroyed.contains(&id),
        "the backend instance was not torn down"
    );
    assert!(
        tmp.path().join("suspend").join(id.to_string()).exists(),
        "the checkpoint files were removed"
    );
    assert!(
        saving.await.unwrap().is_err(),
        "the interrupted save reports a failure"
    );
    assert_eq!(vm_state(&core, id), "stopped", "the save came back to life");
}

/// macOS: a forward belongs to the running instance, and the save that was
/// taken over records the stop before the stop command sees the VM.
#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn a_stop_that_takes_over_a_save_releases_the_port_forwards() {
    let (core, vmm, id, _tmp) =
        core_with_stuck_threshold("wedged-forward", std::time::Duration::from_millis(100));
    core.add_port_forward("wedged-forward", 0, 80, None)
        .await
        .unwrap();
    hang_snapshot(&vmm, id);
    let saving = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.suspend_vm("wedged-forward").await }
    });
    wait_until_save_is_in_the_backend(&vmm, id).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.stop_vm("wedged-forward"),
    )
    .await
    .expect("the stop queued behind the stuck save")
    .unwrap();

    assert!(saving.await.unwrap().is_err());
    assert_eq!(vm_state(&core, id), "stopped");
    assert!(
        core.list_port_forwards("wedged-forward")
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn stop_takes_over_a_restore_the_backend_never_completes() {
    let (core, vmm, id, tmp) =
        core_with_stuck_threshold("wedged-restore", std::time::Duration::from_millis(300));
    core.suspend_vm("wedged-restore").await.unwrap();
    let gate = Arc::new(SnapshotGate::default());
    *vmm.restore_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let entered = gate.entered.notified();
    let resuming = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.resume_vm("wedged-restore").await }
    });
    entered.await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let destroyed_before = vmm.calls.lock().unwrap().destroyed.len();

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.stop_vm("wedged-restore"),
    )
    .await
    .expect("the stop queued behind the stuck restore")
    .unwrap();

    // The abandoned restore is torn down and the VM is what it was before
    // it: suspended, with the checkpoint kept for a retry.
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(
        vmm.calls.lock().unwrap().destroyed.len() > destroyed_before,
        "the half-restored instance was not torn down"
    );
    let slot = SnapshotPaths::in_dir(tmp.path().join("suspend").join(id.to_string()));
    assert!(
        slot.vmstate.exists(),
        "the stop discarded the checkpoint of a VM that never left it"
    );
    assert!(resuming.await.unwrap().is_err());
}

#[tokio::test]
async fn destroy_takes_over_a_save_the_backend_never_completes() {
    let (core, vmm, id, _tmp) =
        core_with_stuck_threshold("wedged-destroy", std::time::Duration::from_millis(200));
    hang_snapshot(&vmm, id);
    let saving = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.suspend_vm("wedged-destroy").await }
    });
    wait_until_save_is_in_the_backend(&vmm, id).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.destroy_vm("wedged-destroy"),
    )
    .await
    .expect("the destroy queued behind the stuck save")
    .unwrap();

    assert!(
        core.get_vm("wedged-destroy").is_err(),
        "the VM still exists"
    );
    assert!(vmm.calls.lock().unwrap().destroyed.contains(&id));
    assert!(saving.await.unwrap().is_err());
}

#[tokio::test]
async fn a_stuck_idle_save_gives_its_slot_back_but_keeps_its_claim() {
    let (core, vmm, first, tmp) =
        core_with_stuck_threshold("stuck-0", std::time::Duration::from_millis(2000));
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    // Opted out of the idle policy until the stuck saves hold every slot.
    let healthy = add_running_vm(&store, &vmm, first, "healthy");
    let mut stuck = vec![first];
    for n in 1..4 {
        stuck.push(add_running_vm(&store, &vmm, first, &format!("stuck-{n}")));
    }
    for id in &stuck {
        hang_snapshot(&vmm, *id);
        store.set_idle_policy(*id, Some(1), Some(0), true).unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let first_pass = core.idle_policy_sweep().await;
    assert_eq!(first_pass.len(), 4, "every idle VM gets an action");
    for id in &stuck {
        wait_until_save_is_in_the_backend(&vmm, *id).await;
    }

    // All four slots are held by saves the backend will never finish.
    store
        .set_idle_policy(healthy, Some(1), Some(0), true)
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let second_pass = core.idle_policy_sweep().await;
    assert_eq!(
        second_pass.len(),
        1,
        "a VM whose action is unresolved was given a second one"
    );
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(
        vm_state(&core, healthy),
        "running",
        "the healthy VM ran before any slot was free"
    );
    for handle in second_pass {
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("the healthy VM's action never got a slot")
            .unwrap();
    }
    assert_eq!(vm_state(&core, healthy), "suspended");
}

#[tokio::test]
async fn shutdown_refuses_new_saves_and_idle_actions() {
    let (core, _vmm, id, tmp) = core_with_running_vm("shutdown-gate");
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    store.set_idle_policy(id, Some(1), Some(0), true).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

    core.quiesce_shutdown_ingress();

    assert!(core.idle_policy_sweep().await.is_empty());
    let err = core.suspend_vm("shutdown-gate").await.unwrap_err();
    assert!(err.to_string().contains("shutting down"), "{err}");
    assert_eq!(vm_state(&core, id), "running");
}

#[tokio::test]
async fn shutdown_waits_for_a_reap_in_flight() {
    let (core, vmm, id, tmp) = core_with_running_vm("shutdown-reap");
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    core.suspend_vm("shutdown-reap").await.unwrap();
    store.set_idle_policy(id, Some(1), Some(1), true).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let gate = Arc::new(SnapshotGate::default());
    *vmm.destroy_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let reaps = core.idle_policy_sweep().await;
    assert_eq!(reaps.len(), 1);
    gate.entered.notified().await;

    core.quiesce_shutdown_ingress();
    let soon = std::time::Duration::from_millis(50);
    assert_eq!(core.wait_for_operations(soon).await, 1);
    gate.release.notify_one();
    let grace = std::time::Duration::from_secs(5);
    assert_eq!(core.wait_for_operations(grace).await, 0);
    assert!(core.get_vm("shutdown-reap").is_err());
}

#[tokio::test]
async fn a_reap_that_has_not_started_at_shutdown_leaves_its_vm() {
    let (core, _vmm, id, tmp) = core_with_running_vm("late-reap");
    let store = husker_state::StateStore::open(&tmp.path().join("test.db")).unwrap();
    core.suspend_vm("late-reap").await.unwrap();
    store.set_idle_policy(id, Some(1), Some(1), true).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    // The spawned reap first runs when this single-threaded test yields.
    let reaps = core.idle_policy_sweep().await;
    assert_eq!(reaps.len(), 1);
    core.quiesce_shutdown_ingress();
    for reap in reaps {
        reap.await.unwrap();
    }
    assert_eq!(vm_state(&core, id), "suspended");
}

#[tokio::test]
async fn an_expired_vm_is_torn_down_even_when_the_tick_is_aborted() {
    let (core, vmm, id, tmp) = core_with_running_vm("expired");
    rusqlite::Connection::open(tmp.path().join("test.db"))
        .unwrap()
        .execute(
            "INSERT INTO vm_expirations (vm_id, expires_at) VALUES (?1, 0)",
            [id.to_string()],
        )
        .unwrap();
    let gate = Arc::new(SnapshotGate::default());
    *vmm.destroy_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let tick = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.expiration_tick().await }
    });
    gate.entered.notified().await;
    tick.abort();
    assert!(tick.await.unwrap_err().is_cancelled());

    gate.release.notify_one();
    let grace = std::time::Duration::from_secs(5);
    assert_eq!(core.wait_for_operations(grace).await, 0);
    assert!(core.get_vm("expired").is_err());
}

#[tokio::test]
async fn shutdown_waits_for_a_save_in_flight() {
    let (core, vmm, id, _tmp) = core_with_running_vm("shutdown-wait");
    let gate = Arc::new(SnapshotGate::default());
    *vmm.snapshot_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let entered = gate.entered.notified();
    let saving = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.suspend_vm("shutdown-wait").await }
    });
    entered.await;

    core.quiesce_shutdown_ingress();
    let waiting = tokio::spawn({
        let core = Arc::clone(&core);
        async move {
            core.wait_for_suspends(std::time::Duration::from_secs(10))
                .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(!waiting.is_finished(), "shutdown did not wait for the save");

    gate.release.notify_one();
    assert_eq!(waiting.await.unwrap(), 0);
    assert_eq!(
        vm_state(&core, id),
        "suspended",
        "the save was cut short by shutdown"
    );
    saving.await.unwrap().unwrap();
}

#[tokio::test]
async fn shutdown_leaves_a_save_that_outlives_the_grace_suspending() {
    let (core, vmm, id, _tmp) = core_with_running_vm("shutdown-grace");
    hang_snapshot(&vmm, id);
    let saving = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.suspend_vm("shutdown-grace").await }
    });
    wait_until_save_is_in_the_backend(&vmm, id).await;

    core.quiesce_shutdown_ingress();
    let remaining = core
        .wait_for_suspends(std::time::Duration::from_millis(200))
        .await;
    assert_eq!(remaining, 1);
    let report = core.drain_vms().await;
    assert_eq!(report.stopped, 0, "the drain stopped a VM that is mid-save");
    assert_eq!(
        vm_state(&core, id),
        "suspending",
        "the row was changed or deleted"
    );
    saving.abort();
}

#[tokio::test]
async fn reconcile_starts_the_ttl_clock_of_a_recovered_suspend() {
    let (core, id, tmp) = core_store_with_vm("ttlrecover", "suspending");
    write_valid_suspend_slot(tmp.path(), id);
    assert!(core.get_vm("ttlrecover").unwrap().suspended_at.is_none());

    core.reconcile_suspended_vms().await.unwrap();
    assert!(
        core.get_vm("ttlrecover").unwrap().suspended_at.is_some(),
        "without suspended_at the TTL reaper never considers the VM"
    );
}

#[tokio::test]
async fn failed_save_with_an_unresumable_vm_stays_paused_not_running() {
    let (core, vmm, id, _tmp) = core_with_running_vm("savestuck");
    arm(&vmm.fail_snapshot);
    arm(&vmm.fail_resume);

    let err = core.suspend_vm("savestuck").await.unwrap_err();
    assert!(err.to_string().contains("stays paused"), "{err}");
    assert_eq!(
        vm_state(&core, id),
        "paused",
        "core must not record running for a guest VZ still holds in Saving"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reconcile_keeps_a_complete_vz_slot_whose_manifest_is_unreadable() {
    let kind: BackendKind = "apple_vz".parse().unwrap();
    let (core, id, tmp) = core_store_with_vm_on("badmanifest", "suspending", kind);
    let slot = tmp.path().join("suspend").join(id.to_string());
    std::fs::create_dir_all(&slot).unwrap();
    for file in ["vmstate", "config.json"] {
        std::fs::write(slot.join(file), "x").unwrap();
    }
    std::fs::write(slot.join("manifest.json"), "{ not json").unwrap();

    assert_eq!(core.reconcile_suspended_vms().await.unwrap(), 1);
    assert_eq!(vm_state(&core, id), "suspended");
    assert!(slot.join("vmstate").exists());
}

#[tokio::test]
async fn a_machine_the_hypervisor_still_holds_is_never_recorded_as_torn_down() {
    let (core, vmm, id, _tmp) =
        core_with_stuck_threshold("held-save", std::time::Duration::from_millis(200));
    hang_snapshot(&vmm, id);
    vmm.wedged_vms.lock().unwrap().insert(id);
    let saving = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.suspend_vm("held-save").await }
    });
    wait_until_save_is_in_the_backend(&vmm, id).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    for attempt in ["stop", "stop again", "destroy", "resume"] {
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            match attempt {
                "destroy" => core.destroy_vm("held-save").await.map(|_| ()),
                "resume" => core.resume_vm("held-save").await.map(|_| ()),
                _ => core.stop_vm("held-save").await,
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{attempt} hung on a wedged machine"));
        let error = result.expect_err(attempt).to_string();
        assert!(
            error.contains("restart the daemon"),
            "{attempt} must say what ends it: {error}"
        );
        assert_eq!(
            vm_state(&core, id),
            "suspending",
            "{attempt} recorded a machine the hypervisor still holds as gone"
        );
    }
    assert!(core.get_vm("held-save").is_ok(), "the VM row must stay");

    // Once the hypervisor lets go, the next stop completes the teardown.
    vmm.wedged_vms.lock().unwrap().remove(&id);
    core.stop_vm("held-save").await.unwrap();
    assert_eq!(vm_state(&core, id), "stopped");
    assert!(saving.await.unwrap().is_err());
}

#[tokio::test]
async fn a_restore_the_hypervisor_still_holds_keeps_its_checkpoint_and_refuses_work() {
    let (core, vmm, id, tmp) =
        core_with_stuck_threshold("held-restore", std::time::Duration::from_millis(300));
    core.suspend_vm("held-restore").await.unwrap();
    let gate = Arc::new(SnapshotGate::default());
    *vmm.restore_gate.lock().unwrap() = Some(Arc::clone(&gate));
    vmm.wedged_vms.lock().unwrap().insert(id);
    let entered = gate.entered.notified();
    let resuming = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.resume_vm("held-restore").await }
    });
    entered.await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let error = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.stop_vm("held-restore"),
    )
    .await
    .expect("stop hung on a wedged machine")
    .expect_err("stop must not claim success")
    .to_string();
    assert!(error.contains("restart the daemon"), "{error}");
    let resume_error = core
        .resume_vm("held-restore")
        .await
        .expect_err("a resume must not start a second restore")
        .to_string();
    assert!(
        resume_error.contains("restart the daemon"),
        "{resume_error}"
    );
    assert_eq!(vm_state(&core, id), "suspended");
    let slot = SnapshotPaths::in_dir(tmp.path().join("suspend").join(id.to_string()));
    assert!(slot.vmstate.exists(), "the checkpoint must survive");
    assert!(resuming.await.unwrap().is_err());
}

#[tokio::test]
async fn the_guest_clock_is_reconciled_only_after_the_vm_is_recorded_running() {
    let (core, vmm, id, _tmp) = core_with_running_vm("clock-order");
    core.suspend_vm("clock-order").await.unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let core = Arc::clone(&core);
        let seen = Arc::clone(&seen);
        *vmm.vsock_observer.lock().unwrap() = Some(Box::new(move || {
            seen.lock().unwrap().push(vm_state(&core, id));
        }));
    }
    core.resume_vm("clock-order").await.unwrap();
    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty(), "the clock hook never ran");
    assert!(
        seen.iter().all(|state| state == "running"),
        "the guest ran with the row still {seen:?}, so a daemon exit in the clock window loses the checkpoint it already outran"
    );
}

#[tokio::test]
async fn a_guest_that_ends_right_after_its_restore_is_reported_and_recorded_stopped() {
    let (core, vmm, id, tmp) = core_with_running_vm("dies-on-restore");
    core.suspend_vm("dies-on-restore").await.unwrap();
    *vmm.agent_refusal.lock().unwrap() = Some(AgentRefusal::GuestEnded);

    let started = std::time::Instant::now();
    let error = core
        .resume_vm_reported("dies-on-restore")
        .await
        .expect_err("a dead guest is not a successful resume");

    assert!(error.to_string().contains("stopped right after"), "{error}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "a guest that has ended will never answer, so waiting for it is a stall: {:?}",
        started.elapsed()
    );
    let record = core.get_vm("dies-on-restore").unwrap();
    assert_eq!(record.state, VmLifecycleState::Stopped);
    assert_eq!(record.pid, None);
    assert_eq!(record.suspended_at, None);
    assert!(
        !tmp.path().join("suspend").join(id.to_string()).exists(),
        "the guest ran, so its saved memory may no longer match its disk"
    );
    core.destroy_vm("dies-on-restore").await.unwrap();
}

#[tokio::test]
async fn a_restored_guest_that_may_still_run_is_resumed() {
    let resume = async |name: &str, refusal: AgentRefusal| {
        let (core, vmm, _id, _tmp) = core_with_running_vm(name);
        core.suspend_vm(name).await.unwrap();
        *vmm.agent_refusal.lock().unwrap() = Some(refusal);

        let outcome = core.resume_vm_reported(name).await.unwrap();

        assert_eq!(outcome, husker_core::ResumeOutcome::Restored, "{name}");
        assert_eq!(
            core.get_vm(name).unwrap().state,
            VmLifecycleState::Running,
            "{name}"
        );
    };
    // Each waits out the full window for the agent, so they run together.
    tokio::join!(
        resume("silent-agent", AgentRefusal::AgentSilent),
        resume("unsure-backend", AgentRefusal::BackendUnsure),
    );
}

/// The resume holds the VM's name lock, so a backend that never answers must
/// not keep it from returning.
#[tokio::test(start_paused = true)]
async fn a_resume_does_not_wait_forever_for_a_backend_that_stopped_answering() {
    let (core, vmm, id, _tmp) = core_with_running_vm("hung-backend");
    core.suspend_vm("hung-backend").await.unwrap();
    *vmm.agent_refusal.lock().unwrap() = Some(AgentRefusal::BackendHung);

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        core.resume_vm_reported("hung-backend"),
    )
    .await
    .expect("the resume must end")
    .unwrap();

    assert_eq!(outcome, husker_core::ResumeOutcome::Restored);
    assert_eq!(vm_state(&core, id), "running");
}

/// One confirmed end is final: a later inspection that gets no answer must not
/// turn it into a successful resume.
#[tokio::test(start_paused = true)]
async fn a_guest_seen_to_end_is_not_reported_as_resumed_when_the_backend_falls_silent() {
    let (core, vmm, id, _tmp) = core_with_running_vm("ended-then-hung");
    core.suspend_vm("ended-then-hung").await.unwrap();
    *vmm.agent_refusal.lock().unwrap() = Some(AgentRefusal::GuestEndedThenHung);

    let error = core
        .resume_vm_reported("ended-then-hung")
        .await
        .unwrap_err();

    assert!(error.to_string().contains("stopped right after"), "{error}");
    assert_eq!(vm_state(&core, id), "stopped");
}

/// The guest is gone whether or not its row can be updated.
#[tokio::test]
async fn a_dead_guest_is_cleaned_up_even_when_its_stop_cannot_be_recorded() {
    let (core, vmm, id, tmp) = core_with_running_vm("unrecorded-end");
    core.suspend_vm("unrecorded-end").await.unwrap();
    *vmm.agent_refusal.lock().unwrap() = Some(AgentRefusal::GuestEnded);
    rusqlite::Connection::open(tmp.path().join("test.db"))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_stop BEFORE UPDATE ON vms WHEN NEW.state = 'stopped' \
             BEGIN SELECT RAISE(ABORT, 'injected stop failure'); END;",
        )
        .unwrap();

    let error = core
        .resume_vm_reported("unrecorded-end")
        .await
        .expect_err("a dead guest is not a successful resume")
        .to_string();

    assert!(error.contains("stopped right after"), "{error}");
    assert!(error.contains("injected stop failure"), "{error}");
    assert!(!tmp.path().join("suspend").join(id.to_string()).exists());
}

/// The saved memory exists only in the slot, so it goes after the stop is
/// recorded, not before.
#[tokio::test]
async fn a_stop_that_cannot_be_recorded_keeps_the_suspended_vm() {
    let (core, _vmm, id, tmp) = core_with_running_vm("unrecorded-stop");
    core.suspend_vm("unrecorded-stop").await.unwrap();
    let db = rusqlite::Connection::open(tmp.path().join("test.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_stop BEFORE UPDATE ON vms WHEN NEW.state = 'stopped' \
         BEGIN SELECT RAISE(ABORT, 'injected stop failure'); END;",
    )
    .unwrap();

    core.stop_vm("unrecorded-stop").await.unwrap_err();

    assert_eq!(vm_state(&core, id), "suspended");
    assert_eq!(
        core.resume_vm_reported("unrecorded-stop").await.unwrap(),
        husker_core::ResumeOutcome::Restored
    );
}

#[tokio::test]
async fn a_vm_the_backend_cannot_inspect_is_not_recorded_as_stopped() {
    let (core, vmm, id, _tmp) = core_with_running_vm("unsure-probe");
    let report = |state| vmm.vms.lock().unwrap().get_mut(&id).unwrap().state = state;

    report(VmState::Failed);
    let seen = core.get_vm_refreshed("unsure-probe").await.unwrap();
    assert_eq!(seen.state, VmLifecycleState::Running);
    assert_eq!(vm_state(&core, id), "running");

    report(VmState::Stopped);
    let seen = core.get_vm_refreshed("unsure-probe").await.unwrap();
    assert_eq!(seen.state, VmLifecycleState::Stopped);
    assert_eq!(vm_state(&core, id), "stopped");
}

/// A running VM whose guest address is this host's loopback, so a relay that
/// reaches the "guest" is refused at once instead of waiting for a network.
#[cfg(feature = "linux-net")]
fn core_with_forwardable_vm(
    name: &str,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<RecordingVmm>,
    tempfile::TempDir,
) {
    let (core, vmm, id, tmp) = core_with_running_vm(name);
    husker_state::StateStore::open(&tmp.path().join("test.db"))
        .unwrap()
        .update_vm_guest_ip(id, "127.0.0.1")
        .unwrap();
    (core, vmm, tmp)
}

#[cfg(feature = "linux-net")]
fn unused_port() -> u16 {
    std::net::TcpListener::bind(("0.0.0.0", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "linux-net")]
async fn accepts_connections(port: u16) -> bool {
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_ok()
}

/// Wait for a closed listener: its accept loop holds the socket until the
/// runtime has dropped the aborted task.
#[cfg(feature = "linux-net")]
async fn stops_accepting(port: u16) -> bool {
    for _ in 0..100 {
        if tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .is_ok()
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// Wait until a wake started by a connection has left `suspended`.
#[cfg(feature = "linux-net")]
async fn state_after_wake(
    core: &Arc<HuskerCore<SharedRecordingVmm>>,
    name: &str,
) -> VmLifecycleState {
    for _ in 0..100 {
        let state = core.get_vm(name).unwrap().state;
        if state != VmLifecycleState::Suspended {
            return state;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    VmLifecycleState::Suspended
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_wake_whose_guest_ends_releases_the_forwarded_port() {
    let (core, vmm, _tmp) = core_with_forwardable_vm("dead-wake");
    let port = unused_port();
    core.add_port_forward("dead-wake", port, 80, None)
        .await
        .unwrap();
    core.suspend_vm("dead-wake").await.unwrap();
    *vmm.agent_refusal.lock().unwrap() = Some(AgentRefusal::GuestEnded);

    assert!(accepts_connections(port).await, "the listener must wake it");

    assert!(
        stops_accepting(port).await,
        "nothing can wake a stopped VM, so its port must not stay bound"
    );
    // The port is released before the stop is recorded.
    let mut state = core.get_vm("dead-wake").unwrap().state;
    for _ in 0..100 {
        if state == VmLifecycleState::Stopped {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        state = core.get_vm("dead-wake").unwrap().state;
    }
    assert_eq!(state, VmLifecycleState::Stopped);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn stopping_a_suspended_vm_releases_its_forwarded_port() {
    let (core, _vmm, _tmp) = core_with_forwardable_vm("stop-suspended");
    let port = unused_port();
    core.add_port_forward("stop-suspended", port, 80, None)
        .await
        .unwrap();
    core.suspend_vm("stop-suspended").await.unwrap();
    assert!(
        tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .is_err(),
        "a suspended VM must hold its forwarded port"
    );

    core.stop_vm("stop-suspended").await.unwrap();

    assert!(stops_accepting(port).await);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_forward_removed_from_a_suspended_vm_no_longer_wakes_it() {
    let (core, _vmm, _tmp) = core_with_forwardable_vm("remove-suspended");
    let removed = unused_port();
    core.add_port_forward("remove-suspended", removed, 80, None)
        .await
        .unwrap();
    let kept = unused_port();
    core.add_port_forward("remove-suspended", kept, 81, None)
        .await
        .unwrap();
    core.suspend_vm("remove-suspended").await.unwrap();

    core.remove_port_forward("remove-suspended", removed)
        .await
        .unwrap();

    assert!(stops_accepting(removed).await);
    assert_eq!(
        core.get_vm("remove-suspended").unwrap().state,
        VmLifecycleState::Suspended
    );
    assert!(accepts_connections(kept).await);
    assert_eq!(
        state_after_wake(&core, "remove-suspended").await,
        VmLifecycleState::Running,
        "the other forward must still wake the VM"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_forward_added_to_a_suspended_vm_wakes_it() {
    let (core, _vmm, _tmp) = core_with_forwardable_vm("add-suspended");
    core.suspend_vm("add-suspended").await.unwrap();
    let port = unused_port();

    core.add_port_forward("add-suspended", port, 80, None)
        .await
        .unwrap();

    assert!(accepts_connections(port).await);
    assert_eq!(
        state_after_wake(&core, "add-suspended").await,
        VmLifecycleState::Running
    );
    assert!(
        stops_accepting(port).await,
        "the resume must close a listener added during the suspend too"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_forward_that_cannot_wake_a_suspended_vm_is_refused_and_can_be_retried() {
    let (core, _vmm, _tmp) = core_with_forwardable_vm("add-taken");
    core.suspend_vm("add-taken").await.unwrap();
    let holder = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let port = holder.local_addr().unwrap().port();

    let error = core
        .add_port_forward("add-taken", port, 80, None)
        .await
        .expect_err("another process holds the port");

    assert!(
        matches!(error, husker_core::CoreError::PortForwardConflict(taken) if taken == port),
        "{error}"
    );
    assert!(core.list_port_forwards("add-taken").unwrap().is_empty());

    drop(holder);
    core.add_port_forward("add-taken", port, 80, None)
        .await
        .unwrap();
    assert!(accepts_connections(port).await);
    assert_eq!(
        state_after_wake(&core, "add-taken").await,
        VmLifecycleState::Running
    );
}

/// The port was taken when the VM was suspended, so nothing listens on it.
/// Repeating the forward is how a user repairs that.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn repeating_a_forward_that_lost_its_port_makes_it_wake_the_vm() {
    let (core, _vmm, _tmp) = core_with_forwardable_vm("add-again");
    let holder = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let port = holder.local_addr().unwrap().port();
    core.add_port_forward("add-again", port, 80, None)
        .await
        .unwrap();
    core.suspend_vm("add-again").await.unwrap();

    let error = core
        .add_port_forward("add-again", port, 80, None)
        .await
        .expect_err("the port is still taken, so the forward cannot wake the VM");
    assert!(
        matches!(error, husker_core::CoreError::PortForwardConflict(_)),
        "{error}"
    );
    assert_eq!(core.list_port_forwards("add-again").unwrap().len(), 1);

    drop(holder);
    // The second repeat finds the listener of the first one in place.
    for _ in 0..2 {
        core.add_port_forward("add-again", port, 80, None)
            .await
            .unwrap();
    }
    assert!(accepts_connections(port).await);
    assert_eq!(
        state_after_wake(&core, "add-again").await,
        VmLifecycleState::Running
    );
}

/// Port 0 would bind an arbitrary port that no later command can name.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_forward_with_port_zero_is_refused() {
    let (core, _vmm, _tmp) = core_with_forwardable_vm("port-zero");
    for suspended in [false, true] {
        if suspended {
            core.suspend_vm("port-zero").await.unwrap();
        }
        for (host_port, guest_port) in [(0, 80), (unused_port(), 0)] {
            let error = core
                .add_port_forward("port-zero", host_port, guest_port, None)
                .await
                .expect_err("port 0 names no port");
            assert!(
                matches!(error, husker_core::CoreError::InvalidArgument(_)),
                "{error}"
            );
        }
        assert!(core.list_port_forwards("port-zero").unwrap().is_empty());
    }
}

/// A suspended VM with one forward, whose guest port is an echo service.
/// Returns the core, its host network, and the forwarded host port.
#[cfg(feature = "linux-net")]
async fn core_with_echoing_guest(
    name: &str,
) -> (
    Arc<HuskerCore<SharedRecordingVmm>>,
    Arc<AcceptingHostNetwork>,
    u16,
    tempfile::TempDir,
) {
    let service = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let guest_port = service.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = service.accept().await {
            tokio::spawn(async move {
                let (mut from, mut to) = connection.split();
                let _ = tokio::io::copy(&mut from, &mut to).await;
            });
        }
    });

    let (core, _vmm, tmp) = core_with_forwardable_vm(name);
    let network = Arc::new(AcceptingHostNetwork::default());
    let core = Arc::into_inner(core).expect("the core has one owner");
    let core = Arc::new(core.with_host_network(network.clone()));
    let port = unused_port();
    core.suspend_vm(name).await.unwrap();
    core.add_port_forward(name, port, guest_port, None)
        .await
        .unwrap();
    (core, network, port, tmp)
}

/// Send bytes through a forwarded host port and get them back from the guest.
#[cfg(feature = "linux-net")]
async fn guest_echoes(port: u16) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut connection = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        connection.write_all(b"ping").await?;
        let mut answer = [0; 4];
        connection.read_exact(&mut answer).await?;
        assert_eq!(&answer, b"ping");
        Ok(())
    })
    .await?
}

/// A listener that outlives its suspend serves a running VM. When that VM is
/// paused on purpose, a connection reaches it but does not resume it.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_connection_to_a_kept_listener_leaves_a_paused_vm_paused() {
    let (core, network, port, _tmp) = core_with_echoing_guest("held").await;
    network.fail_next_forward();
    core.resume_vm("held").await.unwrap();
    core.pause_vm("held").await.unwrap();

    // The echo service is outside the paused guest, so it answers, which shows
    // that the relay got past the point where it wakes a suspended VM.
    guest_echoes(port).await.unwrap();

    assert_eq!(core.get_vm("held").unwrap().state, "paused");
}

/// The rules are installed when the VM resumes. A port whose rule fails must
/// stay reachable, across another suspend too, until the rule is in place.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_forward_whose_rule_fails_at_resume_is_served_until_it_is_repaired() {
    let (core, network, port, _tmp) = core_with_echoing_guest("owner").await;

    for _ in 0..2 {
        network.fail_next_forward();
        core.resume_vm("owner").await.unwrap();
        assert_eq!(network.rule_count(), 0);
        guest_echoes(port).await.expect("the forward is dead");

        core.suspend_vm("owner").await.unwrap();
        guest_echoes(port)
            .await
            .expect("a suspended VM lost its listener");
        // The answer came through the woken VM, so the wake is complete.
        assert_eq!(network.rule_count(), 1, "the wake installs the rule");
        core.suspend_vm("owner").await.unwrap();
    }

    network.fail_next_forward();
    core.resume_vm("owner").await.unwrap();
    let before = network.rules_added();
    let guest_port = core.list_port_forwards("owner").unwrap()[0].guest_port;
    // The first repeat installs the rule, the second finds it in place.
    for _ in 0..2 {
        core.add_port_forward("owner", port, guest_port, None)
            .await
            .unwrap();
        assert_eq!(network.rule_count(), 1);
        assert_eq!(network.rules_added(), before + 1);
    }
    assert!(stops_accepting(port).await, "the relay outlived the repair");
}

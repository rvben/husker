use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use husker_agent_proto::{
    AgentRequest, AgentResponse, GuestPowerAction, read_message, write_message,
};
use husker_core::{
    BootKind, CommitVmImageRequest, CoreError, CreateHostGroupRequest, CreateSecretRequest,
    CreateServiceRequest, CreateSnapshotRequest, CreateVmRequest, DrainReport, ExportImageRequest,
    HuskerCore, ImageKind, ImageRecord, ImportImageRequest, NetworkMode, RestoreSnapshotRequest,
    RotateSecretRequest, UserdataStatus,
};
#[cfg(feature = "linux-net")]
use husker_state::PortForwardRecord;
use husker_state::{StateStore, VmLifecycleState, VmRecord};
use husker_storage::StorageConfig;
use husker_vmm::{
    BackendKind, CreatedVm, RestoreTarget, SnapshotMeta, SnapshotPaths, VmConfig, VmInfo, VmState,
    VmmBackend, VmmError,
};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;

/// Serializes the `run_userdata` tests, which drive the real guest agent on the
/// host and so share the host path `/tmp/husker-userdata.sh`. This in-process
/// mutex only covers `cargo test` (tests as threads in one process). Under
/// nextest each test runs in its own process, so the `husker-userdata-serial`
/// test-group in `.config/nextest.toml` provides the cross-process serialization.
fn userdata_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// How the mock answers `stop_vm` for one VM. Absent means a normal stop.
#[derive(Clone)]
enum StopBehavior {
    /// Return an error without touching the VM.
    Fail,
    /// Never return, like a backend whose process wait wedges.
    Hang,
    /// Wait for every other participant on the barrier before stopping, so
    /// the stop only completes when the drain runs the stops concurrently.
    Rendezvous(Arc<tokio::sync::Barrier>),
}

struct MockInner {
    vms: Mutex<HashMap<Uuid, VmInfo>>,
    stop_behaviors: Mutex<HashMap<Uuid, StopBehavior>>,
    /// Every `stop_vm` call with the state the VM was in when it arrived.
    stop_calls: Mutex<Vec<(Uuid, Option<VmState>)>>,
    create_gate: Mutex<Option<Arc<CreateGate>>>,
    #[cfg(not(feature = "linux-net"))]
    destroy_gate: Mutex<Option<Arc<DestroyGate>>>,
    pause_gate: Mutex<Option<Arc<PauseGate>>>,
    agent_socket: Mutex<Option<PathBuf>>,
    vsock_connect_calls: std::sync::atomic::AtomicUsize,
    // Only needed by the kernel_args_composition tests (not(linux-net) builds).
    #[cfg(not(feature = "linux-net"))]
    last_config: Mutex<Option<VmConfig>>,
}

#[derive(Default)]
struct CreateGate {
    entered: Notify,
    release: Notify,
}

#[cfg(not(feature = "linux-net"))]
#[derive(Default)]
struct DestroyGate {
    entered: Notify,
    release: Notify,
}

#[derive(Default)]
struct PauseGate {
    entered: Notify,
    release: Notify,
}

#[derive(Clone)]
struct MockVmm {
    inner: Arc<MockInner>,
    selection_backend: BackendKind,
    serial_log_dir: Option<&'static str>,
    suspend_refusal: Option<&'static str>,
}

impl MockVmm {
    fn new() -> Self {
        Self {
            inner: Arc::new(MockInner {
                vms: Mutex::new(HashMap::new()),
                stop_behaviors: Mutex::new(HashMap::new()),
                stop_calls: Mutex::new(Vec::new()),
                create_gate: Mutex::new(None),
                #[cfg(not(feature = "linux-net"))]
                destroy_gate: Mutex::new(None),
                pause_gate: Mutex::new(None),
                agent_socket: Mutex::new(None),
                vsock_connect_calls: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(not(feature = "linux-net"))]
                last_config: Mutex::new(None),
            }),
            selection_backend: BackendKind::AppleVz,
            serial_log_dir: None,
            suspend_refusal: None,
        }
    }

    /// Make `suspend_support` refuse every VM with `reason`.
    #[cfg(not(feature = "linux-net"))]
    fn with_suspend_refusal(mut self, reason: &'static str) -> Self {
        self.suspend_refusal = Some(reason);
        self
    }

    fn with_selection_backend(mut self, backend_kind: BackendKind) -> Self {
        self.selection_backend = backend_kind;
        self
    }

    /// Nest serial logs in a per-VM directory, as a backend whose VMs run in
    /// their own runtime subdirectory does.
    fn with_serial_log_dir(mut self, prefix: &'static str) -> Self {
        self.serial_log_dir = Some(prefix);
        self
    }

    async fn set_agent_socket(&self, socket_path: Option<PathBuf>) {
        *self.inner.agent_socket.lock().await = socket_path;
    }

    async fn upsert_vm(&self, info: VmInfo) {
        self.inner.vms.lock().await.insert(info.id, info);
    }

    async fn set_stop_behavior(&self, id: Uuid, behavior: StopBehavior) {
        self.inner.stop_behaviors.lock().await.insert(id, behavior);
    }

    async fn mark_stop_failure(&self, id: Uuid) {
        self.set_stop_behavior(id, StopBehavior::Fail).await;
    }

    async fn clear_stop_failure(&self, id: Uuid) {
        self.inner.stop_behaviors.lock().await.remove(&id);
    }

    async fn stop_call_count(&self) -> usize {
        self.inner.stop_calls.lock().await.len()
    }

    /// The state each `stop_vm` call found its VM in, in call order. A stop
    /// that arrives after the guest ended itself sees `Stopped`.
    async fn states_seen_by_stop(&self) -> Vec<Option<VmState>> {
        self.inner
            .stop_calls
            .lock()
            .await
            .iter()
            .map(|(_, state)| *state)
            .collect()
    }

    /// The VM process exited on its own, as after a guest reboot or power-off.
    async fn mark_exited(&self, id: Uuid) {
        if let Some(vm) = self.inner.vms.lock().await.get_mut(&id) {
            vm.state = VmState::Stopped;
            vm.pid = None;
        }
    }

    #[cfg(not(feature = "linux-net"))]
    async fn block_next_create(&self) -> Arc<CreateGate> {
        let gate = Arc::new(CreateGate::default());
        *self.inner.create_gate.lock().await = Some(Arc::clone(&gate));
        gate
    }

    #[cfg(not(feature = "linux-net"))]
    async fn block_next_destroy(&self) -> Arc<DestroyGate> {
        let gate = Arc::new(DestroyGate::default());
        *self.inner.destroy_gate.lock().await = Some(Arc::clone(&gate));
        gate
    }

    async fn block_next_pause(&self) -> Arc<PauseGate> {
        let gate = Arc::new(PauseGate::default());
        *self.inner.pause_gate.lock().await = Some(Arc::clone(&gate));
        gate
    }

    #[cfg(not(feature = "linux-net"))]
    async fn last_config(&self) -> Option<VmConfig> {
        self.inner.last_config.lock().await.clone()
    }
}

impl VmmBackend for MockVmm {
    type VsockStream = tokio::net::UnixStream;

    async fn suspend_support(&self, _id: Uuid) -> Result<(), VmmError> {
        match self.suspend_refusal {
            Some(reason) => Err(VmmError::Unsupported(reason.into())),
            None => Ok(()),
        }
    }

    async fn create_vm(
        &self,
        selection: husker_vmm::BackendSelection,
        config: VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        let id = config.requested_id.unwrap_or_else(Uuid::new_v4);
        let info = VmInfo {
            id,
            name: config.name.clone(),
            state: VmState::Running,
            pid: Some(9999),
            vcpu_count: config.vcpu_count,
            mem_size_mib: config.mem_size_mib,
            vsock_cid: config.vsock_cid,
        };
        #[cfg(not(feature = "linux-net"))]
        {
            *self.inner.last_config.lock().await = Some(config);
        }
        // linux-net builds capture nothing; consume config to avoid an unused-variable warning.
        #[cfg(feature = "linux-net")]
        let _ = config;
        if let Some(gate) = self.inner.create_gate.lock().await.take() {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        self.upsert_vm(info.clone()).await;
        Ok(CreatedVm::new(info, selection))
    }

    async fn stop_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let state_on_arrival = self.inner.vms.lock().await.get(&id).map(|vm| vm.state);
        self.inner
            .stop_calls
            .lock()
            .await
            .push((id, state_on_arrival));
        let behavior = self.inner.stop_behaviors.lock().await.get(&id).cloned();
        match behavior {
            Some(StopBehavior::Fail) => {
                return Err(VmmError::ProcessError("injected stop failure".into()));
            }
            Some(StopBehavior::Hang) => std::future::pending::<()>().await,
            Some(StopBehavior::Rendezvous(barrier)) => {
                barrier.wait().await;
            }
            None => {}
        }
        let mut vms = self.inner.vms.lock().await;
        match vms.get_mut(&id) {
            Some(vm) => {
                vm.state = VmState::Stopped;
                Ok(())
            }
            None => Err(VmmError::VmNotFound(id)),
        }
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        #[cfg(not(feature = "linux-net"))]
        if let Some(gate) = self.inner.destroy_gate.lock().await.take() {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        self.inner.vms.lock().await.remove(&id);
        Ok(())
    }

    async fn abort_create(&self, id: Uuid) -> Result<(), VmmError> {
        self.inner.vms.lock().await.remove(&id);
        Ok(())
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        self.inner
            .vms
            .lock()
            .await
            .get(&id)
            .cloned()
            .ok_or(VmmError::VmNotFound(id))
    }

    async fn pause_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if let Some(gate) = self.inner.pause_gate.lock().await.take() {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        let mut vms = self.inner.vms.lock().await;
        match vms.get_mut(&id) {
            Some(vm) => {
                vm.state = VmState::Paused;
                Ok(())
            }
            None => Err(VmmError::VmNotFound(id)),
        }
    }

    async fn resume_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let mut vms = self.inner.vms.lock().await;
        match vms.get_mut(&id) {
            Some(vm) => {
                vm.state = VmState::Running;
                Ok(())
            }
            None => Err(VmmError::VmNotFound(id)),
        }
    }

    async fn snapshot_vm(&self, _id: Uuid, _dst: &SnapshotPaths) -> Result<SnapshotMeta, VmmError> {
        Err(VmmError::Unsupported("mock".into()))
    }

    async fn restore_vm(
        &self,
        _src: &SnapshotPaths,
        _target: RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        Err(VmmError::Unsupported("mock".into()))
    }

    async fn vsock_connect(&self, id: Uuid, _port: u32) -> Result<Self::VsockStream, VmmError> {
        self.inner
            .vsock_connect_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if !self.inner.vms.lock().await.contains_key(&id) {
            return Err(VmmError::VmNotFound(id));
        }

        let socket_path = self
            .inner
            .agent_socket
            .lock()
            .await
            .clone()
            .ok_or_else(|| VmmError::ProcessError("agent socket not configured".into()))?;

        tokio::net::UnixStream::connect(&socket_path)
            .await
            .map_err(VmmError::Io)
    }

    async fn set_balloon(&self, _id: Uuid, _amount_mib: u32) -> Result<(), VmmError> {
        Ok(())
    }

    fn serial_log_file(&self, id: Uuid) -> PathBuf {
        let file = PathBuf::from(format!("{id}.serial.log"));
        match self.serial_log_dir {
            Some(prefix) => PathBuf::from(format!("{prefix}-{id}")).join(file),
            None => file,
        }
    }

    fn backend_kind(&self) -> &'static str {
        "apple_vz"
    }

    fn select_backend(
        &self,
        requirements: husker_vmm::BackendRequirements,
    ) -> Result<husker_vmm::BackendSelection, VmmError> {
        let backend = requirements
            .requested
            .map(BackendKind::from)
            .unwrap_or(self.selection_backend);
        Ok(husker_vmm::BackendSelection::new(requirements, backend))
    }
}

#[allow(clippy::too_many_arguments)]
fn vm_record(
    id: Uuid,
    name: &str,
    state: &str,
    userdata: Option<String>,
    userdata_status: Option<UserdataStatus>,
    userdata_env: Option<String>,
    guest_ip: Option<String>,
    tap_device: Option<String>,
) -> VmRecord {
    let now = jiff::Timestamp::now();
    VmRecord {
        id,
        name: name.to_string(),
        state: state.parse().expect("test fixture uses a known VM state"),
        pid: Some(9999),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 7,
        tap_device,
        host_ip: Some("172.20.0.1".into()),
        guest_ip,
        kernel_path: "/tmp/vmlinux".into(),
        rootfs_path: "/tmp/rootfs.ext4".into(),
        created_at: now,
        updated_at: now,
        userdata,
        userdata_status,
        userdata_env,
        service_id: None,
        service_ordinal: None,
        vmm: BackendKind::Firecracker,
        boot_mode: BootKind::DirectKernel,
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
    }
}

fn build_core(
    mock: MockVmm,
    state: StateStore,
    data_dir: &Path,
    runtime_dir: &Path,
) -> Arc<HuskerCore<MockVmm>> {
    let storage = StorageConfig {
        data_dir: data_dir.to_path_buf(),
        state_dir: data_dir.to_path_buf(),
    };

    #[cfg(feature = "linux-net")]
    {
        Arc::new(HuskerCore::new(
            mock,
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec!["8.8.8.8".into()],
            runtime_dir.to_path_buf(),
        ))
    }

    #[cfg(not(feature = "linux-net"))]
    {
        Arc::new(HuskerCore::new(
            mock,
            state,
            storage,
            runtime_dir.to_path_buf(),
        ))
    }
}

async fn spawn_agent() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = husker_agent::handle_connection(stream).await;
            });
        }
    });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    (dir, path)
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn macos_forward_uses_agent_and_refuses_replacement_vm() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    let (_agent_dir, socket) = spawn_agent().await;
    let tmp = tempfile::tempdir().unwrap();
    let database = tmp.path().join("state.db");
    let state = StateStore::open(&database).unwrap();
    let id = Uuid::new_v4();
    let mut record = vm_record(
        id,
        "forward",
        "running",
        None,
        None,
        None,
        Some("192.0.2.1".into()),
        None,
    );
    state.insert_vm(&record).unwrap();
    let mock = MockVmm::new();
    mock.set_agent_socket(Some(socket)).await;
    mock.upsert_vm(VmInfo {
        id,
        name: "forward".into(),
        state: VmState::Running,
        pid: None,
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 7,
    })
    .await;
    let core = build_core(mock.clone(), state, tmp.path(), tmp.path());
    let guest = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
    let port = guest.local_addr().unwrap().port();
    let echo_listener = Arc::clone(&guest);
    let echo = tokio::spawn(async move {
        let (mut socket, _) = echo_listener.accept().await.unwrap();
        let mut data = Vec::new();
        socket.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, [0, 255, 128, 42]);
        socket.write_all(&data).await.unwrap();
    });
    let forward = core
        .add_port_forward("forward", 0, port, None)
        .await
        .unwrap();
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", forward.host_port))
        .await
        .unwrap();
    client.write_all(&[0, 255, 128, 42]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, [0, 255, 128, 42]);
    echo.await.unwrap();
    assert_eq!(
        mock.inner
            .vsock_connect_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while core.active_session_count(id) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Simulate a stale listener after state replacement. A name match must
    // never attach an old forward to the new VM or fall back to its IP.
    let state = StateStore::open(&database).unwrap();
    state.delete_vm(id).unwrap();
    record.id = Uuid::new_v4();
    state.insert_vm(&record).unwrap();
    mock.upsert_vm(VmInfo {
        id: record.id,
        name: "forward".into(),
        state: VmState::Running,
        pid: None,
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 8,
    })
    .await;
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", forward.host_port))
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(core.active_session_count(record.id), 0);
    assert_eq!(
        mock.inner
            .vsock_connect_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), guest.accept())
            .await
            .is_err()
    );
    // The dialer holds a weak controller reference, so forwards cannot leak it.
    let weak = Arc::downgrade(&core);
    drop(core);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn drain_vms_stops_running_and_paused() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();

    let running_id = Uuid::new_v4();
    let paused_id = Uuid::new_v4();
    let stopped_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            running_id,
            "running-vm",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    state
        .insert_vm(&vm_record(
            paused_id,
            "paused-vm",
            "paused",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    state
        .insert_vm(&vm_record(
            stopped_id,
            "stopped-vm",
            "stopped",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    mock.upsert_vm(VmInfo {
        id: running_id,
        name: "running-vm".into(),
        state: VmState::Running,
        pid: Some(1),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 7,
    })
    .await;
    mock.upsert_vm(VmInfo {
        id: paused_id,
        name: "paused-vm".into(),
        state: VmState::Paused,
        pid: Some(2),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 8,
    })
    .await;
    mock.upsert_vm(VmInfo {
        id: stopped_id,
        name: "stopped-vm".into(),
        state: VmState::Stopped,
        pid: Some(3),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 9,
    })
    .await;

    let core = build_core(mock.clone(), state, &data_dir, &runtime_dir);
    let drained = core.drain_vms().await;
    assert_eq!(
        drained,
        DrainReport {
            stopped: 2,
            unclean: 0
        }
    );
    assert_eq!(mock.stop_call_count().await, 2);
    let running = core.get_vm("running-vm").unwrap();
    assert_eq!(running.state, "stopped");
    assert_eq!(running.pid, None);
    let paused = core.get_vm("paused-vm").unwrap();
    assert_eq!(paused.state, "stopped");
    assert_eq!(paused.pid, None);
    assert_eq!(core.get_vm("stopped-vm").unwrap().state, "stopped");
}

#[tokio::test]
async fn drain_vms_continues_when_stop_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id, "vm-fail", "running", None, None, None, None, None,
        ))
        .unwrap();

    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-fail".into(),
        state: VmState::Running,
        pid: Some(4),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 10,
    })
    .await;
    mock.mark_stop_failure(vm_id).await;

    let core = build_core(mock.clone(), state, &data_dir, &runtime_dir);
    let drained = core.drain_vms().await;
    assert_eq!(
        drained,
        DrainReport {
            stopped: 1,
            unclean: 1
        }
    );
    assert_eq!(mock.stop_call_count().await, 1);
    assert_eq!(core.get_vm("vm-fail").unwrap().state, "stopped");
}

#[tokio::test]
async fn drain_vms_returns_zero_when_no_vm_needs_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "already-stopped",
            "stopped",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    assert_eq!(core.drain_vms().await, DrainReport::default());
}

/// Two live VMs whose stops only complete once both are in flight: a serial
/// drain parks on the first barrier forever, a concurrent drain finishes.
#[tokio::test]
async fn drain_vms_stops_live_vms_concurrently() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut ids = Vec::new();
    for (ordinal, name) in ["first-vm", "second-vm"].into_iter().enumerate() {
        let id = Uuid::new_v4();
        state
            .insert_vm(&vm_record(
                id, name, "running", None, None, None, None, None,
            ))
            .unwrap();
        mock.upsert_vm(VmInfo {
            id,
            name: name.into(),
            state: VmState::Running,
            pid: Some(20 + ordinal as u32),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 20 + ordinal as u32,
        })
        .await;
        mock.set_stop_behavior(id, StopBehavior::Rendezvous(Arc::clone(&barrier)))
            .await;
        ids.push(id);
    }

    let core = build_core(mock.clone(), state, &data_dir, &runtime_dir);
    let drained = tokio::time::timeout(std::time::Duration::from_secs(5), core.drain_vms())
        .await
        .expect("a drain that stops VMs one after another never passes the rendezvous");
    assert_eq!(
        drained,
        DrainReport {
            stopped: 2,
            unclean: 0
        }
    );
    assert_eq!(mock.stop_call_count().await, 2);
    for name in ["first-vm", "second-vm"] {
        assert_eq!(core.get_vm(name).unwrap().state, "stopped");
    }
}

/// A backend stop that never returns must not hold the drain: the VM is
/// counted unclean, its state is still reconciled, and the drain completes
/// within the per-VM stop timeout.
#[tokio::test(start_paused = true)]
async fn drain_vms_bounds_a_stop_that_never_returns() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id, "vm-hang", "running", None, None, None, None, None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-hang".into(),
        state: VmState::Running,
        pid: Some(5),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 11,
    })
    .await;
    mock.set_stop_behavior(vm_id, StopBehavior::Hang).await;

    let core = build_core(mock.clone(), state, &data_dir, &runtime_dir);
    let started = tokio::time::Instant::now();
    let bound = husker_core::DRAIN_STOP_TIMEOUT + std::time::Duration::from_secs(60);
    let drained = tokio::time::timeout(bound, core.drain_vms())
        .await
        .expect("the drain must give up on a stop that never returns");
    assert_eq!(
        drained,
        DrainReport {
            stopped: 1,
            unclean: 1
        }
    );
    assert!(
        started.elapsed() >= husker_core::DRAIN_STOP_TIMEOUT,
        "the drain must give the stop its full timeout before giving up"
    );
    assert_eq!(mock.stop_call_count().await, 1);
    assert_eq!(core.get_vm("vm-hang").unwrap().state, "stopped");
}

#[tokio::test]
async fn serial_log_path_uses_vm_id_filename() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id, "vm-logs", "running", None, None, None, None, None,
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let path = core.serial_log_path("vm-logs").unwrap();
    assert_eq!(path, runtime_dir.join(format!("{vm_id}.serial.log")));
}

#[tokio::test]
async fn serial_log_path_follows_a_backend_that_nests_vm_runtime_files() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-nested",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    let core = build_core(
        MockVmm::new().with_serial_log_dir("worker"),
        state,
        &data_dir,
        &runtime_dir,
    );
    assert_eq!(
        core.serial_log_path("vm-nested").unwrap(),
        runtime_dir
            .join(format!("worker-{vm_id}"))
            .join(format!("{vm_id}.serial.log"))
    );
}

#[tokio::test]
async fn destroy_removes_the_serial_log_and_an_interrupted_compaction() {
    let mock = MockVmm::new().with_serial_log_dir("worker");
    let (tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-serial-cleanup",
        BackendKind::Firecracker,
        VmState::Stopped,
    )
    .await;
    let log = core.serial_log_path("vm-serial-cleanup").unwrap();
    let staging = husker_vmm::serial_log::compaction_staging_path(&log);
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, b"boot").unwrap();
    std::fs::write(&staging, b"partial").unwrap();
    // Another VM's log in the same directory is not this VM's to remove.
    let other = log.with_file_name(format!("{}.serial.log", Uuid::new_v4()));
    std::fs::write(&other, b"other").unwrap();

    core.destroy_vm("vm-serial-cleanup").await.unwrap();

    assert!(!log.exists() && !staging.exists());
    assert!(other.exists());
    assert!(log.starts_with(tmp.path().join("run").join(format!("worker-{vm_id}"))));
}

#[tokio::test]
async fn serial_log_path_missing_vm_returns_error() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    let err = core.serial_log_path("no-such-vm").unwrap_err().to_string();
    assert!(
        err.contains("VM not found"),
        "unexpected missing-vm error: {err}"
    );
}

#[tokio::test]
async fn list_vms_returns_inserted_records() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "vm-a",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "vm-b",
            "stopped",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let names: std::collections::HashSet<String> = core
        .list_vms()
        .unwrap()
        .into_iter()
        .map(|vm| vm.name)
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains("vm-a"));
    assert!(names.contains("vm-b"));
}

#[tokio::test]
async fn list_vms_page_cuts_the_page_in_creation_order_and_reports_the_fleet_size() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    for name in ["vm-0", "vm-1", "vm-2"] {
        state
            .insert_vm(&vm_record(
                Uuid::new_v4(),
                name,
                "stopped",
                None,
                None,
                None,
                None,
                None,
            ))
            .unwrap();
    }
    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);

    let names = |page: husker_core::VmPage| -> (Vec<String>, usize) {
        (
            page.items.into_iter().map(|vm| vm.name).collect(),
            page.total,
        )
    };
    let fleet = vec!["vm-0".to_string(), "vm-1".to_string(), "vm-2".to_string()];

    assert_eq!(
        names(core.list_vms_page(0, None).await.unwrap()),
        (fleet, 3)
    );
    assert_eq!(
        names(core.list_vms_page(1, Some(1)).await.unwrap()),
        (vec!["vm-1".to_string()], 3)
    );
    assert_eq!(
        names(core.list_vms_page(3, None).await.unwrap()),
        (vec![], 3)
    );
    assert_eq!(
        names(core.list_vms_page(0, Some(0)).await.unwrap()),
        (vec![], 3)
    );
}

#[tokio::test]
async fn refreshed_vm_retires_the_identity_of_a_missing_vmm() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "exited-vm",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    // Deliberately leave the VMM backend empty: this is the observable state
    // after a guest-initiated shutdown that the daemon did not witness.
    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);

    let refreshed = core.get_vm_refreshed("exited-vm").await.unwrap();
    assert_eq!(refreshed.state, "stopped");
    assert_eq!(refreshed.pid, None);

    let persisted = core.get_vm("exited-vm").unwrap();
    assert_eq!(persisted.state, "stopped");
    assert_eq!(persisted.pid, None);
}

#[tokio::test]
async fn create_vm_rejects_duplicate_running_name_before_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "dup-vm",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let err = core
        .create_vm(CreateVmRequest {
            name: "dup-vm".into(),
            kernel_path: Some(PathBuf::from("/path/that/does/not/matter")),
            rootfs_path: Some(PathBuf::from("/path/that/also/does/not/matter")),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            initrd_path: None,
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: None,
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::VmAlreadyExists(ref name) if name == "dup-vm"));
}

/// A request that names a kernel path which does not exist is refused as an
/// invalid argument naming that path, before any resource is allocated.
#[tokio::test]
async fn create_vm_missing_named_kernel_is_an_invalid_argument() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    let err = core
        .create_vm(CreateVmRequest {
            name: "vm-missing-kernel".into(),
            kernel_path: Some(tmp.path().join("missing-kernel")),
            rootfs_path: Some(tmp.path().join("missing-rootfs")),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            initrd_path: None,
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: None,
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let expected = format!(
        "kernel not found: {}",
        tmp.path().join("missing-kernel").display()
    );
    assert!(
        matches!(&err, CoreError::InvalidArgument(message) if *message == expected),
        "unexpected create_vm error: {err:?}"
    );
}

/// An idle opt-in on a backend without full-state snapshots is refused before
/// any resource is allocated, and the error names both the rejected backend
/// and the backends that would accept it.
#[tokio::test]
async fn create_vm_rejects_an_idle_opt_in_on_a_backend_without_snapshots() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let kernel = tmp.path().join("vmlinux");
    let rootfs = tmp.path().join("rootfs.ext4");
    // An ARM64 Image header, so the macOS kernel-format check lets the request
    // reach the idle gate.
    let mut header = vec![0u8; 64];
    header[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, &header).unwrap();
    std::fs::write(&rootfs, b"rootfs").unwrap();

    let mock = MockVmm::new().with_selection_backend(BackendKind::Qemu);
    let core = build_core(
        mock.clone(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    let err = core
        .create_vm(CreateVmRequest {
            name: "idle-on-qemu".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            idle: Some(true),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let CoreError::InvalidArgument(message) = err else {
        panic!("expected InvalidArgument, got {err:?}");
    };
    assert!(
        message.contains("qemu") && message.contains("apple_vz") && message.contains("firecracker"),
        "unexpected message: {message}"
    );
    assert!(
        mock.inner.vms.lock().await.is_empty(),
        "no VM may be created"
    );
    assert!(
        core.list_vms().unwrap().is_empty(),
        "nothing may be persisted"
    );
}

/// A backend that takes snapshots can still refuse one VM's shape. An idle
/// opt-in on such a VM is refused at creation with the backend's reason and
/// the half-created VM is unwound.
///
/// The `linux-net` create path prepares a real rootfs and tap device before
/// the check runs, which this fixture cannot provide; the check itself is one
/// shared call on both paths.
#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn create_vm_rejects_an_idle_opt_in_the_backend_cannot_suspend() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let kernel = tmp.path().join("vmlinux");
    let rootfs = tmp.path().join("rootfs.ext4");
    let mut header = vec![0u8; 64];
    header[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, &header).unwrap();
    std::fs::write(&rootfs, b"rootfs").unwrap();

    let mock = MockVmm::new().with_suspend_refusal("framework cannot save this configuration");
    let core = build_core(
        mock.clone(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    let err = core
        .create_vm(CreateVmRequest {
            name: "idle-refused".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            idle: Some(true),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let CoreError::InvalidArgument(message) = err else {
        panic!("expected InvalidArgument, got {err:?}");
    };
    assert!(
        message.contains("framework cannot save this configuration"),
        "{message}"
    );
    assert!(mock.inner.vms.lock().await.is_empty(), "VM must be unwound");
    assert!(core.list_vms().unwrap().is_empty());
}

#[tokio::test]
async fn create_vm_replaces_stopped_vm_before_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "replace-vm",
            "stopped",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "replace-vm".into(),
        state: VmState::Stopped,
        pid: Some(9),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 15,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    let err = core
        .create_vm(CreateVmRequest {
            name: "replace-vm".into(),
            kernel_path: Some(tmp.path().join("missing-kernel-after-replace")),
            rootfs_path: Some(tmp.path().join("missing-rootfs-after-replace")),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            initrd_path: None,
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: None,
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("kernel not found"),
        "unexpected create_vm error after replace: {err}"
    );
    assert!(matches!(
        core.get_vm("replace-vm"),
        Err(CoreError::VmNotFound(_))
    ));
}

#[tokio::test]
async fn run_userdata_marks_completed_on_success() {
    let _serial = userdata_test_lock().lock().await;
    let (_dir, socket_path) = spawn_agent().await;

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    mock.set_agent_socket(Some(socket_path)).await;

    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-userdata-ok",
            "running",
            Some("exit 0".into()),
            Some(UserdataStatus::Pending),
            Some(serde_json::to_string(&vec![("GREETING", "hello")]).unwrap()),
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-userdata-ok".into(),
        state: VmState::Running,
        pid: Some(5),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 11,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    core.run_userdata("vm-userdata-ok").await.unwrap();
    let vm = core.get_vm("vm-userdata-ok").unwrap();
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Completed));
}

#[tokio::test]
async fn run_userdata_captures_output_to_log() {
    let _serial = userdata_test_lock().lock().await;
    let (_dir, socket_path) = spawn_agent().await;

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    mock.set_agent_socket(Some(socket_path)).await;

    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-userdata-log",
            "running",
            Some("echo husker-marker-9f3 >&2; echo on-stdout".into()),
            Some(UserdataStatus::Pending),
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-userdata-log".into(),
        state: VmState::Running,
        pid: Some(5),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 11,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    core.run_userdata("vm-userdata-log").await.unwrap();

    // The script's stdout and stderr are captured to the userdata log so they
    // can be inspected via `husker logs <name> --userdata`.
    let log_path = core.userdata_log_path("vm-userdata-log").unwrap();
    let captured = std::fs::read_to_string(&log_path).unwrap();
    assert!(
        captured.contains("on-stdout"),
        "stdout captured: {captured}"
    );
    assert!(
        captured.contains("husker-marker-9f3"),
        "stderr captured: {captured}"
    );
    assert!(
        captured.contains("[stderr]"),
        "stderr section labeled: {captured}"
    );
}

#[tokio::test]
async fn run_userdata_marks_failed_on_nonzero_exit() {
    let _serial = userdata_test_lock().lock().await;
    let (_dir, socket_path) = spawn_agent().await;

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    mock.set_agent_socket(Some(socket_path)).await;

    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-userdata-fail",
            "running",
            Some("exit 37".into()),
            Some(UserdataStatus::Pending),
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-userdata-fail".into(),
        state: VmState::Running,
        pid: Some(6),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 12,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    core.run_userdata("vm-userdata-fail").await.unwrap();
    let vm = core.get_vm("vm-userdata-fail").unwrap();
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Failed));
}

#[tokio::test]
async fn run_userdata_without_script_is_noop() {
    let _serial = userdata_test_lock().lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();

    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-no-userdata",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-no-userdata".into(),
        state: VmState::Running,
        pid: Some(7),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 13,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    core.run_userdata("vm-no-userdata").await.unwrap();
    let vm = core.get_vm("vm-no-userdata").unwrap();
    assert!(vm.userdata_status.is_none());
}

#[tokio::test]
async fn stop_cancels_and_joins_awaited_userdata_before_stopping_vm() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-cancel-userdata",
            "running",
            Some("exit 0".into()),
            Some(UserdataStatus::Pending),
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-cancel-userdata".into(),
        state: VmState::Running,
        pid: Some(8),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 14,
    })
    .await;

    // No agent socket is configured, so the owned job stays in its readiness
    // loop until lifecycle cancellation arrives.
    let core = build_core(mock, state, &data_dir, &runtime_dir);
    let running_core = Arc::clone(&core);
    let run = tokio::spawn(async move { running_core.run_userdata("vm-cancel-userdata").await });

    for _ in 0..100 {
        if core.get_vm("vm-cancel-userdata").unwrap().userdata_status
            == Some(UserdataStatus::Running)
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        core.get_vm("vm-cancel-userdata").unwrap().userdata_status,
        Some(UserdataStatus::Running)
    );

    core.stop_vm("vm-cancel-userdata").await.unwrap();
    let error = run.await.unwrap().unwrap_err();
    assert!(
        matches!(error, CoreError::UserdataCancelled(ref name) if name == "vm-cancel-userdata")
    );

    let vm = core.get_vm("vm-cancel-userdata").unwrap();
    assert_eq!(vm.state, VmLifecycleState::Stopped);
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Interrupted));
    assert!(
        !core.spawn_userdata(&vm).await,
        "a delayed automatic spawn must not start after the VM has stopped"
    );
    assert_eq!(
        core.get_vm("vm-cancel-userdata").unwrap().userdata_status,
        Some(UserdataStatus::Interrupted)
    );
}

#[tokio::test]
async fn stop_marks_unregistered_pending_userdata_interrupted() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-pending-before-spawn",
            "running",
            Some("exit 0".into()),
            Some(UserdataStatus::Pending),
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-pending-before-spawn".into(),
        state: VmState::Running,
        pid: Some(11),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 17,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    core.stop_vm("vm-pending-before-spawn").await.unwrap();
    let vm = core.get_vm("vm-pending-before-spawn").unwrap();
    assert_eq!(vm.state, VmLifecycleState::Stopped);
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Interrupted));
    assert!(!core.spawn_userdata(&vm).await);
}

#[tokio::test]
async fn stop_failure_restarts_interrupted_userdata_on_the_live_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-userdata-stop-rollback",
            "running",
            Some("exit 0".into()),
            Some(UserdataStatus::Pending),
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-userdata-stop-rollback".into(),
        state: VmState::Running,
        pid: Some(10),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 16,
    })
    .await;
    mock.mark_stop_failure(vm_id).await;

    let core = build_core(mock.clone(), state, &data_dir, &runtime_dir);
    assert!(
        core.spawn_userdata(
            &core
                .get_vm("vm-userdata-stop-rollback")
                .expect("inserted VM")
        )
        .await
    );
    assert_eq!(
        core.get_vm("vm-userdata-stop-rollback")
            .unwrap()
            .userdata_status,
        Some(UserdataStatus::Running)
    );

    let error = core.stop_vm("vm-userdata-stop-rollback").await.unwrap_err();
    assert!(matches!(error, CoreError::Vmm(VmmError::ProcessError(_))));
    let vm = core.get_vm("vm-userdata-stop-rollback").unwrap();
    assert_eq!(vm.state, VmLifecycleState::Running);
    assert_eq!(
        vm.userdata_status,
        Some(UserdataStatus::Running),
        "the rollback must durably re-claim the restarted job"
    );

    mock.clear_stop_failure(vm_id).await;
    core.stop_vm("vm-userdata-stop-rollback").await.unwrap();
    let vm = core.get_vm("vm-userdata-stop-rollback").unwrap();
    assert_eq!(vm.state, VmLifecycleState::Stopped);
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Interrupted));
}

/// A core over `mock` with one VM named `name`, recorded on `backend` in the
/// state store and mirrored in the mock in `live` state.
async fn core_with_vm(
    mock: &MockVmm,
    name: &str,
    backend: BackendKind,
    live: VmState,
) -> (tempfile::TempDir, Arc<HuskerCore<MockVmm>>, Uuid) {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let vm_id = Uuid::new_v4();
    let recorded = match live {
        VmState::Paused => "paused",
        _ => "running",
    };
    let mut record = vm_record(vm_id, name, recorded, None, None, None, None, None);
    record.vmm = backend;
    state.insert_vm(&record).unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: name.into(),
        state: live,
        pid: Some(21),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 23,
    })
    .await;

    let core = build_core(mock.clone(), state, &data_dir, &runtime_dir);
    (tmp, core, vm_id)
}

/// A guest agent stand-in for the shutdown request. It records the power
/// action the host asks for, acknowledges it as planned after `flush` (the
/// time the guest's sync takes), and once the host closes the connection ends
/// the mock VM the way a real guest would, unless `exits` is false (a guest
/// that acknowledges and then hangs).
async fn spawn_shutdown_responder(
    mock: MockVmm,
    vm_id: Uuid,
    flush: std::time::Duration,
    exits: bool,
) -> (
    tempfile::TempDir,
    PathBuf,
    Arc<std::sync::Mutex<Vec<GuestPowerAction>>>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let requested = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&requested);

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request: AgentRequest = read_message(&mut stream).await.unwrap().unwrap();
            let AgentRequest::Shutdown { power } = request else {
                panic!("the shutdown responder only answers Shutdown, got {request:?}");
            };
            seen.lock().unwrap().push(power);
            // The real agent syncs the guest's storage before it answers.
            tokio::time::sleep(flush).await;
            write_message(&mut stream, &AgentResponse::ShuttingDown { power })
                .await
                .unwrap();
            // The real agent acts only once the host has read the
            // acknowledgement and closed the connection.
            let mut sink = [0u8; 16];
            while !matches!(stream.read(&mut sink).await, Ok(0) | Err(_)) {}
            if exits {
                mock.mark_exited(vm_id).await;
            }
        }
    });

    (dir, path, requested)
}

/// A guest that ends itself leaves the backend stop nothing to wait for: the
/// request names the action the VM's backend exits on, and the stop reaches
/// the backend only after the guest is gone.
#[tokio::test]
async fn stop_asks_the_guest_for_the_power_action_its_backend_exits_on() {
    for (backend, expected) in [
        (BackendKind::Firecracker, GuestPowerAction::Reboot),
        (BackendKind::Qemu, GuestPowerAction::PowerOff),
        (BackendKind::AppleVz, GuestPowerAction::PowerOff),
    ] {
        let mock = MockVmm::new();
        let (_tmp, core, vm_id) =
            core_with_vm(&mock, "vm-guest-stop", backend, VmState::Running).await;
        let (_agent_dir, socket, requested) =
            spawn_shutdown_responder(mock.clone(), vm_id, std::time::Duration::ZERO, true).await;
        mock.set_agent_socket(Some(socket)).await;

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            core.stop_vm("vm-guest-stop"),
        )
        .await
        .expect("a guest that ends itself needs no grace period")
        .unwrap();

        assert_eq!(*requested.lock().unwrap(), vec![expected], "{backend:?}");
        assert_eq!(
            mock.states_seen_by_stop().await,
            vec![Some(VmState::Stopped)],
            "{backend:?}: the backend stop must run only after the guest ended itself"
        );
        assert_eq!(
            core.get_vm("vm-guest-stop").unwrap().state,
            VmLifecycleState::Stopped
        );
    }
}

#[tokio::test]
async fn stop_resumes_a_paused_guest_so_it_can_end_itself() {
    let mock = MockVmm::new();
    let (_tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-paused-stop",
        BackendKind::Firecracker,
        VmState::Paused,
    )
    .await;
    let (_agent_dir, socket, requested) =
        spawn_shutdown_responder(mock.clone(), vm_id, std::time::Duration::ZERO, true).await;
    mock.set_agent_socket(Some(socket)).await;

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.stop_vm("vm-paused-stop"),
    )
    .await
    .expect("a resumed guest that ends itself needs no grace period")
    .unwrap();

    assert_eq!(*requested.lock().unwrap(), vec![GuestPowerAction::Reboot]);
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Stopped)]
    );
    assert_eq!(
        core.get_vm("vm-paused-stop").unwrap().state,
        VmLifecycleState::Stopped
    );
}

/// The real agent on a host has no power control, so it answers a flush and
/// keeps running, like a guest image whose agent predates power control. The
/// stop must then go to the backend at once instead of waiting for an exit.
#[tokio::test]
async fn stop_proceeds_from_the_host_when_the_agent_only_flushes() {
    let mock = MockVmm::new();
    let (_tmp, core, _vm_id) = core_with_vm(
        &mock,
        "vm-flush-only",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;
    let (_agent_dir, socket) = spawn_agent().await;
    mock.set_agent_socket(Some(socket)).await;

    let started = tokio::time::Instant::now();
    core.stop_vm("vm-flush-only").await.unwrap();

    assert!(
        started.elapsed() < husker_core::GUEST_EXIT_TIMEOUT,
        "a flush-only acknowledgement must not wait for a guest exit"
    );
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Running)]
    );
    assert_eq!(
        core.get_vm("vm-flush-only").unwrap().state,
        VmLifecycleState::Stopped
    );
}

#[tokio::test]
async fn stop_proceeds_from_the_host_when_the_guest_is_unreachable() {
    let mock = MockVmm::new();
    let (_tmp, core, _vm_id) = core_with_vm(
        &mock,
        "vm-no-agent",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;

    let started = tokio::time::Instant::now();
    core.stop_vm("vm-no-agent").await.unwrap();

    assert!(started.elapsed() < husker_core::GUEST_SHUTDOWN_CONNECT_TIMEOUT);
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Running)]
    );
    assert_eq!(
        core.get_vm("vm-no-agent").unwrap().state,
        VmLifecycleState::Stopped
    );
}

/// A guest that acknowledges the power action and then hangs is given the
/// exit timeout and no more; the backend stop then handles it as before.
#[tokio::test(start_paused = true)]
async fn stop_gives_up_on_a_guest_that_acknowledges_but_never_exits() {
    let mock = MockVmm::new();
    let (_tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-ack-hang",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;
    let (_agent_dir, socket, requested) =
        spawn_shutdown_responder(mock.clone(), vm_id, std::time::Duration::ZERO, false).await;
    mock.set_agent_socket(Some(socket)).await;

    let started = tokio::time::Instant::now();
    core.stop_vm("vm-ack-hang").await.unwrap();

    assert_eq!(*requested.lock().unwrap(), vec![GuestPowerAction::Reboot]);
    assert!(
        started.elapsed() >= husker_core::GUEST_EXIT_TIMEOUT,
        "the guest gets the whole exit timeout before the host takes over"
    );
    assert!(
        started.elapsed()
            < husker_core::GUEST_EXIT_TIMEOUT + husker_core::GUEST_SHUTDOWN_CONNECT_TIMEOUT,
        "an immediate acknowledgement must not add a wait of its own"
    );
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Running)]
    );
    assert_eq!(
        core.get_vm("vm-ack-hang").unwrap().state,
        VmLifecycleState::Stopped
    );
}

/// The agent acknowledges only after the guest's sync, so a guest with a lot
/// of dirty data answers late. It gets the whole flush bound, well past the
/// time the host allows for merely reaching an agent, and the backend stop
/// still finds it already gone.
#[tokio::test(start_paused = true)]
async fn stop_waits_for_a_guest_whose_flush_outlasts_the_connect_bound() {
    let flush = husker_core::GUEST_SHUTDOWN_CONNECT_TIMEOUT * 3;
    assert!(
        flush < husker_core::GUEST_FLUSH_TIMEOUT,
        "the slow flush under test must still be within the flush bound"
    );
    let mock = MockVmm::new();
    let (_tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-slow-flush",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;
    let (_agent_dir, socket, requested) =
        spawn_shutdown_responder(mock.clone(), vm_id, flush, true).await;
    mock.set_agent_socket(Some(socket)).await;

    let started = tokio::time::Instant::now();
    core.stop_vm("vm-slow-flush").await.unwrap();

    assert_eq!(*requested.lock().unwrap(), vec![GuestPowerAction::Reboot]);
    assert!(
        started.elapsed() >= flush,
        "the host must wait for the guest's flush before it does anything else"
    );
    assert!(started.elapsed() < flush + husker_core::GUEST_EXIT_TIMEOUT);
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Stopped)],
        "the backend stop must run only after the slowly flushing guest ended itself"
    );
    assert_eq!(
        core.get_vm("vm-slow-flush").unwrap().state,
        VmLifecycleState::Stopped
    );
}

/// A guest whose agent takes the request but never acknowledges it holds the
/// stop for the flush bound and no longer; the backend then stops it.
#[tokio::test(start_paused = true)]
async fn stop_gives_up_on_a_guest_that_never_finishes_flushing() {
    let mock = MockVmm::new();
    let (_tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-endless-flush",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;
    let (_agent_dir, socket, requested) = spawn_shutdown_responder(
        mock.clone(),
        vm_id,
        husker_core::GUEST_FLUSH_TIMEOUT * 4,
        true,
    )
    .await;
    mock.set_agent_socket(Some(socket)).await;

    let started = tokio::time::Instant::now();
    core.stop_vm("vm-endless-flush").await.unwrap();

    assert_eq!(*requested.lock().unwrap(), vec![GuestPowerAction::Reboot]);
    assert!(
        started.elapsed() >= husker_core::GUEST_FLUSH_TIMEOUT,
        "the guest gets the whole flush bound before the host takes over"
    );
    assert!(
        started.elapsed() < husker_core::GUEST_FLUSH_TIMEOUT + husker_core::GUEST_EXIT_TIMEOUT,
        "a guest that never acknowledged gets no exit wait"
    );
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Running)]
    );
    assert_eq!(
        core.get_vm("vm-endless-flush").unwrap().state,
        VmLifecycleState::Stopped
    );
}

#[tokio::test]
async fn destroy_asks_a_live_guest_to_end_itself_first() {
    let mock = MockVmm::new();
    let (_tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-guest-destroy",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;
    let (_agent_dir, socket, requested) =
        spawn_shutdown_responder(mock.clone(), vm_id, std::time::Duration::ZERO, true).await;
    mock.set_agent_socket(Some(socket)).await;

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.destroy_vm("vm-guest-destroy"),
    )
    .await
    .expect("a guest that ends itself needs no grace period")
    .unwrap();

    assert_eq!(*requested.lock().unwrap(), vec![GuestPowerAction::Reboot]);
    assert!(matches!(
        core.get_vm("vm-guest-destroy"),
        Err(CoreError::VmNotFound(_))
    ));
}

#[tokio::test]
async fn drain_asks_live_guests_to_end_themselves_first() {
    let mock = MockVmm::new();
    let (_tmp, core, vm_id) = core_with_vm(
        &mock,
        "vm-guest-drain",
        BackendKind::Firecracker,
        VmState::Running,
    )
    .await;
    let (_agent_dir, socket, requested) =
        spawn_shutdown_responder(mock.clone(), vm_id, std::time::Duration::ZERO, true).await;
    mock.set_agent_socket(Some(socket)).await;

    let drained = tokio::time::timeout(std::time::Duration::from_secs(5), core.drain_vms())
        .await
        .expect("a guest that ends itself needs no grace period");

    assert_eq!(
        drained,
        DrainReport {
            stopped: 1,
            unclean: 0
        }
    );
    assert_eq!(*requested.lock().unwrap(), vec![GuestPowerAction::Reboot]);
    assert_eq!(
        mock.states_seen_by_stop().await,
        vec![Some(VmState::Stopped)]
    );
    assert_eq!(
        core.get_vm("vm-guest-drain").unwrap().state,
        VmLifecycleState::Stopped
    );
}

#[tokio::test]
async fn shutdown_drain_cancels_userdata_and_refuses_late_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();
    let record = vm_record(
        vm_id,
        "vm-drain-userdata",
        "running",
        Some("exit 0".into()),
        Some(UserdataStatus::Pending),
        None,
        None,
        None,
    );
    state.insert_vm(&record).unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-drain-userdata".into(),
        state: VmState::Running,
        pid: Some(9),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 15,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    assert!(core.spawn_userdata(&record).await);
    assert!(
        !core.spawn_userdata(&record).await,
        "the atomic pending-to-running claim must reject duplicate execution"
    );

    assert_eq!(core.drain_vms().await.stopped, 1);
    let vm = core.get_vm("vm-drain-userdata").unwrap();
    assert_eq!(vm.state, VmLifecycleState::Stopped);
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Interrupted));
    assert!(
        !core.spawn_userdata(&vm).await,
        "a quiesced shutdown registry must reject late jobs"
    );
    assert_eq!(
        core.get_vm("vm-drain-userdata").unwrap().userdata_status,
        Some(UserdataStatus::Interrupted)
    );
}

#[tokio::test]
async fn run_userdata_on_non_running_vm_marks_failed_and_returns_error() {
    let _serial = userdata_test_lock().lock().await;
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    let vm_id = Uuid::new_v4();

    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-paused-userdata",
            "paused",
            Some("exit 0".into()),
            Some(UserdataStatus::Pending),
            None,
            None,
            None,
        ))
        .unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-paused-userdata".into(),
        state: VmState::Paused,
        pid: Some(8),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 14,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    let err = core
        .run_userdata("vm-paused-userdata")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("expected running"),
        "unexpected run_userdata error: {err}"
    );
    let vm = core.get_vm("vm-paused-userdata").unwrap();
    assert_eq!(vm.userdata_status, Some(UserdataStatus::Failed));
}

#[tokio::test]
async fn agent_connect_missing_vm_returns_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    match core.agent_connect("no-such-vm").await {
        Ok(_) => panic!("expected missing VM error"),
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("VM not found"),
                "unexpected agent_connect error: {msg}"
            );
        }
    }
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn add_port_forward_rejects_missing_guest_ip() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "vm-no-guest-ip",
            "running",
            None,
            None,
            None,
            None,
            Some("husker7".into()),
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let err = core
        .add_port_forward("vm-no-guest-ip", 18080, 80, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("no guest IP"), "unexpected error: {err}");
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn add_port_forward_rejects_invalid_guest_ip() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "vm-invalid-guest-ip",
            "running",
            None,
            None,
            None,
            Some("not-an-ip".into()),
            Some("husker8".into()),
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let err = core
        .add_port_forward("vm-invalid-guest-ip", 18081, 81, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid guest IP"), "unexpected error: {err}");
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn add_port_forward_rejects_missing_tap_device() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "vm-no-tap",
            "running",
            None,
            None,
            None,
            Some("172.20.0.2".into()),
            None,
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let err = core
        .add_port_forward("vm-no-tap", 18082, 82, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("no TAP device"), "unexpected error: {err}");
}

/// Port forwarding applies for a QEMU-backed VM exactly as for Firecracker:
/// `add_port_forward` keys on the TAP/guest IP and never branches on VMM kind.
///
/// Gated like the other net e2e tests: runs and no-ops by default, and does real
/// nft work only under `HUSKER_RUN_NET_E2E=1` with root on Linux. Uses a
/// test-only bridge/subnet, so it is safe to run on a host already running a
/// husker daemon (it never touches the daemon's `husker0` bridge or table).
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn port_forward_applies_for_qemu_backed_vm() {
    if std::env::var("HUSKER_RUN_NET_E2E").is_err() {
        return;
    }
    const BRIDGE: &str = "hpfq0";
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    // Detect the default-route interface for the masquerade rule.
    let host_iface = std::process::Command::new("sh")
        .args(["-c", "ip route show default | awk '{print $5; exit}'"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "eth0".into());

    husker_net::create_bridge(BRIDGE, std::net::Ipv4Addr::new(192, 0, 2, 1), 24)
        .await
        .unwrap();
    husker_net::init_nat(BRIDGE, "192.0.2.0/24", &host_iface, None)
        .await
        .ok();

    let state = StateStore::open_memory().unwrap();
    let mut vm = vm_record(
        Uuid::new_v4(),
        "qemu-pf",
        "running",
        None,
        None,
        None,
        Some("192.0.2.2".into()),
        Some("hpfq-tap0".into()),
    );
    vm.vmm = BackendKind::Qemu;
    state.insert_vm(&vm).unwrap();

    // Core wired to the test bridge (build_core hardcodes husker0).
    let core = Arc::new(HuskerCore::new(
        MockVmm::new(),
        state,
        husker_net::IpAllocator::new(std::net::Ipv4Addr::new(192, 0, 2, 0), 24),
        StorageConfig {
            data_dir: data_dir.clone(),
            state_dir: data_dir.clone(),
        },
        BRIDGE.to_string(),
        vec!["8.8.8.8".into()],
        runtime_dir.clone(),
    ));

    core.add_port_forward("qemu-pf", 18090, 80, None)
        .await
        .unwrap();
    let forwards = core.list_port_forwards("qemu-pf").unwrap();
    assert_eq!(forwards.len(), 1);
    assert_eq!(forwards[0].host_port, 18090);

    let table = husker_net::nft_table_for_bridge(BRIDGE);
    let rules = tokio::process::Command::new("nft")
        .args(["list", "table", "ip", &table])
        .output()
        .await
        .unwrap();
    let rules = String::from_utf8_lossy(&rules.stdout);
    assert!(
        rules.contains("18090") && rules.contains("192.0.2.2"),
        "nft DNAT rule should target the qemu-backed VM's guest:\n{rules}"
    );

    core.remove_port_forward("qemu-pf", 18090).await.unwrap();
    let after = tokio::process::Command::new("nft")
        .args(["list", "table", "ip", &table])
        .output()
        .await
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&after.stdout).contains("18090"),
        "nft DNAT rule should be gone after removal"
    );

    husker_net::delete_bridge(BRIDGE).await.ok();
    let _ = tokio::process::Command::new("nft")
        .args(["delete", "table", "ip", &table])
        .output()
        .await;
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn remove_port_forward_rejects_missing_tap_device() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "vm-no-tap-rm",
            "running",
            None,
            None,
            None,
            Some("172.20.0.3".into()),
            None,
        ))
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let err = core
        .remove_port_forward("vm-no-tap-rm", 18090)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("no TAP device"), "unexpected error: {err}");
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn reconcile_port_forwards_skips_invalid_guest_ip() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "vm-bad-ip",
            "running",
            None,
            None,
            None,
            Some("nope".into()),
            Some("husker9".into()),
        ))
        .unwrap();
    state
        .insert_port_forward(&PortForwardRecord {
            id: 0,
            vm_id,
            host_port: 19000,
            guest_port: 9000,
            protocol: "tcp".into(),
            bind_addr: None,
            created_at: jiff::Timestamp::now(),
        })
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    assert_eq!(core.reconcile_port_forwards_from_state().await.restored, 0);
}

#[tokio::test]
async fn create_snapshot_requires_stopped_vm() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(data_dir.join("vms/running-vm")).unwrap();
    std::fs::write(data_dir.join("vms/running-vm/rootfs.ext4"), b"rootfs").unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "running-vm",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    let core = build_core(mock, state, &data_dir, &runtime_dir);

    let err = core
        .create_snapshot(CreateSnapshotRequest {
            name: "snap-1".into(),
            vm: "running-vm".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidState { .. }));
}

#[tokio::test]
async fn snapshot_roundtrip_create_list_get_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(data_dir.join("vms/stopped-vm")).unwrap();
    std::fs::write(
        data_dir.join("vms/stopped-vm/rootfs.ext4"),
        b"snapshot-data",
    )
    .unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    state
        .insert_vm(&vm_record(
            Uuid::new_v4(),
            "stopped-vm",
            "stopped",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();
    let core = build_core(mock, state, &data_dir, &runtime_dir);

    let snapshot = core
        .create_snapshot(CreateSnapshotRequest {
            name: "snap-1".into(),
            vm: "stopped-vm".into(),
        })
        .await
        .unwrap();
    assert_eq!(snapshot.name, "snap-1");
    assert_eq!(snapshot.source_vm_name, "stopped-vm");

    let snapshot_path = PathBuf::from(&snapshot.file_path);
    assert!(snapshot_path.starts_with(data_dir.join("images/snapshots")));
    assert!(snapshot_path.exists());
    assert_eq!(std::fs::read(&snapshot_path).unwrap(), b"snapshot-data");

    let listed = core.list_snapshots().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "snap-1");

    let fetched = core.get_snapshot("snap-1").unwrap();
    assert_eq!(fetched.id, snapshot.id);

    core.delete_snapshot("snap-1").await.unwrap();
    assert!(!snapshot_path.exists());
    assert!(core.list_snapshots().unwrap().is_empty());
}

#[tokio::test]
async fn restore_snapshot_missing_snapshot_returns_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );

    let err = core
        .restore_snapshot(
            "missing",
            RestoreSnapshotRequest {
                name: "restored-vm".into(),
                kernel_path: data_dir.join("kernels/vmlinux"),
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
                initrd_path: None,
                userdata: None,
                env: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::SnapshotNotFound(_)));
}

#[tokio::test]
async fn image_roundtrip_import_list_get_export_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let source_image = tmp.path().join("source.ext4");
    std::fs::write(&source_image, b"image-rootfs-data").unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );

    let imported = core
        .import_image(ImportImageRequest {
            name: "ubuntu-base".into(),
            source_path: source_image.clone(),
            format: None,
            kind: None,
        })
        .await
        .unwrap();
    assert_eq!(imported.name, "ubuntu-base");
    assert_eq!(imported.format, "ext4");

    let catalog_path = PathBuf::from(&imported.file_path);
    assert!(catalog_path.starts_with(data_dir.join("images/catalog")));
    assert!(catalog_path.exists());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), b"image-rootfs-data");

    let listed = core.list_images().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "ubuntu-base");

    let fetched = core.get_image("ubuntu-base").unwrap();
    assert_eq!(fetched.id, imported.id);

    let export_path = tmp.path().join("exports/ubuntu-base-copy.ext4");
    let exported = core
        .export_image(
            "ubuntu-base",
            ExportImageRequest {
                destination_path: export_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(exported.name, "ubuntu-base");
    assert_eq!(std::fs::read(&export_path).unwrap(), b"image-rootfs-data");

    core.delete_image("ubuntu-base").await.unwrap();
    assert!(!catalog_path.exists());
    assert!(core.list_images().unwrap().is_empty());
}

/// True when the e2fsprogs tools a commit drives are present. Skips quietly on
/// hosts without them (e.g. stock macOS); Linux CI and dev hosts run them.
fn e2fsprogs_available() -> bool {
    for tool in ["mkfs.ext4", "debugfs", "dumpe2fs", "e2fsck"] {
        if std::process::Command::new(tool).arg("-V").output().is_err() {
            eprintln!("skipping: {tool} not available on this host");
            return false;
        }
    }
    true
}

/// Write a real ext4 rootfs at `path` holding one file with `content`, so a
/// commit inspects a filesystem husker could actually have produced.
async fn ext4_rootfs(path: &Path, content: &[u8]) {
    let tree = path.with_extension("tree");
    std::fs::create_dir_all(tree.join("etc")).unwrap();
    std::fs::write(tree.join("etc/prepared"), content).unwrap();
    husker_storage::build_ext4_from_dir(&tree, path, 8 * 1024 * 1024)
        .await
        .unwrap();
    std::fs::remove_dir_all(&tree).unwrap();
}

fn needs_recovery(img: &Path) -> bool {
    let out = std::process::Command::new("dumpe2fs")
        .arg("-h")
        .arg(img)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Filesystem features:"))
        .expect("dumpe2fs must report the filesystem features")
        .split_whitespace()
        .any(|feature| feature == "needs_recovery")
}

/// Leave `img` the way a guest stopped without unmounting leaves its root
/// filesystem: a committed journal transaction not yet written back.
fn leave_pending_journal(img: &Path) {
    let imap = std::process::Command::new("debugfs")
        .arg("-R")
        .arg("imap /etc/prepared")
        .arg(img)
        .output()
        .unwrap();
    let imap = String::from_utf8_lossy(&imap.stdout);
    let block: u64 = imap
        .split("located at block ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or_else(|| panic!("debugfs imap gave no block: {imap}"));
    let stats = std::process::Command::new("dumpe2fs")
        .arg("-h")
        .arg(img)
        .output()
        .unwrap();
    let block_size: u64 = String::from_utf8_lossy(&stats.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Block size:"))
        .and_then(|n| n.trim().parse().ok())
        .expect("dumpe2fs must report the block size");
    let bytes = std::fs::read(img).unwrap();
    let start = (block * block_size) as usize;
    let snapshot = img.with_extension("inode-block");
    std::fs::write(&snapshot, &bytes[start..start + block_size as usize]).unwrap();
    let script = img.with_extension("journal.debugfs");
    std::fs::write(
        &script,
        format!("jo\njw -b {block} {}\njc\n", snapshot.display()),
    )
    .unwrap();
    let out = std::process::Command::new("debugfs")
        .arg("-w")
        .arg("-f")
        .arg(&script)
        .arg(img)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fixture setup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        needs_recovery(img),
        "fixture must leave a journal pending replay"
    );
}

/// A stopped VM's catalog base plus its prepared disk, ready to commit.
struct CommitFixture {
    _tmp: tempfile::TempDir,
    prepared_path: PathBuf,
    core: Arc<HuskerCore<MockVmm>>,
}

async fn commit_fixture() -> CommitFixture {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    let catalog_dir = data_dir.join("images/catalog");
    let vm_dir = data_dir.join("vms/preparer");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&catalog_dir).unwrap();
    std::fs::create_dir_all(&vm_dir).unwrap();

    let parent_path = catalog_dir.join("base.ext4");
    let prepared_path = vm_dir.join("rootfs.ext4");
    ext4_rootfs(&parent_path, b"base-rootfs").await;
    ext4_rootfs(&prepared_path, b"base-rootfs-with-python").await;

    let state = StateStore::open_memory().unwrap();
    state
        .insert_image(&ImageRecord {
            id: Uuid::new_v4(),
            name: "base".into(),
            source_path: "test://base".into(),
            file_path: parent_path.to_string_lossy().into_owned(),
            format: "ext4".into(),
            kind: ImageKind::Rootfs,
            boot_init: Some("/usr/local/bin/husker-agent".into()),
            content_digest: Some("sha256:base".into()),
            parent_image: None,
            size_bytes: std::fs::metadata(&parent_path).unwrap().len(),
            created_at: jiff::Timestamp::now(),
        })
        .unwrap();
    let mut vm = vm_record(
        Uuid::new_v4(),
        "preparer",
        "stopped",
        None,
        None,
        None,
        None,
        None,
    );
    vm.rootfs_path = parent_path.to_string_lossy().into_owned();
    vm.pid = None;
    state.insert_vm(&vm).unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    CommitFixture {
        _tmp: tmp,
        prepared_path,
        core,
    }
}

#[tokio::test]
async fn commit_refuses_a_stranded_fork_source() {
    // Until a fork source is reconciled its rootfs path is an alias for the
    // fork's clone and the real disk sits in the backup. A commit through the
    // alias would publish the fork's disk as the source's image, so it must
    // be refused with both disks left in place.
    if !e2fsprogs_available() {
        return;
    }
    let CommitFixture {
        _tmp,
        prepared_path,
        core,
    } = commit_fixture().await;
    let vm_dir = prepared_path.parent().unwrap();
    let backup = vm_dir.join("rootfs.ext4.fork-src-bak");
    let clone = vm_dir.join("fork-clone.ext4");
    std::fs::rename(&prepared_path, &backup).unwrap();
    ext4_rootfs(&clone, b"base-rootfs-with-fork-writes").await;
    std::os::unix::fs::symlink(&clone, &prepared_path).unwrap();
    let source = std::fs::read(&backup).unwrap();
    let fork = std::fs::read(&clone).unwrap();

    let err = core
        .commit_vm_image(
            "preparer",
            CommitVmImageRequest {
                name: "tools-python-3.13.7".into(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("fork source reconciliation pending"),
        "{err}"
    );

    assert!(core.get_image("tools-python-3.13.7").is_err());
    assert_eq!(std::fs::read(&backup).unwrap(), source);
    assert_eq!(std::fs::read(&clone).unwrap(), fork);
    assert_eq!(std::fs::read_link(&prepared_path).unwrap(), clone);
}

#[tokio::test]
async fn commit_stopped_vm_image_is_immutable_idempotent_and_preserves_boot_contract() {
    if !e2fsprogs_available() {
        return;
    }
    let CommitFixture {
        _tmp,
        prepared_path,
        core,
    } = commit_fixture().await;
    let prepared = std::fs::read(&prepared_path).unwrap();
    let request = CommitVmImageRequest {
        name: "tools-python-3.13.7".into(),
    };
    let committed = core
        .commit_vm_image("preparer", request.clone())
        .await
        .unwrap();
    assert_eq!(committed.parent_image.as_deref(), Some("base"));
    assert_eq!(
        committed.boot_init.as_deref(),
        Some("/usr/local/bin/husker-agent")
    );
    assert!(
        committed
            .content_digest
            .as_deref()
            .is_some_and(|digest| digest.starts_with("sha256:"))
    );
    assert!(
        std::fs::read(&committed.file_path).unwrap() == prepared,
        "the catalog must hold the prepared disk's bytes"
    );

    let repeated = core
        .commit_vm_image("preparer", request.clone())
        .await
        .unwrap();
    assert_eq!(repeated.id, committed.id);

    // A repeat is a no-op only while the catalog file still holds the recorded
    // bytes: an altered or missing artifact must fail, not be certified.
    std::fs::write(&committed.file_path, b"tampered-catalog-file").unwrap();
    let tampered = core
        .commit_vm_image("preparer", request.clone())
        .await
        .unwrap_err();
    assert!(matches!(tampered, CoreError::Io(_)), "{tampered:?}");
    std::fs::remove_file(&committed.file_path).unwrap();
    let missing = core.commit_vm_image("preparer", request).await.unwrap_err();
    assert!(matches!(missing, CoreError::Io(_)), "{missing:?}");

    std::fs::remove_file(&prepared_path).unwrap();
    ext4_rootfs(&prepared_path, b"different-prepared-rootfs").await;
    let conflict = core
        .commit_vm_image(
            "preparer",
            CommitVmImageRequest {
                name: committed.name,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, CoreError::ImageAlreadyExists(_)));
}

/// A preparation VM is stopped with its root filesystem still mounted, so its
/// disk carries a journal the kernel replays at the next boot. Published that
/// way, every VM created from the image boots by replaying it, which undoes
/// any offline edit to its clone (the guest-agent refresh) and makes the
/// digest name bytes no guest runs. The catalog must hold a settled
/// filesystem, and a repeat must still recognise it.
#[tokio::test]
async fn commit_vm_image_publishes_a_filesystem_with_no_pending_journal() {
    if !e2fsprogs_available() {
        return;
    }
    let CommitFixture {
        _tmp,
        prepared_path,
        core,
    } = commit_fixture().await;
    leave_pending_journal(&prepared_path);
    let request = CommitVmImageRequest {
        name: "tools-python-3.13.7".into(),
    };

    let committed = core
        .commit_vm_image("preparer", request.clone())
        .await
        .unwrap();

    let catalog = Path::new(&committed.file_path);
    assert!(
        !needs_recovery(catalog),
        "the catalog image must not carry a pending journal"
    );
    let check = std::process::Command::new("e2fsck")
        .arg("-fn")
        .arg(catalog)
        .output()
        .unwrap();
    assert_eq!(
        check.status.code(),
        Some(0),
        "the catalog image must be consistent: {}",
        String::from_utf8_lossy(&check.stdout)
    );
    let repeated = core.commit_vm_image("preparer", request).await.unwrap();
    assert_eq!(repeated.id, committed.id);
}

/// A disk that is not a readable ext4 filesystem has no journal state anyone
/// can vouch for, so it is refused rather than published unchecked.
#[tokio::test]
async fn commit_vm_image_refuses_a_disk_whose_filesystem_cannot_be_read() {
    if !e2fsprogs_available() {
        return;
    }
    let CommitFixture {
        _tmp,
        prepared_path,
        core,
    } = commit_fixture().await;
    std::fs::write(&prepared_path, vec![0x5au8; 2 * 1024 * 1024]).unwrap();

    let error = core
        .commit_vm_image(
            "preparer",
            CommitVmImageRequest {
                name: "derived".into(),
            },
        )
        .await
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("could not read the ext4 superblock"),
        "{error:?}"
    );
    assert!(
        core.list_images()
            .unwrap()
            .iter()
            .all(|image| image.name != "derived")
    );
}

#[tokio::test]
async fn commit_vm_image_refuses_a_parent_replaced_after_the_vm_was_created() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    let catalog_dir = data_dir.join("images/catalog");
    let vm_dir = data_dir.join("vms/preparer");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&catalog_dir).unwrap();
    std::fs::create_dir_all(&vm_dir).unwrap();
    let parent_path = catalog_dir.join("base.ext4");
    std::fs::write(&parent_path, b"reimported-base").unwrap();
    std::fs::write(vm_dir.join("rootfs.ext4"), b"original-base-with-python").unwrap();

    let state = StateStore::open_memory().unwrap();
    let mut vm = vm_record(
        Uuid::new_v4(),
        "preparer",
        "stopped",
        None,
        None,
        None,
        None,
        None,
    );
    vm.rootfs_path = parent_path.to_string_lossy().into_owned();
    vm.pid = None;
    state.insert_vm(&vm).unwrap();
    // The image the VM was cloned from was deleted and a different one
    // imported under the same name, so it sits at the same catalog path.
    state
        .insert_image(&ImageRecord {
            id: Uuid::new_v4(),
            name: "base".into(),
            source_path: "test://reimported-base".into(),
            file_path: parent_path.to_string_lossy().into_owned(),
            format: "ext4".into(),
            kind: ImageKind::Rootfs,
            boot_init: None,
            content_digest: Some("sha256:reimported".into()),
            parent_image: None,
            size_bytes: 15,
            created_at: vm.created_at + jiff::SignedDuration::from_mins(5),
        })
        .unwrap();

    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let error = core
        .commit_vm_image(
            "preparer",
            CommitVmImageRequest {
                name: "derived".into(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&error, CoreError::InvalidArgument(msg) if msg.contains("replaced")),
        "{error:?}"
    );
    assert!(
        core.list_images()
            .unwrap()
            .iter()
            .all(|image| image.name != "derived")
    );
}

#[tokio::test]
async fn commit_vm_image_requires_stopped_managed_direct_kernel_source() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    let vm_dir = data_dir.join("vms/preparer");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&vm_dir).unwrap();
    std::fs::write(vm_dir.join("rootfs.ext4"), b"prepared-rootfs").unwrap();

    let state = StateStore::open_memory().unwrap();
    let running = vm_record(
        Uuid::new_v4(),
        "preparer",
        "running",
        None,
        None,
        None,
        None,
        None,
    );
    state.insert_vm(&running).unwrap();
    let core = build_core(MockVmm::new(), state, &data_dir, &runtime_dir);
    let error = core
        .commit_vm_image(
            "preparer",
            CommitVmImageRequest {
                name: "derived".into(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::InvalidState { .. }));
}

#[tokio::test]
async fn export_missing_image_returns_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );

    let err = core
        .export_image(
            "missing",
            ExportImageRequest {
                destination_path: tmp.path().join("out.ext4"),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ImageNotFound(_)));
}

#[tokio::test]
async fn secret_roundtrip_create_reveal_rotate_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );

    let created = core
        .create_secret(CreateSecretRequest {
            name: "db-password".into(),
            value: "hunter2".into(),
        })
        .unwrap();
    assert_eq!(created.name, "db-password");
    assert!(data_dir.join("keys/secrets.key").exists());

    let listed = core.list_secrets().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "db-password");

    let metadata = core.get_secret("db-password").unwrap();
    assert_eq!(metadata.id, created.id);

    let revealed = core.reveal_secret("db-password").unwrap();
    assert_eq!(revealed.value, "hunter2");

    core.rotate_secret(
        "db-password",
        RotateSecretRequest {
            value: "new-password".into(),
        },
    )
    .unwrap();
    let revealed = core.reveal_secret("db-password").unwrap();
    assert_eq!(revealed.value, "new-password");

    core.delete_secret("db-password").unwrap();
    assert!(core.list_secrets().unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn secret_key_file_is_mode_0o600_on_creation() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    core.create_secret(CreateSecretRequest {
        name: "db-password".into(),
        value: "x".into(),
    })
    .unwrap();

    let key_path = tmp.path().join("data/keys/secrets.key");
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret key must be 0o600, got {mode:o}");
}

// --- Encryption at rest -------------------------------------------------------
//
// These drive the production create_secret/reveal_secret path and then reopen
// the on-disk state DB to inspect (and, for the integrity cases, corrupt) the
// raw persisted record, proving the stored value is AES-256-GCM ciphertext with
// a fresh nonce per encryption and that decryption fails closed under tampering
// or a key change.

/// Naive subsequence search: proves a plaintext does not appear verbatim inside
/// a persisted ciphertext blob.
fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn secret_is_persisted_as_ciphertext_not_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let db_path = data_dir.join("state.db");

    let core = build_core(
        MockVmm::new(),
        StateStore::open(&db_path).unwrap(),
        &data_dir,
        &runtime_dir,
    );

    let plaintext = "correct horse battery staple";
    core.create_secret(CreateSecretRequest {
        name: "api-key".into(),
        value: plaintext.into(),
    })
    .unwrap();

    // Reopen the same on-disk DB to inspect the raw stored record.
    let raw = StateStore::open(&db_path).unwrap();
    let record = raw.get_secret_by_name("api-key").unwrap();

    assert!(
        !bytes_contain(&record.ciphertext, plaintext.as_bytes()),
        "persisted ciphertext must not contain the plaintext"
    );
    // AES-256-GCM appends a 16-byte auth tag; the nonce is 96-bit.
    assert_eq!(record.ciphertext.len(), plaintext.len() + 16);
    assert_eq!(record.nonce.len(), 12);

    // The production reveal path still recovers the original plaintext.
    assert_eq!(core.reveal_secret("api-key").unwrap().value, plaintext);
}

#[tokio::test]
async fn secrets_with_identical_values_use_distinct_nonces() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let db_path = data_dir.join("state.db");

    let core = build_core(
        MockVmm::new(),
        StateStore::open(&db_path).unwrap(),
        &data_dir,
        &runtime_dir,
    );

    for name in ["first", "second"] {
        core.create_secret(CreateSecretRequest {
            name: name.into(),
            value: "same-value".into(),
        })
        .unwrap();
    }

    let raw = StateStore::open(&db_path).unwrap();
    let a = raw.get_secret_by_name("first").unwrap();
    let b = raw.get_secret_by_name("second").unwrap();
    assert_ne!(a.nonce, b.nonce, "each encryption must use a fresh nonce");
    assert_ne!(
        a.ciphertext, b.ciphertext,
        "identical plaintext must not produce identical ciphertext"
    );
}

#[tokio::test]
async fn reveal_rejects_tampered_ciphertext() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let db_path = data_dir.join("state.db");

    let core = build_core(
        MockVmm::new(),
        StateStore::open(&db_path).unwrap(),
        &data_dir,
        &runtime_dir,
    );
    core.create_secret(CreateSecretRequest {
        name: "token".into(),
        value: "s3cr3t".into(),
    })
    .unwrap();

    // Flip one bit of the persisted ciphertext, leaving the nonce intact.
    let raw = StateStore::open(&db_path).unwrap();
    let record = raw.get_secret_by_name("token").unwrap();
    let mut tampered = record.ciphertext.clone();
    tampered[0] ^= 0x01;
    raw.update_secret_payload(record.id, &tampered, &record.nonce)
        .unwrap();

    let err = core.reveal_secret("token").unwrap_err();
    assert!(
        matches!(err, CoreError::SecretCrypto(_)),
        "tampered ciphertext must fail GCM authentication, got {err:?}"
    );
}

#[tokio::test]
async fn reveal_fails_after_key_replaced_on_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    core.create_secret(CreateSecretRequest {
        name: "token".into(),
        value: "s3cr3t".into(),
    })
    .unwrap();

    // Replace the on-disk key with a different 32-byte key.
    let key_path = data_dir.join("keys/secrets.key");
    std::fs::write(&key_path, [0u8; 32]).unwrap();

    let err = core.reveal_secret("token").unwrap_err();
    assert!(
        matches!(err, CoreError::SecretCrypto(_)),
        "reveal under a replaced key must fail closed, got {err:?}"
    );
}

#[tokio::test]
async fn reveal_missing_secret_returns_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let core = build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );

    let err = core.reveal_secret("missing").unwrap_err();
    assert!(matches!(err, CoreError::SecretNotFound(_)));
}

// --- Resource name validation -------------------------------------------------
//
// Names supplied by API callers feed directly into host filesystem paths
// (vm_dir, snapshots_dir, image catalog). Without validation a name such as
// "../../etc/passwd" lets a caller escape data_dir on create or delete. These
// tests assert that core rejects unsafe names with InvalidArgument before any
// filesystem operation is attempted.

const PATH_TRAVERSAL_NAMES: &[&str] = &[
    "../escape",
    "..",
    ".",
    ".hidden",
    "foo/bar",
    "foo\\bar",
    "with\0null",
    "name with spaces",
    "",
    "tab\there",
];

fn make_core(tmp: &tempfile::TempDir) -> Arc<HuskerCore<MockVmm>> {
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    build_core(
        MockVmm::new(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    )
}

#[tokio::test]
async fn create_vm_rejects_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core
            .create_vm(CreateVmRequest {
                name: (*name).into(),
                kernel_path: Some(PathBuf::from("/missing-kernel")),
                rootfs_path: Some(PathBuf::from("/missing-rootfs")),
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
                initrd_path: None,
                userdata: None,
                env: Vec::new(),
                vmm: None,
                cloud_image: None,
                disk_size: None,
                ssh_authorized_keys: Vec::new(),
                balloon: false,
                volume: None,
                network: None,
                mounts: Vec::new(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "create_vm should reject {name:?} with InvalidArgument, got {err:?}"
        );
    }
}

#[tokio::test]
async fn create_snapshot_rejects_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core
            .create_snapshot(CreateSnapshotRequest {
                name: (*name).into(),
                vm: "any-vm".into(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "create_snapshot should reject {name:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn import_image_rejects_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("src.ext4");
    std::fs::write(&source, b"data").unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core
            .import_image(ImportImageRequest {
                name: (*name).into(),
                source_path: source.clone(),
                format: None,
                kind: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "import_image should reject {name:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn create_secret_rejects_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core
            .create_secret(CreateSecretRequest {
                name: (*name).into(),
                value: "v".into(),
            })
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "create_secret should reject {name:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn create_host_group_rejects_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core
            .create_host_group(CreateHostGroupRequest {
                name: (*name).into(),
                description: None,
            })
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "create_host_group should reject {name:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn create_service_rejects_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core
            .create_service(CreateServiceRequest {
                name: (*name).into(),
                host_group: None,
                desired_instances: Some(1),
                image: None,
                rootfs_path: None,
                kernel_path: None,
                initrd_path: None,
                vcpu_count: None,
                mem_size_mib: None,
                userdata: None,
                env: vec![],
                cloud_image: None,
                disk_size: None,
                balloon: false,
                volume: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "create_service should reject {name:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn fork_vm_rejects_unsafe_fork_names() {
    // fork builds `data_dir/vms/<fork_name>` and recursively deletes/recreates it.
    // An absolute or `..`-laden fork name must be rejected before any filesystem
    // operation, exactly like every other resource-creation path.
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    for name in PATH_TRAVERSAL_NAMES {
        let err = core.fork_vm("any-source", name).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "fork_vm should reject fork name {name:?} with InvalidArgument, got {err:?}"
        );
    }
    // An absolute path is the most dangerous case (PathBuf::join replaces the whole
    // path), so assert it explicitly too.
    let err = core
        .fork_vm("any-source", "/tmp/husker-escape")
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "fork_vm should reject an absolute fork name, got {err:?}"
    );
}

#[tokio::test]
async fn restore_snapshot_rejects_unsafe_target_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    let err = core
        .restore_snapshot(
            "any-snapshot",
            RestoreSnapshotRequest {
                name: "../escape".into(),
                kernel_path: PathBuf::from("/missing"),
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
                initrd_path: None,
                userdata: None,
                env: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "restore_snapshot should reject unsafe target name, got {err:?}"
    );
}

#[tokio::test]
async fn import_image_rejects_relative_source_path() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    let err = core
        .import_image(ImportImageRequest {
            name: "ubuntu".into(),
            source_path: PathBuf::from("relative/rootfs.ext4"),
            format: None,
            kind: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "relative source path must be rejected, got {err:?}"
    );
}

#[tokio::test]
async fn import_image_rejects_source_with_parent_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    let err = core
        .import_image(ImportImageRequest {
            name: "ubuntu".into(),
            source_path: PathBuf::from("/var/lib/husker/../../etc/shadow"),
            format: None,
            kind: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "source path with '..' must be rejected, got {err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn import_image_rejects_symlink_source() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real.ext4");
    std::fs::write(&real, b"rootfs-bytes").unwrap();
    let link = tmp.path().join("link.ext4");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let core = make_core(&tmp);
    let err = core
        .import_image(ImportImageRequest {
            name: "ubuntu".into(),
            source_path: link,
            format: None,
            kind: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "symlink source must be rejected, got {err:?}"
    );
}

#[tokio::test]
async fn export_image_rejects_relative_destination_path() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("src.ext4");
    std::fs::write(&source, b"data").unwrap();
    let core = make_core(&tmp);
    core.import_image(ImportImageRequest {
        name: "base".into(),
        source_path: source,
        format: None,
        kind: None,
    })
    .await
    .unwrap();

    let err = core
        .export_image(
            "base",
            ExportImageRequest {
                destination_path: PathBuf::from("relative/out.ext4"),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "relative destination path must be rejected, got {err:?}"
    );
}

#[tokio::test]
async fn export_image_rejects_destination_with_parent_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("src.ext4");
    std::fs::write(&source, b"data").unwrap();
    let core = make_core(&tmp);
    core.import_image(ImportImageRequest {
        name: "base".into(),
        source_path: source,
        format: None,
        kind: None,
    })
    .await
    .unwrap();

    let err = core
        .export_image(
            "base",
            ExportImageRequest {
                destination_path: PathBuf::from("/var/lib/husker/../../etc/shadow"),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "destination with '..' must be rejected, got {err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn export_image_rejects_symlink_destination() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("src.ext4");
    std::fs::write(&source, b"data").unwrap();
    let core = make_core(&tmp);
    core.import_image(ImportImageRequest {
        name: "base".into(),
        source_path: source,
        format: None,
        kind: None,
    })
    .await
    .unwrap();

    let real = tmp.path().join("target.ext4");
    std::fs::write(&real, b"original").unwrap();
    let link = tmp.path().join("link.ext4");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let err = core
        .export_image(
            "base",
            ExportImageRequest {
                destination_path: link,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "symlink destination must be rejected, got {err:?}"
    );
    assert_eq!(
        std::fs::read(&real).unwrap(),
        b"original",
        "symlink target must not be overwritten"
    );
}

#[tokio::test]
async fn create_vm_accepts_safe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    // A safe name passes validation and the request fails on its missing
    // kernel instead, so the refusal names the kernel and never the name.
    for name in &["my-vm", "vm_01", "v.1.2", "abc", "a", &"a".repeat(64)] {
        let err = core
            .create_vm(CreateVmRequest {
                name: (*name).into(),
                kernel_path: Some(PathBuf::from("/missing-kernel")),
                rootfs_path: Some(PathBuf::from("/missing-rootfs")),
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
                initrd_path: None,
                userdata: None,
                env: Vec::new(),
                vmm: None,
                cloud_image: None,
                disk_size: None,
                ssh_authorized_keys: Vec::new(),
                balloon: false,
                volume: None,
                network: None,
                mounts: Vec::new(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                CoreError::InvalidArgument(message) if message == "kernel not found: /missing-kernel"
            ),
            "safe name {name:?} must fail on the missing kernel, not on the name; got {err:?}"
        );
    }
}

// Cloud-image boot is Linux-only. On the not-linux-net path (macOS / Apple VZ),
// the request must be rejected before any networking or storage is touched.
#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn cloud_image_rejected_on_non_qemu_platform() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);
    let err = core
        .create_vm(CreateVmRequest {
            name: "cloudvm".into(),
            kernel_path: None,
            rootfs_path: None,
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            initrd_path: None,
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: Some("/some/image.qcow2".into()),
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)), "got {err:?}");
}

/// The host-networking-free create path runs one backend, but a `--vmm`
/// request still reaches that backend's selection instead of being dropped.
/// The mock grants whatever is requested, so the forwarded request shows up
/// as the persisted backend and in the configuration the backend received;
/// the real single-backend refusal is tested against the backends themselves.
/// A name outside the backend table fails before anything is allocated.
#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn create_vm_forwards_a_vmm_request_to_the_single_backend() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let kernel = tmp.path().join("vmlinux");
    let mut kernel_bytes = vec![0u8; 64];
    kernel_bytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, kernel_bytes).unwrap();
    let rootfs = tmp.path().join("rootfs.ext4");
    std::fs::write(&rootfs, b"rootfs").unwrap();

    let mock = MockVmm::new().with_selection_backend(BackendKind::AppleVz);
    let core = build_core(
        mock.clone(),
        StateStore::open_memory().unwrap(),
        &data_dir,
        &runtime_dir,
    );
    let request = |name: &str, vmm: &str| CreateVmRequest {
        name: name.into(),
        kernel_path: Some(kernel.clone()),
        rootfs_path: Some(rootfs.clone()),
        vcpu_count: Some(1),
        mem_size_mib: Some(128),
        vmm: Some(vmm.into()),
        ..Default::default()
    };

    let err = core.create_vm(request("unknown", "xen")).await.unwrap_err();
    let CoreError::InvalidArgument(message) = err else {
        panic!("expected InvalidArgument, got {err:?}");
    };
    assert!(message.contains("unknown vmm 'xen'"), "{message}");
    assert!(
        mock.inner.vms.lock().await.is_empty() && core.list_vms().unwrap().is_empty(),
        "an unknown backend name must not allocate or persist anything"
    );

    let created = core.create_vm(request("forwarded", "kvm")).await.unwrap();
    assert_eq!(
        created.vmm,
        BackendKind::Qemu,
        "the persisted backend must be the backend's answer to the request, not the daemon default"
    );
    assert_eq!(
        mock.last_config().await.unwrap().vmm,
        Some(husker_vmm::VmmKind::Qemu),
        "the backend must receive the request it was selected for"
    );
}

#[tokio::test]
async fn create_vm_persists_the_selected_backend() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let kernel = tmp.path().join("vmlinux");
    let mut kernel_bytes = vec![0u8; 64];
    kernel_bytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, kernel_bytes).unwrap();
    let rootfs = tmp.path().join("rootfs.ext4");
    std::fs::write(&rootfs, b"rootfs").unwrap();

    let mock = MockVmm::new().with_selection_backend(BackendKind::Qemu);
    let state = StateStore::open_memory().unwrap();
    #[cfg(feature = "linux-net")]
    let core = Arc::new(HuskerCore::new(
        mock,
        state,
        husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
        StorageConfig {
            data_dir: data_dir.clone(),
            state_dir: data_dir.clone(),
        },
        "husker0".into(),
        vec![],
        runtime_dir,
    ));
    #[cfg(not(feature = "linux-net"))]
    let core = build_core(mock, state, &data_dir, &runtime_dir);
    // Daemon capability identity is deliberately different: persistence must
    // follow the per-create selection, not this coarse backend advertisement.
    assert_eq!(core.backend_kind(), "apple_vz");
    // Offline topology is explicit on every backend, without a host TAP.
    let network = "none";
    let created = core
        .create_vm(CreateVmRequest {
            name: "backend-authority".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            network: Some(network.into()),
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(created.vmm, BackendKind::Qemu);
    assert_eq!(
        core.get_vm("backend-authority").unwrap().vmm,
        BackendKind::Qemu
    );
}

// The concurrent-create test drives the full create path to completion. The
// Linux path normally provisions host networking, so this stays on the
// backend-mocked no-linux-net configuration.
#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn concurrent_create_same_name_one_winner() {
    let tmp = tempfile::tempdir().unwrap();
    let core = make_core(&tmp);

    // Fixtures valid on both Linux and macOS (ARM64 Image magic at offset 56).
    let kernel = tmp.path().join("vmlinux");
    let mut kbytes = vec![0u8; 64];
    kbytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, &kbytes).unwrap();
    let rootfs = tmp.path().join("rootfs.ext4");
    std::fs::write(&rootfs, b"rootfs").unwrap();

    let mk = |c: Arc<HuskerCore<MockVmm>>| {
        let kernel = kernel.clone();
        let rootfs = rootfs.clone();
        tokio::spawn(async move {
            c.create_vm(CreateVmRequest {
                name: "racer".into(),
                kernel_path: Some(kernel),
                rootfs_path: Some(rootfs),
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
                initrd_path: None,
                userdata: None,
                env: Vec::new(),
                vmm: None,
                cloud_image: None,
                disk_size: None,
                ssh_authorized_keys: Vec::new(),
                balloon: false,
                volume: None,
                network: None,
                mounts: Vec::new(),
                ..Default::default()
            })
            .await
        })
    };
    let (a, b) = tokio::join!(mk(Arc::clone(&core)), mk(Arc::clone(&core)));
    let results = [a.unwrap(), b.unwrap()];
    let oks = results.iter().filter(|r| r.is_ok()).count();
    let already = results
        .iter()
        .filter(|r| matches!(r, Err(CoreError::VmAlreadyExists(_))))
        .count();
    assert_eq!(oks, 1, "exactly one create should win");
    assert_eq!(
        already, 1,
        "the loser must get VmAlreadyExists, not a partial/corrupt failure"
    );
    // Exactly one VM persisted.
    assert_eq!(core.list_vms().unwrap().len(), 1);
}

#[cfg(not(feature = "linux-net"))]
fn volume_create_request(
    name: &str,
    volume: &str,
    kernel: &Path,
    rootfs: &Path,
) -> CreateVmRequest {
    CreateVmRequest {
        name: name.into(),
        kernel_path: Some(kernel.to_path_buf()),
        rootfs_path: Some(rootfs.to_path_buf()),
        vcpu_count: Some(1),
        mem_size_mib: Some(128),
        volume: Some(volume.into()),
        ..Default::default()
    }
}

#[cfg(not(feature = "linux-net"))]
fn volume_race_core(
    tmp: &tempfile::TempDir,
    mock: MockVmm,
) -> (Arc<HuskerCore<MockVmm>>, PathBuf, PathBuf, PathBuf) {
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let kernel = tmp.path().join("vmlinux");
    let mut kernel_bytes = vec![0u8; 64];
    kernel_bytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, kernel_bytes).unwrap();
    let rootfs = tmp.path().join("rootfs.ext4");
    std::fs::write(&rootfs, b"rootfs").unwrap();
    let volume_path = tmp.path().join("exclusive.img");
    std::fs::write(&volume_path, b"volume").unwrap();
    let state = StateStore::open_memory().unwrap();
    state
        .insert_volume(&husker_state::VolumeRecord {
            id: Uuid::new_v4(),
            name: "exclusive".into(),
            file_path: volume_path.to_string_lossy().into_owned(),
            size_bytes: 6,
            created_at: jiff::Timestamp::now(),
        })
        .unwrap();
    (
        build_core(mock, state, &data_dir, &runtime_dir),
        kernel,
        rootfs,
        volume_path,
    )
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn concurrent_creates_cannot_share_a_writable_volume() {
    let tmp = tempfile::tempdir().unwrap();
    let (core, kernel, rootfs, _) = volume_race_core(&tmp, MockVmm::new());
    let first = {
        let core = Arc::clone(&core);
        let request = volume_create_request("volume-a", "exclusive", &kernel, &rootfs);
        tokio::spawn(async move { core.create_vm(request).await })
    };
    let second = {
        let core = Arc::clone(&core);
        let request = volume_create_request("volume-b", "exclusive", &kernel, &rootfs);
        tokio::spawn(async move { core.create_vm(request).await })
    };
    let results = [first.await.unwrap(), second.await.unwrap()];

    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(CoreError::VolumeAttached { .. })))
            .count(),
        1
    );
    let winner = results
        .iter()
        .find_map(|result| result.as_ref().ok())
        .unwrap();
    assert_eq!(
        core.get_vm(&winner.name).unwrap().volume.as_deref(),
        Some("exclusive")
    );
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test(flavor = "current_thread")]
async fn volume_delete_waits_for_inflight_attachment() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = MockVmm::new();
    let gate = mock.block_next_create().await;
    let (core, kernel, rootfs, volume_path) = volume_race_core(&tmp, mock);
    let create = {
        let core = Arc::clone(&core);
        let request = volume_create_request("attaching", "exclusive", &kernel, &rootfs);
        tokio::spawn(async move { core.create_vm(request).await })
    };
    gate.entered.notified().await;

    let mut delete = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.delete_volume("exclusive").await })
    };
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut delete)
            .await
            .is_err(),
        "delete must wait while the attachment owns the volume mutation boundary"
    );

    gate.release.notify_one();
    create.await.unwrap().unwrap();
    let error = delete.await.unwrap().unwrap_err();
    assert!(
        matches!(error, CoreError::VolumeAttached { ref volume, ref vm }
            if volume == "exclusive" && vm == "attaching"),
        "got {error:?}"
    );
    assert!(volume_path.exists(), "a refused delete must keep the image");
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test(flavor = "current_thread")]
async fn destroy_waiting_behind_replacement_preserves_new_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let kernel = tmp.path().join("vmlinux");
    let mut kbytes = vec![0u8; 64];
    kbytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, &kbytes).unwrap();
    let rootfs = tmp.path().join("rootfs.ext4");
    std::fs::write(&rootfs, b"replacement rootfs").unwrap();

    let state = StateStore::open_memory().unwrap();
    let old_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            old_id,
            "generation-race",
            "stopped",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    let mock = MockVmm::new();
    mock.upsert_vm(VmInfo {
        id: old_id,
        name: "generation-race".into(),
        state: VmState::Stopped,
        pid: Some(9),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 7,
    })
    .await;
    let gate = mock.block_next_destroy().await;
    let core = build_core(mock, state, &data_dir, &runtime_dir);

    let replacing_core = Arc::clone(&core);
    let replacement = tokio::spawn(async move {
        replacing_core
            .create_vm(CreateVmRequest {
                name: "generation-race".into(),
                kernel_path: Some(kernel),
                rootfs_path: Some(rootfs),
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
                ..Default::default()
            })
            .await
    });

    gate.entered.notified().await;

    let destroying_core = Arc::clone(&core);
    let stale_destroy =
        tokio::spawn(async move { destroying_core.destroy_vm("generation-race").await });
    // The current-thread runtime polls the destroy through its synchronous
    // lookup and up to the held per-name lock, deterministically capturing the
    // old generation before replacement is allowed to continue.
    tokio::task::yield_now().await;

    gate.release.notify_one();
    let replacement = replacement.await.unwrap().unwrap();
    stale_destroy.await.unwrap().unwrap();

    let current = core.get_vm("generation-race").unwrap();
    assert_eq!(current.id, replacement.id);
    assert_ne!(current.id, old_id);

    // Prove the stale destroy did not merely leave the row while deleting the
    // replacement's name-derived disk directory: the replacement can still be
    // stopped and snapshotted through the public lifecycle interface.
    core.stop_vm("generation-race").await.unwrap();
    let snapshot = core
        .create_snapshot(CreateSnapshotRequest {
            name: "generation-race-snapshot".into(),
            vm: "generation-race".into(),
        })
        .await
        .unwrap();
    assert_eq!(snapshot.source_vm_name, "generation-race");
}

#[tokio::test(flavor = "current_thread")]
async fn pause_and_destroy_serialize_one_vm_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let vm_id = Uuid::new_v4();
    state
        .insert_vm(&vm_record(
            vm_id,
            "pause-destroy-race",
            "running",
            None,
            None,
            None,
            None,
            None,
        ))
        .unwrap();

    let mock = MockVmm::new();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "pause-destroy-race".into(),
        state: VmState::Running,
        pid: Some(99),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 7,
    })
    .await;
    let gate = mock.block_next_pause().await;
    let core = build_core(mock, state, &data_dir, &runtime_dir);

    let pausing_core = Arc::clone(&core);
    let pause = tokio::spawn(async move { pausing_core.pause_vm("pause-destroy-race").await });
    gate.entered.notified().await;

    let destroying_core = Arc::clone(&core);
    let destroy =
        tokio::spawn(async move { destroying_core.destroy_vm("pause-destroy-race").await });
    tokio::task::yield_now().await;

    gate.release.notify_one();
    pause.await.unwrap().unwrap();
    destroy.await.unwrap().unwrap();
    assert!(matches!(
        core.get_vm("pause-destroy-race"),
        Err(CoreError::VmNotFound(_))
    ));
}

#[tokio::test]
async fn run_userdata_spawn_userdata_drives_to_completed() {
    let _serial = userdata_test_lock().lock().await;
    let (_dir, socket_path) = spawn_agent().await;

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let state = StateStore::open_memory().unwrap();
    let mock = MockVmm::new();
    mock.set_agent_socket(Some(socket_path)).await;

    let vm_id = Uuid::new_v4();
    let record = vm_record(
        vm_id,
        "vm-spawn-userdata",
        "running",
        Some("exit 0".into()),
        Some(UserdataStatus::Pending),
        None,
        None,
        None,
    );
    state.insert_vm(&record).unwrap();
    mock.upsert_vm(VmInfo {
        id: vm_id,
        name: "vm-spawn-userdata".into(),
        state: VmState::Running,
        pid: Some(5),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 11,
    })
    .await;

    let core = build_core(mock, state, &data_dir, &runtime_dir);
    assert!(core.spawn_userdata(&record).await);
    assert!(
        !core.spawn_userdata(&record).await,
        "a duplicate spawn must not execute the script twice"
    );

    let mut status = None;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        status = core.get_vm(&record.name).unwrap().userdata_status;
        if status == Some(UserdataStatus::Completed) {
            break;
        }
    }
    assert_eq!(
        status,
        Some(UserdataStatus::Completed),
        "spawn_userdata should drive userdata_status to completed"
    );
    assert!(
        !core.spawn_userdata(&record).await,
        "a terminal userdata job must never be restarted"
    );
}

// These tests verify boot-arg composition for the macOS/VZ direct-kernel path.
// On the linux-net path the composition is gated behind a TAP device creation
// that cannot run in a unit-test environment; CI covers it via the e2e suite.
//
// VZ note: Apple Virtualization.framework always passes kernel_args to the
// kernel and the initrd (when present) provides modules only, not root
// mounting. Therefore root=/dev/vda rw is always present in VZ kernel_args,
// regardless of whether an initrd is used.
#[cfg(not(feature = "linux-net"))]
mod kernel_args_composition {
    use super::*;

    #[derive(Default)]
    struct PreparingStorage {
        forbid_refresh: bool,
        fail_prepare: bool,
        clone_calls: std::sync::atomic::AtomicUsize,
        prepare_calls: std::sync::atomic::AtomicUsize,
    }

    impl husker_storage::StorageDriver for PreparingStorage {
        fn name(&self) -> &'static str {
            "preparing-test"
        }

        fn clone_rootfs<'a>(
            &'a self,
            _source: &'a Path,
            _destination: &'a Path,
        ) -> husker_storage::StorageFuture<'a, Result<(), husker_storage::StorageError>> {
            self.clone_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Err(husker_storage::StorageError::CommandFailed(
                    "shallow clone path must not be used by VM creation".into(),
                ))
            })
        }

        fn prepare_root_disk<'a>(
            &'a self,
            request: husker_storage::RootDiskRequest<'a>,
        ) -> husker_storage::StorageFuture<
            'a,
            Result<Option<husker_storage::AgentRefresh>, husker_storage::StorageError>,
        > {
            if self.forbid_refresh {
                assert!(request.guest_agent.is_empty());
            }
            self.prepare_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if let Some(parent) = request.destination.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::write(request.destination, b"prepared-disk").await?;
                if self.fail_prepare {
                    return Err(husker_storage::StorageError::CommandFailed(
                        "injected disk preparation failure".into(),
                    ));
                }
                Ok(None)
            })
        }
    }

    fn kernel_stub_bytes() -> Vec<u8> {
        // ARM64 Image magic at offset 56 so validate_kernel_format passes.
        let mut b = vec![0u8; 64];
        b[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
        b
    }

    fn make_capturing_core(tmp: &tempfile::TempDir) -> (Arc<HuskerCore<MockVmm>>, MockVmm) {
        let runtime_dir = tmp.path().join("run");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let mock = MockVmm::new();
        let core = Arc::new(HuskerCore::new(
            mock.clone(),
            StateStore::open_memory().unwrap(),
            StorageConfig {
                data_dir: data_dir.to_path_buf(),
                state_dir: data_dir.to_path_buf(),
            },
            runtime_dir,
        ));
        (core, mock)
    }

    #[tokio::test]
    async fn apple_creation_passes_explicit_offline_topology_and_persists_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"rootfs").unwrap();
        let (core, mock) = make_capturing_core(&tmp);
        for (mode, expected) in [("none", true), ("nat", false)] {
            let record = core
                .create_ephemeral_vm(
                    CreateVmRequest {
                        name: format!("topology-{mode}"),
                        kernel_path: Some(kernel.clone()),
                        rootfs_path: Some(rootfs.clone()),
                        network: Some(mode.into()),
                        ..Default::default()
                    },
                    60,
                    Some("synthetic-boundary-proof".into()),
                )
                .await
                .unwrap();
            let config = mock.last_config().await.unwrap();
            assert_eq!(config.network_disabled, expected);
            assert!(config.tap_device.is_none());
            assert_eq!(
                record.network,
                if expected {
                    NetworkMode::Isolated
                } else {
                    NetworkMode::Nat
                }
            );
            assert_eq!(core.get_vm(&record.name).unwrap().network, record.network);
            core.destroy_vm(&record.name).await.unwrap();
        }
    }

    #[tokio::test]
    async fn apple_rejects_filtered_and_bridged_policies_before_vmm_creation() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, mock) = make_capturing_core(&tmp);
        for network in ["bridged", "filtered"] {
            let error = core
                .create_vm(CreateVmRequest {
                    name: format!("unsupported-{network}"),
                    network: Some(network.into()),
                    egress: if network == "filtered" {
                        vec![husker_core::EgressRuleRequest {
                            host: "example.invalid".into(),
                            port: 443,
                            protocol: "tcp".into(),
                        }]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                matches!(error, CoreError::InvalidArgument(_)),
                "{network}: {error:?}"
            );
            assert!(mock.last_config().await.is_none());
            assert!(core.list_vms().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn vm_creation_uses_complete_disk_preparation_boundary() {
        use std::sync::atomic::Ordering;

        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"catalog-rootfs").unwrap();
        let runtime_dir = tmp.path().join("run");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let storage = Arc::new(PreparingStorage::default());
        let core = Arc::new(
            HuskerCore::new(
                MockVmm::new(),
                StateStore::open_memory().unwrap(),
                StorageConfig {
                    data_dir: data_dir.clone(),
                    state_dir: data_dir.clone(),
                },
                runtime_dir,
            )
            .with_storage_driver(storage.clone()),
        );

        core.create_vm(CreateVmRequest {
            name: "prepared-at-boundary".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            ..Default::default()
        })
        .await
        .unwrap();

        assert_eq!(storage.prepare_calls.load(Ordering::SeqCst), 1);
        assert_eq!(storage.clone_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::read(data_dir.join("vms/prepared-at-boundary/rootfs.ext4")).unwrap(),
            b"prepared-disk"
        );
    }

    #[tokio::test]
    async fn vz_refuses_incompatible_boot_modes_and_unmountable_directories_before_create() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, mock) = make_capturing_core(&tmp);
        let source = tmp.path();
        let kernel = source.join("Image");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let file = source.join("file");
        std::fs::write(&file, b"regular file").unwrap();
        for (spec, cloud, macos, expected) in [
            (
                format!("{}:/work", source.display()),
                Some("cloud"),
                None,
                "direct-kernel Linux",
            ),
            (
                format!("{}:/work", source.display()),
                None,
                Some("mac"),
                "--mount",
            ),
            (
                format!("{}:/work", file.display()),
                None,
                None,
                "existing directory",
            ),
            (
                format!("{}:/work", source.join("absent").display()),
                None,
                None,
                "existing directory",
            ),
            (
                format!("{}:/two words", source.display()),
                None,
                None,
                "guest mount point",
            ),
            (
                format!("{}:/a/*", source.display()),
                None,
                None,
                "guest mount point",
            ),
            (
                format!("{}:/a/../b", source.display()),
                None,
                None,
                "guest mount point",
            ),
        ] {
            let error = core
                .create_vm(CreateVmRequest {
                    name: "invalid-mount".into(),
                    kernel_path: (cloud.is_none() && macos.is_none()).then(|| kernel.clone()),
                    rootfs_path: (cloud.is_none() && macos.is_none()).then(|| file.clone()),
                    cloud_image: cloud.map(String::from),
                    macos_image: macos.map(String::from),
                    mounts: vec![spec],
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                matches!(&error, CoreError::InvalidArgument(msg) if msg.contains(expected)),
                "{error}"
            );
            assert!(mock.last_config().await.is_none());
            assert!(core.list_vms().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn direct_kernel_mounts_use_the_same_tags_in_devices_and_boot_arguments() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"rootfs").unwrap();
        let (core, mock) = make_capturing_core(&tmp);
        let source = tmp.path().display();
        core.create_vm(CreateVmRequest {
            name: "mounted".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            mounts: vec![format!("{source}:/src:ro"), format!("{source}:/out")],
            ..Default::default()
        })
        .await
        .unwrap();
        let cfg = mock.last_config().await.unwrap();
        assert_eq!(
            cfg.kernel_args.as_deref(),
            Some(
                "console=hvc0 root=/dev/vda rw init=/sbin/init init_on_free=1 husker.exit=poweroff husker.share=fs0=/src:ro husker.share=fs1=/out"
            )
        );
        assert_eq!(cfg.host_shares.len(), 2);
        for (index, (guest, ro)) in [("/src", true), ("/out", false)].into_iter().enumerate() {
            let share = &cfg.host_shares[index];
            assert_eq!(share.host, tmp.path());
            assert_eq!(share.tag, format!("fs{index}"));
            assert_eq!(share.guest, guest);
            assert_eq!(share.read_only, ro);
        }
    }

    #[tokio::test]
    async fn direct_kernel_without_initrd_has_root_arg() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"rootfs").unwrap();

        let (core, mock) = make_capturing_core(&tmp);
        core.create_vm(CreateVmRequest {
            name: "no-initrd".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            initrd_path: None,
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: None,
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .expect("create_vm should succeed");

        let cfg = mock.last_config().await.expect("VmConfig was captured");
        let args = cfg
            .kernel_args
            .as_deref()
            .expect("kernel_args must be Some for direct-kernel boot");
        assert!(
            args.contains("root=/dev/vda rw"),
            "kernel_args must contain root=/dev/vda rw when no initrd: {args}"
        );
        assert!(
            args.contains("console=hvc0"),
            "kernel_args must contain console=hvc0 for VZ: {args}"
        );
    }

    // The VZ (not-linux-net) path hardcodes root=/dev/vda rw unconditionally in
    // kernel_args; the initrd-conditional logic lives in the linux-net branch and
    // is covered by CI's Linux suite. This test documents the VZ invariant.
    #[tokio::test]
    async fn vz_direct_kernel_always_has_root_arg() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"rootfs").unwrap();
        let initrd = tmp.path().join("initramfs.gz");
        std::fs::write(&initrd, b"initrd").unwrap();

        let (core, mock) = make_capturing_core(&tmp);
        core.create_vm(CreateVmRequest {
            name: "with-initrd".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            initrd_path: Some(initrd),
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: None,
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .expect("create_vm should succeed");

        let cfg = mock.last_config().await.expect("VmConfig was captured");
        let args = cfg
            .kernel_args
            .as_deref()
            .expect("kernel_args must be Some for direct-kernel boot");
        assert!(
            args.contains("root=/dev/vda rw"),
            "VZ kernel_args must retain root=/dev/vda rw even with initrd: {args}"
        );
        assert!(
            cfg.initrd_path.is_some(),
            "initrd_path must be propagated to VmConfig"
        );
        // Without it, pages the guest frees keep their contents and every VZ
        // save file carries them.
        assert!(
            args.split_whitespace().any(|arg| arg == "init_on_free=1"),
            "VZ kernel_args must zero freed guest pages: {args}"
        );
    }

    /// Regression: the non-linux-net direct-kernel branch previously hardcoded
    /// `req.vcpu_count.unwrap_or(1)` / `req.mem_size_mib.unwrap_or(128)` instead
    /// of consulting the daemon's configured defaults. A request that omits both
    /// fields must use the daemon defaults, not the built-in 1/128 fallback.
    #[tokio::test]
    async fn direct_kernel_applies_daemon_default_resources_when_request_omits_them() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"rootfs").unwrap();

        let runtime_dir = tmp.path().join("run");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let mock = MockVmm::new();
        let core = Arc::new(
            HuskerCore::new(
                mock.clone(),
                StateStore::open_memory().unwrap(),
                StorageConfig {
                    data_dir: data_dir.to_path_buf(),
                    state_dir: data_dir.to_path_buf(),
                },
                runtime_dir,
            )
            .with_default_resources(Some(512), Some(4)),
        );

        core.create_vm(CreateVmRequest {
            name: "defaults-test".into(),
            kernel_path: Some(kernel),
            rootfs_path: Some(rootfs),
            vcpu_count: None,
            mem_size_mib: None,
            initrd_path: None,
            userdata: None,
            env: Vec::new(),
            vmm: None,
            cloud_image: None,
            disk_size: None,
            ssh_authorized_keys: Vec::new(),
            balloon: false,
            volume: None,
            network: None,
            mounts: Vec::new(),
            ..Default::default()
        })
        .await
        .expect("create_vm should succeed with daemon defaults");

        let cfg = mock.last_config().await.expect("VmConfig was captured");
        assert_eq!(
            cfg.vcpu_count, 4,
            "daemon default_cpus=4 must be used when vcpu_count is omitted"
        );
        assert_eq!(
            cfg.mem_size_mib, 512,
            "daemon default_memory=512 must be used when mem_size_mib is omitted"
        );
    }
    /// An authenticated kernel that the create path then rejects (here a
    /// compressed image Apple VZ cannot boot) fails before any allocation, so
    /// the job must carry an abort receipt and its cleanup must complete.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn prepared_job_rejected_before_allocation_records_abort_and_cleans_up() {
        use husker_core::job_spec::JobSpec;
        use husker_state::jobs::JobState;
        use sha2::{Digest, Sha256};
        let sha = |bytes: &[u8]| format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let runtime = tmp.path().join("run");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        let compressed = b"\x1f\x8b compressed kernel padded to a full header".repeat(2);
        let kernel = tmp.path().join("kernel");
        std::fs::write(&kernel, &compressed).unwrap();
        let rootfs = tmp.path().join("rootfs");
        std::fs::write(&rootfs, b"prepared rootfs").unwrap();
        let path = data.join("state.sqlite");
        let state = StateStore::open(&path).unwrap();
        let image_id = Uuid::new_v4();
        state
            .insert_image(&ImageRecord {
                id: image_id,
                name: "prepared".into(),
                source_path: rootfs.display().to_string(),
                file_path: rootfs.display().to_string(),
                format: "ext4".into(),
                kind: ImageKind::Rootfs,
                boot_init: None,
                content_digest: Some(sha(b"prepared rootfs")),
                parent_image: None,
                size_bytes: 15,
                created_at: jiff::Timestamp::now(),
            })
            .unwrap();
        let deadline =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 60).unwrap();
        let spec: JobSpec = serde_json::from_value(serde_json::json!({
            "version":1, "image":{"catalog_id":image_id,"rootfs_digest":sha(b"prepared rootfs"),
                "kernel_digest":sha(&compressed),"initrd_digest":null},
            "source":{"digest":sha(b"source"),"size_bytes":1024},
            "acceptance":{"digest":sha(b"acceptance"),"size_bytes":1024},
            "commands":[{"argv":["true"],"timeout_secs":20}], "working_directory":"/workspace",
            "environment":{},"uid":1000,"gid":1000,
            "resources":{"vcpu_count":2,"mem_size_mib":256,"disk_size_bytes":1073741824,"pids_limit":32},
            "network":{"mode":"none"}, "deadline":deadline,"artifacts":[],
            "correlation":{"job":"fixture","stage":"baseline","round":1}
        }))
        .unwrap();
        let (job, _) = state
            .accept_job(
                "rejected-kernel",
                &spec.canonical_json().unwrap(),
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap();
        let mock = MockVmm::new();
        let core = Arc::new(
            HuskerCore::new(
                mock.clone(),
                StateStore::open(&path).unwrap(),
                StorageConfig {
                    data_dir: data.clone(),
                    state_dir: tmp.path().join("state"),
                },
                runtime,
            )
            .with_default_images(Some(kernel), None, None),
        );
        let error = core.create_reserved_job_vm(job.id).await.unwrap_err();
        assert!(
            error.to_string().contains("kernel"),
            "expected the kernel format rejection, got: {error}"
        );
        assert!(mock.last_config().await.is_none());
        let failed = state.get_job(job.id).unwrap();
        assert_eq!(failed.state, JobState::InfrastructureFailed);
        assert!(failed.vm_allocation_aborted && !failed.vm_destroyed);
        // The generation's lease is fenced, not released, until cleanup confirms.
        let fenced = state.list_host_resource_leases().unwrap();
        assert_eq!(fenced.len(), 1);
        assert!(fenced[0].allocation_aborted && fenced[0].vm_id == failed.vm_id);
        assert_eq!(core.factory_cleanup_tick().await.unwrap().confirmed, 1);
        assert!(!state.get_job(job.id).unwrap().cleanup_pending);
        assert!(state.list_host_resource_leases().unwrap().is_empty());
        assert!(!data.join("job-inputs").join(job.id.to_string()).exists());
    }
    #[tokio::test]
    async fn prepared_job_whose_lease_cannot_begin_stages_nothing_and_cleans_up() {
        use husker_core::job_spec::JobSpec;
        use husker_state::jobs::JobState;
        use sha2::{Digest, Sha256};
        let sha = |bytes: &[u8]| format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let runtime = tmp.path().join("run");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        let kernel_bytes = kernel_stub_bytes();
        let kernel = tmp.path().join("kernel");
        std::fs::write(&kernel, &kernel_bytes).unwrap();
        let rootfs = tmp.path().join("rootfs");
        std::fs::write(&rootfs, b"prepared rootfs").unwrap();
        let path = data.join("state.sqlite");
        let state = StateStore::open(&path).unwrap();
        let image_id = Uuid::new_v4();
        state
            .insert_image(&ImageRecord {
                id: image_id,
                name: "prepared".into(),
                source_path: rootfs.display().to_string(),
                file_path: rootfs.display().to_string(),
                format: "ext4".into(),
                kind: ImageKind::Rootfs,
                boot_init: None,
                content_digest: Some(sha(b"prepared rootfs")),
                parent_image: None,
                size_bytes: 15,
                created_at: jiff::Timestamp::now(),
            })
            .unwrap();
        let deadline =
            jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 60).unwrap();
        let spec: JobSpec = serde_json::from_value(serde_json::json!({
            "version":1, "image":{"catalog_id":image_id,"rootfs_digest":sha(b"prepared rootfs"),
                "kernel_digest":sha(&kernel_bytes),"initrd_digest":null},
            "source":{"digest":sha(b"source"),"size_bytes":1024},
            "acceptance":{"digest":sha(b"acceptance"),"size_bytes":1024},
            "commands":[{"argv":["true"],"timeout_secs":20}], "working_directory":"/workspace",
            "environment":{},"uid":1000,"gid":1000,
            "resources":{"vcpu_count":2,"mem_size_mib":256,"disk_size_bytes":1073741824,"pids_limit":32},
            "network":{"mode":"none"}, "deadline":deadline,"artifacts":[],
            "correlation":{"job":"fixture","stage":"baseline","round":1}
        }))
        .unwrap();
        let (job, _) = state
            .accept_job(
                "lease-failure",
                &spec.canonical_json().unwrap(),
                deadline,
                deadline + jiff::SignedDuration::from_hours(1),
            )
            .unwrap();
        let mock = MockVmm::new();
        let core = Arc::new(
            HuskerCore::new(
                mock.clone(),
                StateStore::open(&path).unwrap(),
                StorageConfig {
                    data_dir: data.clone(),
                    state_dir: tmp.path().join("state"),
                },
                runtime,
            )
            .with_default_images(Some(kernel), None, None),
        );
        // Validation passes; the UUID binding and its host resource lease are
        // the first durable allocation, and their shared transaction fails.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER injected_lease_failure BEFORE INSERT ON host_resource_leases \
                 BEGIN SELECT RAISE(ABORT, 'injected lease failure'); END;",
            )
            .unwrap();
        let error = core.create_reserved_job_vm(job.id).await.unwrap_err();
        assert!(
            error.to_string().contains("injected lease failure"),
            "expected the lease failure, got: {error}"
        );
        assert!(mock.last_config().await.is_none());
        // Nothing was bound and nothing staged: the claim allocated nothing.
        let refused = state.get_job(job.id).unwrap();
        assert_eq!(refused.vm_id, None);
        assert!(refused.cleanup_pending && !refused.vm_allocation_aborted);
        assert!(state.list_host_resource_leases().unwrap().is_empty());
        assert!(!data.join("job-inputs").join(job.id.to_string()).exists());
        // The worker seals the refusal; cleanup then releases the unbound claim.
        state
            .finish_job_failure(job.id, JobState::InfrastructureFailed, "{}")
            .unwrap();
        assert_eq!(core.factory_cleanup_tick().await.unwrap().confirmed, 1);
        assert!(!state.get_job(job.id).unwrap().cleanup_pending);
    }
    #[tokio::test]
    async fn prepared_job_boot_pins_private_inputs_omits_initrd_and_never_reallocates() {
        use husker_core::job_spec::JobSpec;
        use husker_state::jobs::JobState;
        use sha2::{Digest, Sha256};
        let sha = |bytes: &[u8]| format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        for (corrupt_kernel, fail_prepare) in [(false, false), (true, false), (false, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let data = tmp.path().join("data");
            let runtime = tmp.path().join("run");
            std::fs::create_dir(&data).unwrap();
            std::fs::create_dir(&runtime).unwrap();
            let kernel = tmp.path().join("kernel");
            std::fs::write(&kernel, kernel_stub_bytes()).unwrap();
            let rootfs = tmp.path().join("rootfs");
            std::fs::write(&rootfs, b"prepared rootfs").unwrap();
            let initrd = tmp.path().join("default-initrd");
            std::fs::write(&initrd, b"must not boot").unwrap();
            let path = data.join("state.sqlite");
            let state = StateStore::open(&path).unwrap();
            let image_id = Uuid::new_v4();
            let image = ImageRecord {
                id: image_id,
                name: "prepared".into(),
                source_path: rootfs.display().to_string(),
                file_path: rootfs.display().to_string(),
                format: "ext4".into(),
                kind: ImageKind::Rootfs,
                boot_init: None,
                content_digest: Some(sha(b"prepared rootfs")),
                parent_image: None,
                size_bytes: 15,
                created_at: jiff::Timestamp::now(),
            };
            state.insert_image(&image).unwrap();
            let deadline =
                jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 60).unwrap();
            let spec: JobSpec = serde_json::from_value(serde_json::json!({
                "version":1, "image":{"catalog_id":image_id,"rootfs_digest":sha(b"prepared rootfs"),
                    "kernel_digest":sha(&kernel_stub_bytes()),"initrd_digest":null},
                "source":{"digest":sha(b"source"),"size_bytes":1024},
                "acceptance":{"digest":sha(b"acceptance"),"size_bytes":1024},
                "commands":[{"argv":["true"],"timeout_secs":20}], "working_directory":"/workspace",
                "environment":{},"uid":1000,"gid":1000,
                "resources":{"vcpu_count":2,"mem_size_mib":256,"disk_size_bytes":1073741824,"pids_limit":32},
                "network":{"mode":"none"}, "deadline":deadline,"artifacts":[],
                "correlation":{"job":"fixture","stage":"baseline","round":1}
            })).unwrap();
            let (job, _) = state
                .accept_job(
                    "prepared",
                    &spec.canonical_json().unwrap(),
                    deadline,
                    deadline + jiff::SignedDuration::from_hours(1),
                )
                .unwrap();
            if corrupt_kernel {
                std::fs::write(&kernel, b"changed kernel").unwrap();
            }
            let mock = MockVmm::new();
            let driver = Arc::new(PreparingStorage {
                forbid_refresh: true,
                fail_prepare,
                ..Default::default()
            });
            let core = Arc::new(
                HuskerCore::new(
                    mock.clone(),
                    StateStore::open(&path).unwrap(),
                    StorageConfig {
                        data_dir: data.clone(),
                        state_dir: tmp.path().join("state"),
                    },
                    runtime.clone(),
                )
                .with_default_images(Some(kernel.clone()), None, Some(initrd))
                .with_embedded_agent(b"must not refresh")
                .with_storage_driver(driver.clone()),
            );
            let core = Arc::new(core);
            let result = if corrupt_kernel || fail_prepare {
                core.create_reserved_job_vm(job.id).await
            } else {
                let gate = mock.block_next_create().await;
                let creating_core = core.clone();
                let creating =
                    tokio::spawn(async move { creating_core.create_reserved_job_vm(job.id).await });
                gate.entered.notified().await;
                let pending = state.get_job(job.id).unwrap();
                let intended = pending
                    .vm_id
                    .expect("generation must be durable before allocation returns");
                assert_eq!(pending.state, JobState::Preparing);
                assert!(state.get_vm(intended).is_err());
                assert_eq!(
                    mock.last_config().await.unwrap().requested_id,
                    Some(intended)
                );
                gate.release.notify_one();
                creating.await.unwrap()
            };
            if corrupt_kernel || fail_prepare {
                assert!(result.is_err());
                assert!(mock.last_config().await.is_none());
                let failed = state.get_job(job.id).unwrap();
                assert_eq!(failed.state, JobState::InfrastructureFailed);
                assert!(failed.cleanup_pending);
                assert!(failed.vm_allocation_aborted);
                assert!(!failed.vm_destroyed);
                assert!(failed.manifest.unwrap().contains(if corrupt_kernel {
                    "digest mismatch"
                } else {
                    "injected disk preparation failure"
                }));
                if fail_prepare {
                    assert_eq!(
                        driver
                            .prepare_calls
                            .load(std::sync::atomic::Ordering::SeqCst),
                        1
                    );
                    assert!(state.list_host_resource_leases().unwrap().is_empty());
                    assert!(!data.join("vms").join(format!("job-{}", job.id)).exists());
                }
                let inputs = data.join("job-inputs").join(job.id.to_string());
                std::fs::remove_dir_all(&inputs).unwrap();
                std::fs::write(&inputs, b"nonallocation cleanup failure fixture").unwrap();
                let blocked = core.factory_cleanup_tick().await.unwrap();
                assert_eq!(blocked.confirmed, 0);
                assert_eq!(blocked.pending, 1);
                let reopened = StateStore::open(&path).unwrap().get_job(job.id).unwrap();
                assert!(reopened.vm_allocation_aborted);
                assert!(reopened.cleanup_pending);
                assert!(!reopened.vm_destroyed);
                std::fs::remove_file(&inputs).unwrap();
                assert_eq!(core.factory_cleanup_tick().await.unwrap().confirmed, 1);
                let cleaned = state.get_job(job.id).unwrap();
                assert!(!cleaned.cleanup_pending);
                assert!(cleaned.vm_allocation_aborted);
                assert!(!cleaned.vm_destroyed);
                assert!(mock.last_config().await.is_none());
                assert!(!data.join("job-inputs").join(job.id.to_string()).exists());
            } else {
                let vm = result.unwrap();
                assert!(!state.get_job(job.id).unwrap().vm_allocation_aborted);
                let config = mock.last_config().await.unwrap();
                assert!(config.network_disabled);
                assert!(config.initrd_path.is_none());
                assert!(config.host_shares.is_empty());
                assert_eq!(config.vcpu_count, 2);
                assert_eq!(config.mem_size_mib, 256);
                assert_ne!(config.kernel_path, kernel);
                std::fs::write(&kernel, b"later modification").unwrap();
                assert_eq!(
                    std::fs::read(&config.kernel_path).unwrap(),
                    kernel_stub_bytes()
                );
                assert_eq!(state.get_job(job.id).unwrap().vm_id, Some(vm.id));
                assert_eq!(
                    state.get_vm_expiration(vm.id).unwrap().unwrap().expires_at,
                    deadline
                );
                assert_eq!(
                    driver
                        .prepare_calls
                        .load(std::sync::atomic::Ordering::SeqCst),
                    1
                );
                assert!(core.cleanup_job_vm(job.id).await.is_err());
                state
                    .finish_job(
                        job.id,
                        JobState::Interrupted,
                        husker_state::jobs::CollectionState::Failed,
                        "{}",
                    )
                    .unwrap();
                let inputs = config.kernel_path.parent().unwrap().to_path_buf();
                let backup = inputs.with_extension("backup");
                std::fs::rename(&inputs, &backup).unwrap();
                std::fs::write(&inputs, b"cleanup failure fixture").unwrap();
                let retry = core.factory_cleanup_tick().await.unwrap();
                assert_eq!(retry.attempted, 1);
                assert_eq!(retry.confirmed, 0);
                assert_eq!(retry.pending, 1);
                let pending = state.get_job(job.id).unwrap();
                assert!(pending.vm_destroyed);
                assert!(pending.cleanup_pending);
                assert!(state.get_vm(vm.id).is_err());
                assert_eq!(pending.manifest.as_deref(), Some("{}"));
                assert!(state.delete_job_evidence(job.id).is_err());
                // A replacement generation must remain intact even with a
                // durable destruction receipt for the original generation.
                let mut replacement = vm.clone();
                replacement.id = Uuid::new_v4();
                state.insert_vm(&replacement).unwrap();
                assert!(core.cleanup_job_vm(job.id).await.is_err());
                assert_eq!(state.get_vm(replacement.id).unwrap().id, replacement.id);
                state.delete_vm(replacement.id).unwrap();
                std::fs::remove_file(&inputs).unwrap();
                std::fs::rename(&backup, &inputs).unwrap();
                let restarted = HuskerCore::new(
                    MockVmm::new(),
                    StateStore::open(&path).unwrap(),
                    StorageConfig {
                        data_dir: data.clone(),
                        state_dir: tmp.path().join("state"),
                    },
                    runtime.clone(),
                );
                assert_eq!(restarted.recover_factory_jobs_after_restart().unwrap(), 0);
                let retry = restarted.factory_cleanup_tick().await.unwrap();
                assert_eq!(retry.attempted, 1);
                assert_eq!(retry.confirmed, 1);
                assert_eq!(retry.pending, 0);
                assert_eq!(retry.expired_evidence, 0);
                assert_eq!(
                    state.get_job(job.id).unwrap().manifest.as_deref(),
                    Some("{}")
                );
                assert!(!inputs.exists());
                assert!(!state.get_job(job.id).unwrap().cleanup_pending);
                restarted.cleanup_job_vm(job.id).await.unwrap();
            }
            assert!(core.create_reserved_job_vm(job.id).await.is_err());
        }
    }
}

/// macOS guests boot from per-VM clones of an installed bundle. These drive
/// the create path end to end against the mock VMM; the machine identifier is
/// the one real Virtualization.framework call, so they run on macOS hosts only.
#[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
mod macos_guests {
    use super::*;
    use husker_core::macos_guest::macos_images_dir;
    use husker_vmm::BootMode;
    use husker_vmm::macos_bundle::{
        AUX_FILE, DISK_FILE, MACHINE_IDENTIFIER_FILE, MACOS_BUNDLE_FORMAT, MacOsBundle,
        MacOsBundleManifest,
    };

    const DISK_BYTES: &[u8] = b"installed macOS disk";
    const AUX_BYTES: &[u8] = b"auxiliary storage";

    /// A provisioned bundle named `name` under the data dir, with contents
    /// that tell a clone from the original.
    fn install_bundle(data_dir: &Path, name: &str) -> MacOsBundle {
        let dir = macos_images_dir(data_dir).join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = MacOsBundle::new(dir);
        bundle
            .write_manifest(&MacOsBundleManifest {
                format: MACOS_BUNDLE_FORMAT,
                build: "25A354".into(),
                os_version: "26.0.1".into(),
                disk_size_bytes: 64 << 30,
                min_cpus: 2,
                min_memory_mib: 4096,
                agent_provisioned: true,
            })
            .unwrap();
        std::fs::write(bundle.disk_path(), DISK_BYTES).unwrap();
        std::fs::write(bundle.aux_path(), AUX_BYTES).unwrap();
        std::fs::write(bundle.hardware_model_path(), b"hardware model").unwrap();
        bundle
    }

    fn macos_core(tmp: &tempfile::TempDir) -> (Arc<HuskerCore<MockVmm>>, MockVmm, StorageConfig) {
        let data_dir = tmp.path().join("data");
        let runtime_dir = tmp.path().join("run");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let storage = StorageConfig {
            data_dir: data_dir.clone(),
            state_dir: data_dir,
        };
        let mock = MockVmm::new();
        let core = build_core(
            mock.clone(),
            StateStore::open_memory().unwrap(),
            &storage.data_dir,
            &runtime_dir,
        );
        (core, mock, storage)
    }

    fn macos_request(name: &str, image: &str) -> CreateVmRequest {
        CreateVmRequest {
            name: name.into(),
            macos_image: Some(image.into()),
            ..Default::default()
        }
    }

    /// The success path: both bundle disks are cloned into the VM dir, the VM
    /// gets its own machine identifier, the VMM boots from the clones with the
    /// bundle's hardware model, and the persisted record carries the macOS
    /// boot mode with the bundle as its provenance.
    #[tokio::test]
    async fn create_clones_the_bundle_and_boots_from_the_clones() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, mock, storage) = macos_core(&tmp);
        let bundle = install_bundle(&storage.data_dir, "tahoe");

        let record = core
            .create_vm(macos_request("mac1", "tahoe"))
            .await
            .expect("create succeeds from a provisioned bundle");

        let vm_dir = storage.vm_dir("mac1");
        let disk = vm_dir.join(DISK_FILE);
        let aux = vm_dir.join(AUX_FILE);
        let machine_identifier = vm_dir.join(MACHINE_IDENTIFIER_FILE);
        assert_eq!(std::fs::read(&disk).unwrap(), DISK_BYTES);
        assert_eq!(std::fs::read(&aux).unwrap(), AUX_BYTES);
        assert!(
            !std::fs::read(&machine_identifier).unwrap().is_empty(),
            "a VZ machine identifier is written for the VM"
        );
        std::fs::write(&disk, b"the guest wrote here").unwrap();
        assert_eq!(
            std::fs::read(bundle.disk_path()).unwrap(),
            DISK_BYTES,
            "the bundle stays pristine when a VM's clone changes"
        );

        let cfg = mock.last_config().await.expect("VmConfig was captured");
        assert_eq!(
            cfg.boot,
            BootMode::MacOs {
                auxiliary_storage: aux,
                hardware_model: bundle.hardware_model_path(),
                machine_identifier,
            }
        );
        assert_eq!(cfg.rootfs_path, disk, "the VM boots its own disk clone");
        assert_eq!(
            cfg.kernel_path,
            PathBuf::new(),
            "a macOS guest has no kernel"
        );
        assert_eq!(cfg.initrd_path, None);
        assert_eq!(
            (cfg.vcpu_count, cfg.mem_size_mib),
            (4, 8192),
            "desktop-class default shape"
        );
        assert_eq!(cfg.vsock_cid, record.vsock_cid);
        assert!(cfg.host_shares.is_empty());
        assert_eq!(cfg.volume_path, None);

        let persisted = core.get_vm("mac1").unwrap();
        assert_eq!(persisted.id, record.id);
        assert_eq!(persisted.boot_mode, BootKind::MacOs);
        assert_eq!(persisted.vmm, BackendKind::AppleVz);
        assert_eq!(persisted.state, VmLifecycleState::Running);
        assert_eq!(persisted.kernel_path, "");
        assert_eq!(
            persisted.rootfs_path,
            bundle.dir().display().to_string(),
            "provenance: the bundle the VM was cloned from"
        );
        assert_eq!((persisted.vcpu_count, persisted.mem_size_mib), (4, 8192));
        assert_eq!(persisted.network, NetworkMode::Nat);
        assert_eq!(persisted.tap_device, None);
        assert_eq!(persisted.volume, None);

        assert!(
            bundle.try_lock(true).unwrap().is_some(),
            "the shared bundle lock is released once the clones exist"
        );
    }

    /// An explicit shape reaches the VMM and the record, and one below the
    /// image's minimum is refused before a VM dir, a clone or a record exists.
    #[tokio::test]
    async fn create_honours_an_explicit_shape_and_refuses_one_below_the_minimum() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, mock, storage) = macos_core(&tmp);
        install_bundle(&storage.data_dir, "tahoe");

        let err = core
            .create_vm(CreateVmRequest {
                vcpu_count: Some(1),
                ..macos_request("small", "tahoe")
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, CoreError::InvalidArgument(m) if m.contains("at least 2 vCPUs")),
            "{err:?}"
        );
        assert!(!storage.vm_dir("small").exists(), "nothing was allocated");
        assert!(core.list_vms().unwrap().is_empty());
        assert!(
            mock.last_config().await.is_none(),
            "the VMM was never asked"
        );

        let record = core
            .create_vm(CreateVmRequest {
                vcpu_count: Some(6),
                mem_size_mib: Some(12288),
                ..macos_request("big", "tahoe")
            })
            .await
            .unwrap();
        let cfg = mock.last_config().await.unwrap();
        assert_eq!((cfg.vcpu_count, cfg.mem_size_mib), (6, 12288));
        assert_eq!((record.vcpu_count, record.mem_size_mib), (6, 12288));
    }

    /// Apple VZ refuses to run two macOS VMs with the same machine
    /// identifier, so every VM cloned from a bundle gets a fresh one.
    #[tokio::test]
    async fn vms_from_one_bundle_get_distinct_machine_identifiers() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _mock, storage) = macos_core(&tmp);
        install_bundle(&storage.data_dir, "tahoe");

        for name in ["mac1", "mac2"] {
            core.create_vm(macos_request(name, "tahoe")).await.unwrap();
        }
        let identifier =
            |name: &str| std::fs::read(storage.vm_dir(name).join(MACHINE_IDENTIFIER_FILE)).unwrap();
        assert_ne!(identifier("mac1"), identifier("mac2"));
    }
}

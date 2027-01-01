//! Failure-injection tests for core lifecycle operations.
//!
//! These tests verify state-store behavior when the VMM backend fails:
//! VM state must not be mutated to the target state unless the backend
//! operation succeeds.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use husker_core::{BackendKind, CoreError, HuskerCore, NetworkMode};
use husker_vmm::{
    CreatedVm, RestoreTarget, SnapshotMeta, SnapshotPaths, VmConfig, VmInfo, VmState, VmmBackend,
    VmmError,
};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Hostnames the fake guest agent was asked to take, in request order.
static RESTORE_HOSTNAMES: std::sync::Mutex<Vec<Option<String>>> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "linux-net")]
#[derive(Default)]
struct TestHostNetwork {
    tap_gate: Option<Arc<CreateGate>>,
    taps: Mutex<HashSet<String>>,
    operations: Mutex<Vec<String>>,
    forwards: Mutex<HashSet<(u16, String)>>,
    egress: Mutex<Vec<(String, Vec<husker_net::EgressRule>)>>,
    fail_next_create_tap: std::sync::atomic::AtomicBool,
    fail_next_attach: std::sync::atomic::AtomicBool,
    fail_next_delete_tap: std::sync::atomic::AtomicBool,
    fail_next_forward: std::sync::atomic::AtomicBool,
    fail_next_remove_forward: std::sync::atomic::AtomicBool,
    fail_next_egress: std::sync::atomic::AtomicBool,
    fail_next_isolate: std::sync::atomic::AtomicBool,
    /// TAP names whose host traffic is currently dropped.
    isolated: Mutex<HashSet<String>>,
    /// Milliseconds `isolate_tap` waits before it installs anything.
    isolate_delay_ms: std::sync::atomic::AtomicU64,
    /// Milliseconds `attach_to_bridge` takes to finish; logs `attach_done`.
    attach_delay_ms: std::sync::atomic::AtomicU64,
    /// Milliseconds TAP removal and single port-forward changes take to
    /// answer once they have taken effect.
    answer_delay_ms: std::sync::atomic::AtomicU64,
}

#[cfg(feature = "linux-net")]
impl TestHostNetwork {
    async fn answer_slowly(&self) {
        let delay = self
            .answer_delay_ms
            .load(std::sync::atomic::Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
    }

    fn fail_next_isolate(&self) {
        self.fail_next_isolate
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn is_isolated(&self, name: &str) -> bool {
        self.isolated.lock().await.contains(name)
    }

    fn fail_next_create_tap(&self) {
        self.fail_next_create_tap
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn fail_next_attach(&self) {
        self.fail_next_attach
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn fail_next_delete_tap(&self) {
        self.fail_next_delete_tap
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn has_tap(&self, name: &str) -> bool {
        self.taps.lock().await.contains(name)
    }

    fn fail_next_forward(&self) {
        self.fail_next_forward
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn fail_next_remove_forward(&self) {
        self.fail_next_remove_forward
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn fail_next_egress(&self) {
        self.fail_next_egress
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(feature = "linux-net")]
impl husker_net::HostNetwork for TestHostNetwork {
    fn isolate_tap<'a>(&'a self, name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            let delay = self
                .isolate_delay_ms
                .load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            // Isolation precedes the TAP: a drop installed afterwards leaves a
            // window in which the link exists unprotected.
            let late = self.taps.lock().await.contains(name);
            self.operations.lock().await.push(format!(
                "{}:{name}",
                if late {
                    "isolate_after_create"
                } else {
                    "isolate"
                }
            ));
            if self
                .fail_next_isolate
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "nft -f -".into(),
                    message: "injected isolation failure".into(),
                });
            }
            self.isolated.lock().await.insert(name.to_string());
            Ok(())
        })
    }

    fn create_tap<'a>(&'a self, name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            self.taps.lock().await.insert(name.to_string());
            if let Some(gate) = &self.tap_gate {
                gate.hold().await;
            }
            if self
                .fail_next_create_tap
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "ip link set up".into(),
                    message: "injected failure after TAP creation".into(),
                });
            }
            Ok(())
        })
    }

    fn delete_tap<'a>(&'a self, name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            if self
                .fail_next_delete_tap
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "ip link delete".into(),
                    message: "injected TAP cleanup failure".into(),
                });
            }
            self.taps.lock().await.remove(name);
            // Like the real driver, removing the TAP removes its isolation.
            self.isolated.lock().await.remove(name);
            self.answer_slowly().await;
            Ok(())
        })
    }

    fn attach_to_bridge<'a>(
        &'a self,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            self.operations
                .lock()
                .await
                .push(format!("attach:{tap_name}"));
            // Like the kernel, enslaving a TAP that does not exist fails
            // before any injected failure gets a chance to.
            if !self.taps.lock().await.contains(tap_name) {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "ip link set master".into(),
                    message: format!("Cannot find device \"{tap_name}\""),
                });
            }
            if self
                .fail_next_attach
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "ip link set master".into(),
                    message: "injected attach failure".into(),
                });
            }
            let delay = self
                .attach_delay_ms
                .load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                let present = self.taps.lock().await.contains(tap_name);
                self.operations.lock().await.push(format!(
                    "attach_done:{tap_name}:{}",
                    if present { "tap_present" } else { "tap_gone" }
                ));
            }
            Ok(())
        })
    }

    fn add_port_forward<'a>(
        &'a self,
        host_port: u16,
        _guest_ip: std::net::Ipv4Addr,
        _guest_port: u16,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            if self
                .fail_next_forward
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "nft add rule".into(),
                    message: "injected nft failure".into(),
                });
            }
            self.forwards
                .lock()
                .await
                .insert((host_port, tap_name.to_string()));
            self.answer_slowly().await;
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
            if self
                .fail_next_remove_forward
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "nft delete rule".into(),
                    message: "injected nft cleanup failure".into(),
                });
            }
            self.forwards
                .lock()
                .await
                .remove(&(host_port, tap_name.to_string()));
            self.answer_slowly().await;
            Ok(())
        })
    }

    fn remove_all_port_forwards<'a>(
        &'a self,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            if self
                .fail_next_remove_forward
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "nft delete rule".into(),
                    message: "injected nft cleanup failure".into(),
                });
            }
            self.forwards
                .lock()
                .await
                .retain(|(_, tap)| tap != tap_name);
            Ok(())
        })
    }

    fn read_all_port_forward_counters<'a>(
        &'a self,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, HashMap<String, (u64, u64)>> {
        Box::pin(async {
            let forwards = self.forwards.lock().await;
            Ok(forwards
                .iter()
                .map(|(host_port, tap)| (format!("husker-pf:{tap}:{host_port}"), (0, 0)))
                .collect())
        })
    }

    fn apply_egress_policy<'a>(
        &'a self,
        tap_name: &'a str,
        _bridge_name: &'a str,
        _gateway: std::net::Ipv4Addr,
        _resolvers: &'a [std::net::Ipv4Addr],
        rules: &'a [husker_net::EgressRule],
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            self.operations
                .lock()
                .await
                .push(format!("egress:{tap_name}"));
            if self
                .fail_next_egress
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(husker_net::NetError::CommandFailed {
                    cmd: "nft -f -".into(),
                    message: "injected egress policy failure".into(),
                });
            }
            self.egress
                .lock()
                .await
                .push((tap_name.to_string(), rules.to_vec()));
            Ok(())
        })
    }

    fn remove_egress_policy<'a>(
        &'a self,
        tap_name: &'a str,
        _bridge_name: &'a str,
    ) -> husker_net::NetworkFuture<'a, ()> {
        Box::pin(async move {
            self.egress.lock().await.retain(|(tap, _)| tap != tap_name);
            Ok(())
        })
    }
}

#[cfg(feature = "linux-net")]
#[derive(Default)]
struct PreparingStorage {
    clone_calls: std::sync::atomic::AtomicUsize,
    prepare_calls: std::sync::atomic::AtomicUsize,
    gate: Option<Arc<CreateGate>>,
}

#[cfg(feature = "linux-net")]
impl husker_storage::StorageDriver for PreparingStorage {
    fn name(&self) -> &'static str {
        "preparing-test"
    }

    fn clone_rootfs<'a>(
        &'a self,
        _source: &'a std::path::Path,
        _destination: &'a std::path::Path,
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
        self.prepare_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if let Some(parent) = request.destination.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if let Some(gate) = &self.gate {
                gate.hold().await;
            }
            tokio::fs::write(request.destination, b"prepared-disk").await?;
            Ok(None)
        })
    }
}

#[cfg(feature = "linux-net")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct OciMaterializationCall {
    reference: String,
    destination: PathBuf,
    guest_agent: Vec<u8>,
}

#[cfg(feature = "linux-net")]
#[derive(Default)]
struct RecordingOciMaterializer {
    calls: Mutex<Vec<OciMaterializationCall>>,
}

#[cfg(feature = "linux-net")]
impl husker_core::OciImageMaterializer for RecordingOciMaterializer {
    fn materialize<'a>(
        &'a self,
        request: husker_core::OciMaterializationRequest<'a>,
    ) -> husker_core::OciMaterializationFuture<'a> {
        Box::pin(async move {
            self.calls.lock().await.push(OciMaterializationCall {
                reference: request.reference.to_string(),
                destination: request.destination.to_path_buf(),
                guest_agent: request.guest_agent.to_vec(),
            });
            if let Some(parent) = request.destination.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|error| {
                    husker_core::OciMaterializationError::Runtime(error.to_string())
                })?;
            }
            tokio::fs::write(request.destination, b"materialized OCI image")
                .await
                .map_err(|error| {
                    husker_core::OciMaterializationError::Runtime(error.to_string())
                })?;
            Ok(husker_core::MaterializedOciImage { size_bytes: 4096 })
        })
    }
}

#[cfg(feature = "linux-net")]
struct CatalogRacingOciMaterializer {
    state: husker_state::StateStore,
}

#[cfg(feature = "linux-net")]
impl husker_core::OciImageMaterializer for CatalogRacingOciMaterializer {
    fn materialize<'a>(
        &'a self,
        request: husker_core::OciMaterializationRequest<'a>,
    ) -> husker_core::OciMaterializationFuture<'a> {
        Box::pin(async move {
            if let Some(parent) = request.destination.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|error| {
                    husker_core::OciMaterializationError::Runtime(error.to_string())
                })?;
            }
            tokio::fs::write(request.destination, b"completed artifact")
                .await
                .map_err(|error| {
                    husker_core::OciMaterializationError::Runtime(error.to_string())
                })?;
            self.state
                .insert_image(&husker_state::ImageRecord {
                    id: Uuid::new_v4(),
                    name: "race".into(),
                    source_path: "winner".into(),
                    file_path: "winner.ext4".into(),
                    format: "ext4".into(),
                    kind: husker_core::ImageKind::Rootfs,
                    boot_init: Some("/winner".into()),
                    content_digest: None,
                    parent_image: None,
                    size_bytes: 1,
                    created_at: jiff::Timestamp::now(),
                })
                .map_err(|error| {
                    husker_core::OciMaterializationError::Runtime(error.to_string())
                })?;
            Ok(husker_core::MaterializedOciImage { size_bytes: 4096 })
        })
    }
}

struct FailingVmm {
    vms: Mutex<HashMap<Uuid, VmInfo>>,
    fail_ops: HashSet<&'static str>,
    /// When set, every `create_vm` call waits for one release before it
    /// proceeds (and before any injected failure), which holds a creation open
    /// at the VMM step for as long as a test needs.
    create_gate: Option<Arc<CreateGate>>,
    /// When set, every restore appends `restore` to this host network's
    /// operation log, which orders it against the firewall and bridge steps.
    #[cfg(feature = "linux-net")]
    restore_log: Option<Arc<TestHostNetwork>>,
    /// The runtime verdict of `suspend_support`, which a request cannot
    /// predict: the backend refuses the configuration it just built.
    suspend_refusal: Option<&'static str>,
    /// Agent connections served so far, so an injection can target the first.
    vsock_connects: std::sync::atomic::AtomicUsize,
    /// How long stop, pause and destroy take to answer once they have taken
    /// effect.
    answer_delay: std::time::Duration,
}

impl FailingVmm {
    fn new(fail_ops: &[&'static str]) -> Self {
        Self {
            vms: Mutex::new(HashMap::new()),
            fail_ops: fail_ops.iter().copied().collect(),
            create_gate: None,
            #[cfg(feature = "linux-net")]
            restore_log: None,
            suspend_refusal: None,
            vsock_connects: std::sync::atomic::AtomicUsize::new(0),
            answer_delay: std::time::Duration::ZERO,
        }
    }

    #[cfg(feature = "linux-net")]
    fn answering_after(answer_delay: std::time::Duration) -> Self {
        Self {
            answer_delay,
            ..Self::new(&[])
        }
    }

    async fn answer_slowly(&self) {
        if !self.answer_delay.is_zero() {
            tokio::time::sleep(self.answer_delay).await;
        }
    }

    #[cfg(feature = "linux-net")]
    fn refusing_suspend(reason: &'static str) -> Self {
        Self {
            suspend_refusal: Some(reason),
            ..Self::new(&[])
        }
    }

    #[cfg(feature = "linux-net")]
    fn logging_restores_to(mut self, network: Arc<TestHostNetwork>) -> Self {
        self.restore_log = Some(network);
        self
    }

    fn gated(fail_ops: &[&'static str], gate: Arc<CreateGate>) -> Self {
        Self {
            create_gate: Some(gate),
            ..Self::new(fail_ops)
        }
    }

    fn should_fail(&self, op: &'static str) -> bool {
        self.fail_ops.contains(op)
    }
}

impl VmmBackend for FailingVmm {
    type VsockStream = tokio::net::UnixStream;

    fn backend_kind(&self) -> &'static str {
        if cfg!(feature = "linux-net") {
            "firecracker"
        } else {
            "apple_vz"
        }
    }

    async fn create_vm(
        &self,
        selection: husker_vmm::BackendSelection,
        config: VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        if let Some(gate) = &self.create_gate {
            gate.hold().await;
        }
        if self.should_fail("create") {
            return Err(VmmError::ApiError("injected create failure".into()));
        }
        let id = config.requested_id.unwrap_or_else(Uuid::new_v4);
        let info = VmInfo {
            id,
            name: config.name,
            state: VmState::Running,
            pid: Some(9999),
            vcpu_count: config.vcpu_count,
            mem_size_mib: config.mem_size_mib,
            vsock_cid: config.vsock_cid,
        };
        self.vms.lock().await.insert(id, info.clone());
        Ok(CreatedVm::new(info, selection))
    }

    async fn stop_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if self.should_fail("stop") {
            return Err(VmmError::ApiError("injected stop failure".into()));
        }
        let mut vms = self.vms.lock().await;
        let Some(vm) = vms.get_mut(&id) else {
            return Err(VmmError::VmNotFound(id));
        };
        vm.state = VmState::Stopped;
        drop(vms);
        self.answer_slowly().await;
        Ok(())
    }

    async fn suspend_support(&self, _id: Uuid) -> Result<(), VmmError> {
        match self.suspend_refusal {
            Some(reason) => Err(VmmError::InvalidConfig(reason.into())),
            None => Ok(()),
        }
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if self.should_fail("destroy") {
            return Err(VmmError::ApiError("injected destroy failure".into()));
        }
        if self.vms.lock().await.remove(&id).is_none() {
            return Err(VmmError::VmNotFound(id));
        }
        self.answer_slowly().await;
        Ok(())
    }

    async fn abort_create(&self, id: Uuid) -> Result<(), VmmError> {
        // Like the production backends, the mock publishes its owner before
        // anything else, and a failed create publishes nothing, so absence
        // proves the attempt holds nothing.
        match self.destroy_vm(id).await {
            Ok(()) | Err(VmmError::VmNotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        self.vms
            .lock()
            .await
            .get(&id)
            .cloned()
            .ok_or(VmmError::VmNotFound(id))
    }

    async fn pause_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if self.should_fail("pause") {
            return Err(VmmError::ApiError("injected pause failure".into()));
        }
        let mut vms = self.vms.lock().await;
        let Some(vm) = vms.get_mut(&id) else {
            return Err(VmmError::VmNotFound(id));
        };
        vm.state = VmState::Paused;
        drop(vms);
        self.answer_slowly().await;
        Ok(())
    }

    async fn resume_vm(&self, id: Uuid) -> Result<(), VmmError> {
        if self.should_fail("resume") {
            return Err(VmmError::ApiError("injected resume failure".into()));
        }
        let mut vms = self.vms.lock().await;
        let Some(vm) = vms.get_mut(&id) else {
            return Err(VmmError::VmNotFound(id));
        };
        vm.state = VmState::Running;
        Ok(())
    }

    async fn snapshot_vm(&self, _id: Uuid, _dst: &SnapshotPaths) -> Result<SnapshotMeta, VmmError> {
        Err(VmmError::Unsupported("mock".into()))
    }

    async fn restore_vm(
        &self,
        _src: &SnapshotPaths,
        target: RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        #[cfg(feature = "linux-net")]
        if let Some(network) = &self.restore_log {
            network.operations.lock().await.push("restore".into());
        }
        // A fork is restored without a pid so `vsock_connect` serves the
        // fake agent its network re-home needs; a resume carries a pid so the
        // guest clock reconciliation sees "no agent" and moves on at once.
        let (id, name, vcpu_count, mem_size_mib, vsock_cid, pid) = match target {
            RestoreTarget::Fork {
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                ..
            } => (id, name, vcpu_count, mem_size_mib, vsock_cid, None),
            RestoreTarget::Resume {
                id,
                name,
                vcpu_count,
                mem_size_mib,
                vsock_cid,
                ..
            } => (id, name, vcpu_count, mem_size_mib, vsock_cid, Some(4321)),
        };
        let info = VmInfo {
            id,
            name,
            vcpu_count,
            mem_size_mib,
            vsock_cid,
            state: VmState::Running,
            pid,
        };
        self.vms.lock().await.insert(id, info.clone());
        Ok(info)
    }

    async fn vsock_connect(&self, id: Uuid, _port: u32) -> Result<Self::VsockStream, VmmError> {
        if self.should_fail("guest_ends_after_restore") {
            if let Some(info) = self.vms.lock().await.get_mut(&id) {
                info.state = VmState::Stopped;
            }
            return Err(VmmError::ProcessError("connection refused".into()));
        }
        if self
            .vms
            .lock()
            .await
            .get(&id)
            .is_none_or(|info| info.pid.is_some())
        {
            return Err(VmmError::VmNotFound(id));
        }
        let (host, mut guest) = tokio::net::UnixStream::pair().unwrap();
        // A restored guest resets its vsock transport, which closes a
        // connection the host made before the reset was processed: the
        // host's request is accepted, then it reads end-of-stream instead of
        // a reply.
        let connection = self
            .vsock_connects
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.should_fail("agent_closes_every_connection")
            || (connection == 0 && self.should_fail("agent_closes_first_connection"))
        {
            tokio::spawn(async move {
                let _ = husker_agent_proto::read_message::<husker_agent_proto::AgentRequest, _>(
                    &mut guest,
                )
                .await;
            });
            return Ok(host);
        }
        // A guest agent that cannot decode `ReconfigureNetwork` answers it
        // with the classified refusal a current agent sends for a request it
        // does not implement, and keeps the connection open.
        let reconfigure_unsupported = self.should_fail("agent_reconfigure_network");
        let no_vmgenid = self.should_fail("agent_no_vmgenid");
        tokio::spawn(async move {
            use husker_agent_proto::{
                AgentErrorCode, AgentRequest, AgentResponse, ErrorResponse, GuestInfoResponse,
                ReconfigureNetworkResponse,
            };
            while let Ok(Some(request)) =
                husker_agent_proto::read_message::<AgentRequest, _>(&mut guest).await
            {
                let response = match request {
                    AgentRequest::GuestInfo => AgentResponse::GuestInfo(GuestInfoResponse {
                        ipv4: vec![],
                        protocol_version: husker_agent_proto::PROTOCOL_VERSION,
                    }),
                    AgentRequest::RestoreGuest(request) => {
                        assert!(request.require_vmgenid);
                        RESTORE_HOSTNAMES
                            .lock()
                            .unwrap()
                            .push(request.hostname.clone());
                        if no_vmgenid {
                            AgentResponse::Error(ErrorResponse::new(
                                "fork requires a bound VMGenID guest driver; rebuild the \
                                 guest kernel with CONFIG_VMGENID=y",
                            ))
                        } else {
                            AgentResponse::GuestRestored
                        }
                    }
                    AgentRequest::ReconfigureNetwork(_) if reconfigure_unsupported => {
                        AgentResponse::Error(ErrorResponse {
                            message: "unsupported request: unknown variant `ReconfigureNetwork`"
                                .into(),
                            code: Some(AgentErrorCode::UnsupportedRequest),
                        })
                    }
                    AgentRequest::ReconfigureNetwork(request) => {
                        AgentResponse::ReconfigureNetwork(ReconfigureNetworkResponse {
                            interface: request.interface,
                            ipv4: request.ipv4,
                        })
                    }
                    _ => break,
                };
                if husker_agent_proto::write_message(&mut guest, &response)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(host)
    }

    async fn set_balloon(&self, _id: Uuid, _amount_mib: u32) -> Result<(), VmmError> {
        Ok(())
    }
}

fn core_with_vm(name: &str, state: &str, fail_ops: &[&'static str]) -> Arc<HuskerCore<FailingVmm>> {
    let vmm = FailingVmm::new(fail_ops);
    let state_store = husker_state::StateStore::open_memory().unwrap();
    let storage = husker_storage::StorageConfig {
        data_dir: PathBuf::from("/tmp/husker-failure-test"),
        state_dir: PathBuf::from("/tmp/husker-failure-test"),
    };

    let id = Uuid::new_v4();
    let now = jiff::Timestamp::now();
    let record = husker_state::VmRecord {
        id,
        name: name.into(),
        state: state.parse().expect("test fixture uses a known VM state"),
        pid: Some(9999),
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
    state_store.insert_vm(&record).unwrap();

    let vm_info = VmInfo {
        id,
        name: name.into(),
        state: match state {
            "running" => VmState::Running,
            "paused" => VmState::Paused,
            "stopped" => VmState::Stopped,
            _ => VmState::Failed,
        },
        pid: Some(9999),
        vcpu_count: 1,
        mem_size_mib: 128,
        vsock_cid: 3,
    };
    vmm.vms.try_lock().unwrap().insert(id, vm_info);

    #[cfg(feature = "linux-net")]
    {
        Arc::new(HuskerCore::new(
            vmm,
            state_store,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec!["8.8.8.8".into(), "1.1.1.1".into()],
            PathBuf::from("/tmp/husker-failure-test/run"),
        ))
    }
    #[cfg(not(feature = "linux-net"))]
    {
        Arc::new(HuskerCore::new(
            vmm,
            state_store,
            storage,
            PathBuf::from("/tmp/husker-failure-test/run"),
        ))
    }
}

/// A fresh core with no pre-inserted VM, whose data dir is a real temp path so
/// the create path can clone a rootfs before the (failing) vmm step.
///
#[cfg(not(feature = "linux-net"))]
fn fresh_core(
    data_dir: &std::path::Path,
    fail_ops: &[&'static str],
) -> Arc<HuskerCore<FailingVmm>> {
    fresh_core_with_vmm(data_dir, FailingVmm::new(fail_ops))
}

#[cfg(not(feature = "linux-net"))]
fn fresh_core_with_vmm(data_dir: &std::path::Path, vmm: FailingVmm) -> Arc<HuskerCore<FailingVmm>> {
    let state_store = husker_state::StateStore::open_memory().unwrap();
    let storage = husker_storage::StorageConfig {
        data_dir: data_dir.to_path_buf(),
        state_dir: data_dir.to_path_buf(),
    };
    let runtime_dir = data_dir.join("run");
    Arc::new(HuskerCore::new(vmm, state_store, storage, runtime_dir))
}

#[cfg(feature = "linux-net")]
fn fresh_linux_core(
    data_dir: &std::path::Path,
    network: Arc<TestHostNetwork>,
) -> Arc<HuskerCore<FailingVmm>> {
    fresh_linux_core_with_state(
        data_dir,
        husker_state::StateStore::open_memory().unwrap(),
        network,
    )
}

#[cfg(feature = "linux-net")]
fn fresh_linux_core_with_state(
    data_dir: &std::path::Path,
    state: husker_state::StateStore,
    network: Arc<TestHostNetwork>,
) -> Arc<HuskerCore<FailingVmm>> {
    fresh_linux_core_with_vmm(data_dir, state, network, FailingVmm::new(&[]))
}

#[cfg(feature = "linux-net")]
fn fresh_linux_core_with_vmm(
    data_dir: &std::path::Path,
    state: husker_state::StateStore,
    network: Arc<TestHostNetwork>,
    vmm: FailingVmm,
) -> Arc<HuskerCore<FailingVmm>> {
    let storage = husker_storage::StorageConfig {
        data_dir: data_dir.to_path_buf(),
        state_dir: data_dir.to_path_buf(),
    };
    Arc::new(
        HuskerCore::new(
            vmm,
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            storage,
            "husker0".into(),
            vec![],
            data_dir.join("run"),
        )
        .with_host_network(network),
    )
}

/// A kernel and rootfs that pass validation on every backend: the ext4
/// superblock magic for the rootfs, and both the ELF header (Linux) and the
/// ARM64 Image magic (Apple VZ) in the kernel.
fn boot_fixture(data_dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let rootfs = data_dir.join("rootfs.ext4");
    let mut rootfs_bytes = vec![0u8; 1024 * 1024];
    rootfs_bytes[1080] = 0x53;
    rootfs_bytes[1081] = 0xef;
    std::fs::write(&rootfs, rootfs_bytes).unwrap();

    let kernel = data_dir.join("vmlinux");
    let mut kernel_bytes = vec![0u8; 128];
    kernel_bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    kernel_bytes[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    std::fs::write(&kernel, kernel_bytes).unwrap();
    (kernel, rootfs)
}

fn create_request(
    name: &str,
    kernel: &std::path::Path,
    rootfs: &std::path::Path,
) -> husker_core::CreateVmRequest {
    husker_core::CreateVmRequest {
        name: name.into(),
        kernel_path: Some(kernel.to_path_buf()),
        rootfs_path: Some(rootfs.to_path_buf()),
        vcpu_count: Some(1),
        mem_size_mib: Some(128),
        ..Default::default()
    }
}

/// Wait, bounded, for a condition that a task nobody is awaiting any more
/// brings about on its own.
async fn eventually(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !holds().await {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// The files in `dir`, none if it does not exist.
#[cfg(feature = "linux-net")]
fn files_in(dir: &std::path::Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .map(|entry| entry.unwrap().path())
        .collect()
}

/// Holds every gated creation at the step that owns the gate until a test releases it,
/// and records that a creation got there.
#[derive(Default)]
struct CreateGate {
    release: tokio::sync::Notify,
    reached: std::sync::atomic::AtomicBool,
}

impl CreateGate {
    async fn hold(&self) {
        self.reached
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.release.notified().await;
    }

    /// Let one held (or the next) creation past the gate.
    fn release(&self) {
        self.release.notify_one();
    }

    fn reached(&self) -> bool {
        self.reached.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Start a creation, stop waiting for it the way an HTTP handler is dropped
/// when its client disconnects, and return once the detached creation is held
/// at the VMM step by `gate`. The caller's patience is a fixed 100 ms, but the
/// creation is slower to reach the VMM on a loaded host, so the helper waits
/// for the gate instead of assuming the earlier steps are done.
async fn abandon_create(
    core: &Arc<HuskerCore<FailingVmm>>,
    request: husker_core::CreateVmRequest,
    gate: &CreateGate,
) {
    let abandoned = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        core.create_vm(request),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the gate must hold the creation open past the caller's patience"
    );
    eventually("the abandoned creation to reach the VMM step", async || {
        gate.reached()
    })
    .await;
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn create_uses_complete_disk_preparation_boundary() {
    use std::sync::atomic::Ordering;

    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let storage = Arc::new(PreparingStorage::default());
    let core = Arc::new(
        HuskerCore::new(
            FailingVmm::new(&[]),
            husker_state::StateStore::open_memory().unwrap(),
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: tmp.path().to_path_buf(),
                state_dir: tmp.path().to_path_buf(),
            },
            "husker0".into(),
            vec![],
            tmp.path().join("run"),
        )
        .with_host_network(network)
        .with_storage_driver(storage.clone()),
    );

    core.create_vm(create_request("prepared", &kernel, &rootfs))
        .await
        .unwrap();

    assert_eq!(storage.prepare_calls.load(Ordering::SeqCst), 1);
    assert_eq!(storage.clone_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read(tmp.path().join("vms/prepared/rootfs.ext4")).unwrap(),
        b"prepared-disk"
    );
}

/// A core whose creations stop at `gate` while their disk is prepared.
#[cfg(feature = "linux-net")]
fn core_preparing_behind(
    data_dir: &std::path::Path,
    gate: &Arc<CreateGate>,
    vmm: FailingVmm,
) -> Arc<HuskerCore<FailingVmm>> {
    Arc::new(
        HuskerCore::new(
            vmm,
            husker_state::StateStore::open_memory().unwrap(),
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: data_dir.to_path_buf(),
                state_dir: data_dir.to_path_buf(),
            },
            "husker0".into(),
            vec![],
            data_dir.join("run"),
        )
        .with_host_network(Arc::new(TestHostNetwork::default()))
        .with_storage_driver(Arc::new(PreparingStorage {
            gate: Some(Arc::clone(gate)),
            ..Default::default()
        })),
    )
}

/// The creation has destroyed the stopped VM it replaces by the time its disk
/// is prepared, so refusing it then would leave neither.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_replacement_in_progress_survives_the_start_of_a_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let gate = Arc::new(CreateGate::default());
    let core = core_preparing_behind(tmp.path(), &gate, FailingVmm::new(&[]));
    gate.release();
    let first = core
        .create_vm(create_request("a", &kernel, &rootfs))
        .await
        .unwrap();
    core.stop_vm("a").await.unwrap();
    gate.reached
        .store(false, std::sync::atomic::Ordering::SeqCst);

    abandon_create(&core, create_request("a", &kernel, &rootfs), &gate).await;
    assert!(core.get_vm("a").is_err(), "the stopped VM is gone by now");
    core.quiesce_shutdown_ingress();
    gate.release();

    eventually("the replacement to be recorded", async || {
        core.get_vm("a").is_ok_and(|vm| vm.id != first.id)
    })
    .await;
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_disk_prepared_after_the_drain_began_boots_no_guest() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let gate = Arc::new(CreateGate::default());
    let boot = Arc::new(CreateGate::default());
    boot.release();
    let vmm = FailingVmm::gated(&[], Arc::clone(&boot));
    let core = core_preparing_behind(tmp.path(), &gate, vmm);
    let create = tokio::spawn({
        let core = Arc::clone(&core);
        let request = create_request("late", &kernel, &rootfs);
        async move { core.create_vm(request).await }
    });
    eventually("the creation to prepare its disk", async || gate.reached()).await;

    core.quiesce_shutdown_ingress();
    let (_, created) = tokio::join!(core.drain_vms(), async {
        gate.release();
        create.await.unwrap()
    });

    let error = created.unwrap_err().to_string();
    assert!(error.contains("daemon is shutting down"), "{error}");
    assert!(!boot.reached(), "the backend was asked to boot the guest");
    assert!(core.list_vms().unwrap().is_empty());
}

/// The backend already has the start when the drain lists the live VMs.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn the_drain_stops_a_guest_that_comes_up_while_it_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let gate = Arc::new(CreateGate::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        husker_state::StateStore::open_memory().unwrap(),
        Arc::new(TestHostNetwork::default()),
        FailingVmm::gated(&[], Arc::clone(&gate)),
    );
    abandon_create(&core, create_request("late", &kernel, &rootfs), &gate).await;

    core.quiesce_shutdown_ingress();
    let (report, ()) = tokio::join!(core.drain_vms(), async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        gate.release();
    });

    assert_eq!((report.stopped, report.unclean), (1, 0));
    assert_eq!(core.get_vm("late").unwrap().state, "stopped");
}

/// Neither the guest that was already up nor the one that comes up late stops,
/// so the drain takes its worst-case time.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_late_guest_does_not_wait_for_the_stop_of_a_stuck_one() {
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let gate = Arc::new(CreateGate::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        husker_state::StateStore::open_memory().unwrap(),
        Arc::new(TestHostNetwork::default()),
        FailingVmm {
            answer_delay: Duration::from_secs(3600),
            ..FailingVmm::gated(&[], Arc::clone(&gate))
        },
    );
    gate.release();
    core.create_vm(create_request("stuck", &kernel, &rootfs))
        .await
        .unwrap();
    gate.reached
        .store(false, std::sync::atomic::Ordering::SeqCst);
    abandon_create(&core, create_request("late", &kernel, &rootfs), &gate).await;

    core.quiesce_shutdown_ingress();
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let (report, ()) = tokio::join!(core.drain_vms(), async {
        tokio::time::sleep(husker_core::LATE_START_GRACE - Duration::from_secs(1)).await;
        gate.release();
    });

    assert_eq!((report.stopped, report.unclean), (2, 2));
    assert!(
        started.elapsed() <= husker_core::LATE_START_GRACE + husker_core::DRAIN_STOP_TIMEOUT,
        "the drain took {:?}",
        started.elapsed()
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn create_applies_and_persists_pinned_egress_before_returning() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    let mut request = create_request("egress-guarded", &kernel, &rootfs);
    request.network = Some("filtered".into());
    request.egress = vec![husker_core::EgressRuleRequest {
        host: "203.0.113.8".into(),
        port: 443,
        protocol: "tcp".into(),
    }];

    let created = core.create_vm(request).await.unwrap();
    let applied = network.egress.lock().await;
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].0, created.tap_device.as_deref().unwrap());
    assert_eq!(applied[0].1.len(), 1);
    assert_eq!(
        applied[0].1[0].destination,
        "203.0.113.8".parse::<std::net::Ipv4Addr>().unwrap()
    );
    assert_eq!(applied[0].1[0].port, 443);
    drop(applied);

    let persisted = core.get_vm("egress-guarded").unwrap();
    let policy = persisted.egress_policy.expect("concrete policy persisted");
    assert!(policy.contains("203.0.113.8"));
    assert!(policy.contains("\"port\":443"));
}

/// Drive a VM created by `core` into the suspended state through a second
/// state-store handle on the same file, with a suspend slot a restore accepts.
/// Models a daemon that suspended the VM and then restarted (or rebooted).
#[cfg(feature = "linux-net")]
fn suspend_committed_vm(data_dir: &std::path::Path, state_path: &std::path::Path, id: Uuid) {
    let state = husker_state::StateStore::open(state_path).unwrap();
    state
        .update_vm_runtime(id, husker_core::VmLifecycleState::Suspended, None)
        .unwrap();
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
        }))
        .unwrap(),
    )
    .unwrap();
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn startup_recreates_the_vanished_tap_of_a_suspended_vm_and_reapplies_its_egress_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    let mut request = create_request("pinned", &kernel, &rootfs);
    request.network = Some("filtered".into());
    request.egress = vec![husker_core::EgressRuleRequest {
        host: "203.0.113.8".into(),
        port: 443,
        protocol: "tcp".into(),
    }];
    let created = core.create_vm(request).await.unwrap();
    let tap = created.tap_device.clone().unwrap();
    drop(core);
    suspend_committed_vm(tmp.path(), &state_path, created.id);

    // A host reboot: every TAP and every nftables rule is gone, the snapshot
    // and the state database survive.
    network.taps.lock().await.clear();
    network.egress.lock().await.clear();
    network.operations.lock().await.clear();

    let restarted = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    assert_eq!(
        restarted.restore_suspended_vm_networks().await.unwrap(),
        husker_core::SuspendedNetworkRestore {
            restored: 1,
            recreated: 1,
            failed: 0,
        }
    );
    assert!(
        network.has_tap(&tap).await,
        "the TAP must exist again under its persisted name"
    );
    let applied = network.egress.lock().await;
    assert_eq!(
        applied.len(),
        1,
        "the persisted policy must be re-applied once"
    );
    assert_eq!(applied[0].0, tap);
    assert_eq!(
        applied[0].1[0].destination,
        "203.0.113.8".parse::<std::net::Ipv4Addr>().unwrap()
    );
    drop(applied);
    assert_eq!(
        *network.operations.lock().await,
        vec![
            format!("egress:{tap}"),
            format!("attach:{tap}"),
            format!("attach:{tap}")
        ],
        "the policy goes on before the first attach attempt; the vanished TAP is attached again after recreation"
    );

    // A plain daemon restart (TAP preserved, bridge recreated) is the common
    // case and must not recreate anything.
    assert_eq!(
        restarted.restore_suspended_vm_networks().await.unwrap(),
        husker_core::SuspendedNetworkRestore {
            restored: 1,
            recreated: 0,
            failed: 0,
        }
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn startup_keeps_restoring_other_suspended_vms_when_one_network_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    let first = core
        .create_vm(create_request("first", &kernel, &rootfs))
        .await
        .unwrap();
    let second = core
        .create_vm(create_request("second", &kernel, &rootfs))
        .await
        .unwrap();
    drop(core);
    suspend_committed_vm(tmp.path(), &state_path, first.id);
    suspend_committed_vm(tmp.path(), &state_path, second.id);

    let restarted = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    network.fail_next_attach();
    assert_eq!(
        restarted.restore_suspended_vm_networks().await.unwrap(),
        husker_core::SuspendedNetworkRestore {
            restored: 1,
            recreated: 0,
            failed: 1,
        },
        "one VM's attach failure must neither abort the pass nor hide the other VM's restore"
    );
    let operations = network.operations.lock().await;
    assert!(
        operations.contains(&format!("attach:{}", first.tap_device.as_deref().unwrap()))
            && operations.contains(&format!("attach:{}", second.tap_device.as_deref().unwrap())),
        "both VMs must be attempted: {operations:?}"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn resume_restores_the_network_itself_and_refuses_to_run_the_guest_unfiltered() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    let mut request = create_request("pinned", &kernel, &rootfs);
    request.network = Some("filtered".into());
    request.egress = vec![husker_core::EgressRuleRequest {
        host: "203.0.113.8".into(),
        port: 443,
        protocol: "tcp".into(),
    }];
    let created = core.create_vm(request).await.unwrap();
    let tap = created.tap_device.clone().unwrap();
    drop(core);
    suspend_committed_vm(tmp.path(), &state_path, created.id);

    // The host rebooted and the startup restore could not recreate the TAP
    // (its attach failed), so the daemon came up with this VM unrestored.
    network.taps.lock().await.clear();
    network.egress.lock().await.clear();
    let restarted = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    network.fail_next_attach();
    assert_eq!(
        restarted.restore_suspended_vm_networks().await.unwrap(),
        husker_core::SuspendedNetworkRestore {
            restored: 0,
            recreated: 0,
            failed: 1,
        }
    );
    assert!(
        !network.has_tap(&tap).await,
        "a recreated TAP whose attach failed must not be left behind"
    );

    // Fail-closed: a resume whose egress policy cannot be installed must not
    // start the guest, and the TAP must stay unattached. The startup pass
    // installed the policy before its attach failed; forget it so the resume
    // has to install its own.
    network.operations.lock().await.clear();
    network.egress.lock().await.clear();
    network.fail_next_egress();
    let error = restarted.resume_vm("pinned").await.unwrap_err();
    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert_eq!(
        restarted.get_vm("pinned").unwrap().state,
        husker_core::VmLifecycleState::Suspended
    );
    assert_eq!(
        *network.operations.lock().await,
        vec![format!("egress:{tap}")],
        "no attach may follow a failed policy install"
    );
    assert!(network.egress.lock().await.is_empty());

    // Once the host cooperates, the same resume restores the network (policy
    // first, then the recreated TAP) before the guest runs.
    network.operations.lock().await.clear();
    assert!(restarted.resume_vm("pinned").await.unwrap());
    assert_eq!(
        restarted.get_vm("pinned").unwrap().state,
        husker_core::VmLifecycleState::Running
    );
    assert!(network.has_tap(&tap).await);
    assert_eq!(network.egress.lock().await.len(), 1);
    assert_eq!(
        *network.operations.lock().await,
        vec![
            format!("egress:{tap}"),
            format!("attach:{tap}"),
            format!("attach:{tap}")
        ]
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn egress_policy_failure_rolls_back_before_vm_boot_or_persistence() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_egress();
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    let mut request = create_request("egress-fails", &kernel, &rootfs);
    request.network = Some("filtered".into());
    request.egress = vec![husker_core::EgressRuleRequest {
        host: "203.0.113.8".into(),
        port: 443,
        protocol: "tcp".into(),
    }];

    let error = core.create_vm(request).await.unwrap_err();

    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert!(core.list_vms().unwrap().is_empty());
    assert!(!network.has_tap("husker3").await);
    assert!(network.egress.lock().await.is_empty());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_clones_during_tap_setup_and_rolls_back_both_on_tap_failure() {
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    state.insert_vm(&source).unwrap();
    let gate = Arc::new(CreateGate::default());
    let network = Arc::new(TestHostNetwork {
        tap_gate: Some(gate.clone()),
        ..Default::default()
    });
    network.fail_next_create_tap();
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
    let source = tmp.path().join("vms/source/rootfs.ext4");
    let child = tmp.path().join("vms/clone/rootfs.ext4");
    std::fs::create_dir_all(source.parent().unwrap()).unwrap();
    std::fs::write(&source, b"source disk").unwrap();
    let task = tokio::spawn(async move { core.fork_vm("source", "clone").await });
    let overlap = tokio::time::timeout(Duration::from_secs(3), async {
        while !gate.reached() || std::fs::read(&child).ok().as_deref() != Some(b"source disk") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    gate.release();
    assert!(matches!(task.await.unwrap(), Err(CoreError::Network(_))));
    assert!(network.taps.lock().await.is_empty());
    assert!(!child.parent().unwrap().exists());
    assert_eq!(std::fs::read(source).unwrap(), b"source disk");
    overlap.expect("fork disk must be ready while TAP creation is pending");
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_inherits_deny_all_and_installs_firewall_before_network_attachment() {
    for (policy, fail) in [
        ("[]", false),
        (
            r#"[{"destination":"203.0.113.8","protocol":"tcp","port":443}]"#,
            false,
        ),
        ("[]", true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let mut source = core_with_vm("source", "suspended", &[])
            .get_vm("source")
            .unwrap();
        source.egress_policy = Some(policy.into());
        state.insert_vm(&source).unwrap();
        let network = Arc::new(TestHostNetwork::default());
        if fail {
            network.fail_next_egress();
        }
        let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
        std::fs::create_dir_all(tmp.path().join("vms/source")).unwrap();
        std::fs::write(tmp.path().join("vms/source/rootfs.ext4"), b"source disk").unwrap();
        let result = core.fork_vm("source", "clone").await;
        let operations = network.operations.lock().await;
        assert!(operations.first().unwrap().starts_with("egress:"));
        if fail {
            assert!(result.is_err());
            assert_eq!(
                operations.len(),
                1,
                "failed firewall must never attach the TAP"
            );
            assert!(network.taps.lock().await.is_empty());
            assert!(core.get_vm("clone").is_err());
            assert!(!tmp.path().join("vms/clone").exists());
        } else {
            assert_eq!(result.unwrap().egress_policy.as_deref(), Some(policy));
            assert!(operations[1].starts_with("attach:"));
        }
        assert_eq!(
            core.get_vm("source").unwrap().state,
            husker_state::VmLifecycleState::Suspended
        );
        assert_eq!(
            std::fs::read(tmp.path().join("vms/source/rootfs.ext4")).unwrap(),
            b"source disk"
        );
    }
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_fails_fast_when_the_guest_agent_cannot_reconfigure_its_network() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    state.insert_vm(&source).unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        network.clone(),
        FailingVmm::new(&["agent_reconfigure_network"]),
    );
    std::fs::create_dir_all(tmp.path().join("vms/source")).unwrap();
    std::fs::write(tmp.path().join("vms/source/rootfs.ext4"), b"source disk").unwrap();

    let started = std::time::Instant::now();
    let result = core.fork_vm("source", "clone").await;
    let elapsed = started.elapsed();

    match result {
        Err(CoreError::InvalidArgument(message)) => assert!(
            message.contains("fork requires live network reconfiguration"),
            "unexpected refusal: {message}"
        ),
        other => panic!("expected an invalid-argument refusal, got {other:?}"),
    }
    // The agent's refusal is deterministic, so the fork must report it at
    // once instead of retrying it until the 10 s restoration deadline.
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "fork took {elapsed:?} to report an agent that cannot reconfigure"
    );
    assert!(network.taps.lock().await.is_empty());
    assert!(core.get_vm("clone").is_err());
    assert!(!tmp.path().join("vms/clone").exists());
    assert_eq!(
        core.get_vm("source").unwrap().state,
        husker_state::VmLifecycleState::Suspended
    );
}

#[cfg(feature = "linux-net")]
fn suspended_source_core(
    tmp: &std::path::Path,
    fail_ops: &[&'static str],
) -> (Arc<HuskerCore<FailingVmm>>, Arc<TestHostNetwork>) {
    let state = husker_state::StateStore::open_memory().unwrap();
    let source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    state.insert_vm(&source).unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_vmm(tmp, state, network.clone(), FailingVmm::new(fail_ops));
    std::fs::create_dir_all(tmp.join("vms/source")).unwrap();
    std::fs::write(tmp.join("vms/source/rootfs.ext4"), b"source disk").unwrap();
    (core, network)
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_retries_an_agent_connection_the_restored_guest_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let (core, network) = suspended_source_core(tmp.path(), &["agent_closes_first_connection"]);

    let fork = core.fork_vm("source", "clone").await.unwrap();

    assert_eq!(fork.name, "clone");
    assert_eq!(
        core.get_vm("clone").unwrap().state,
        husker_state::VmLifecycleState::Running
    );
    assert_eq!(network.taps.lock().await.len(), 1);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_whose_guest_ends_after_the_restore_fails_at_once_and_is_rolled_back() {
    let tmp = tempfile::tempdir().unwrap();
    let (core, network) = suspended_source_core(tmp.path(), &["guest_ends_after_restore"]);

    let started = std::time::Instant::now();
    let error = core.fork_vm("source", "clone").await.unwrap_err();

    assert!(error.to_string().contains("stopped right after"), "{error}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "a guest that has ended must not be retried until the deadline"
    );
    assert!(network.taps.lock().await.is_empty());
    assert!(core.get_vm("clone").is_err());
    assert_eq!(
        core.get_vm("source").unwrap().state,
        husker_state::VmLifecycleState::Suspended
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_whose_guest_keeps_closing_the_agent_connection_is_not_blamed_on_an_old_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let (core, network) = suspended_source_core(tmp.path(), &["agent_closes_every_connection"]);

    let error = core.fork_vm("source", "clone").await.unwrap_err();

    let message = error.to_string();
    assert!(
        matches!(
            error,
            CoreError::Agent(husker_core::agent_client::AgentError::NotReady { .. })
        ),
        "got {error:?}"
    );
    assert!(
        message.contains("last attempt:"),
        "the timeout must name the last attempt's failure: {message}"
    );
    assert!(
        !message.contains("does not support"),
        "a closed connection is not evidence of an old agent: {message}"
    );
    assert!(network.taps.lock().await.is_empty());
    assert!(core.get_vm("clone").is_err());
    assert!(!tmp.path().join("vms/clone").exists());
    assert_eq!(
        core.get_vm("source").unwrap().state,
        husker_state::VmLifecycleState::Suspended
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn corrupt_destination_record_cannot_be_mistaken_for_an_unused_fork_name() {
    let tmp = tempfile::tempdir().unwrap();
    let database = tmp.path().join("state.sqlite");
    let state = husker_state::StateStore::open(&database).unwrap();
    let source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    state.insert_vm(&source).unwrap();
    let mut destination = source.clone();
    destination.id = Uuid::new_v4();
    destination.name = "clone".into();
    state.insert_vm(&destination).unwrap();
    let corruptor = rusqlite::Connection::open(&database).unwrap();
    // Simulate damage outside Husker, bypassing its normal database guard.
    corruptor
        .execute_batch("DROP TRIGGER vm_backend_must_be_known_on_update;")
        .unwrap();
    corruptor
        .execute(
            "UPDATE vms SET vmm = 'unknown_backend' WHERE name = 'clone'",
            [],
        )
        .unwrap();
    let directory = tmp.path().join("vms/clone");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("rootfs.ext4"), b"existing VM data").unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
    assert!(matches!(
        core.fork_vm("source", "clone").await,
        Err(CoreError::State(_))
    ));
    assert!(network.taps.lock().await.is_empty());
    assert!(network.operations.lock().await.is_empty());
    assert_eq!(
        std::fs::read(directory.join("rootfs.ext4")).unwrap(),
        b"existing VM data"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn corrupt_fork_policy_is_rejected_before_allocating_resources() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let mut source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    source.egress_policy =
        Some(r#"[{"destination":"203.0.113.8","protocol":"invalid","port":443}]"#.into());
    state.insert_vm(&source).unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
    assert!(core.fork_vm("source", "clone").await.is_err());
    assert!(network.operations.lock().await.is_empty());
    assert!(network.taps.lock().await.is_empty());
    assert!(!tmp.path().join("vms/clone").exists());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn oci_import_persists_only_the_materializer_result() {
    let tmp = tempfile::tempdir().unwrap();
    let materializer = Arc::new(RecordingOciMaterializer::default());
    let core = Arc::new(
        HuskerCore::new(
            FailingVmm::new(&[]),
            husker_state::StateStore::open_memory().unwrap(),
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: tmp.path().to_path_buf(),
                state_dir: tmp.path().to_path_buf(),
            },
            "husker0".into(),
            vec![],
            tmp.path().join("run"),
        )
        .with_embedded_agent(b"embedded-agent")
        .with_oci_materializer(materializer.clone()),
    );

    let image = core
        .import_oci_image("web", "oci://registry.example/acme/web:v1")
        .await
        .unwrap();

    assert_eq!(image.source_path, "oci://registry.example/acme/web:v1");
    assert_eq!(image.size_bytes, 4096);
    assert_eq!(
        image.boot_init.as_deref(),
        Some("/usr/local/bin/husker-agent")
    );
    let persisted = core.get_image("web").unwrap();
    assert_eq!(persisted.id, image.id);
    assert_eq!(persisted.file_path, image.file_path);
    assert_eq!(persisted.size_bytes, image.size_bytes);
    let calls = materializer.calls.lock().await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].reference, "registry.example/acme/web:v1");
    assert_eq!(calls[0].guest_agent, b"embedded-agent");
    assert_eq!(calls[0].destination, PathBuf::from(&image.file_path));
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn oci_catalog_race_removes_the_losing_artifact() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state.db");
    let core_state = husker_state::StateStore::open(&db_path).unwrap();
    let racing_state = husker_state::StateStore::open(&db_path).unwrap();
    let core = Arc::new(
        HuskerCore::new(
            FailingVmm::new(&[]),
            core_state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: tmp.path().to_path_buf(),
                state_dir: tmp.path().to_path_buf(),
            },
            "husker0".into(),
            vec![],
            tmp.path().join("run"),
        )
        .with_embedded_agent(b"embedded-agent")
        .with_oci_materializer(Arc::new(CatalogRacingOciMaterializer {
            state: racing_state,
        })),
    );
    let catalog = tmp.path().join("images/catalog");

    let error = core
        .import_oci_image("race", "example/race:latest")
        .await
        .unwrap_err();

    assert!(matches!(error, CoreError::ImageAlreadyExists(name) if name == "race"));
    assert!(
        files_in(&catalog).is_empty(),
        "the catalog loser must remove the artifact it materialized"
    );
    let winner = core.get_image("race").unwrap();
    assert_eq!(winner.source_path, "winner");
    assert_eq!(winner.file_path, "winner.ext4");
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn attach_failure_rolls_back_tap_and_ip() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());

    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_attach();
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    let request = |name: &str| create_request(name, &kernel, &rootfs);

    let error = core.create_vm(request("attach-fails")).await.unwrap_err();
    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert!(!network.has_tap("husker3").await);
    assert!(core.list_vms().unwrap().is_empty());

    let created = core.create_vm(request("after-rollback")).await.unwrap();
    assert_eq!(created.guest_ip.as_deref(), Some("172.20.0.2"));
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn partial_tap_creation_is_owned_and_rolled_back() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_create_tap();
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));

    let error = core
        .create_vm(create_request("partial-tap", &kernel, &rootfs))
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert!(!network.has_tap("husker3").await);

    let created = core
        .create_vm(create_request("after-partial", &kernel, &rootfs))
        .await
        .unwrap();
    assert_eq!(created.vsock_cid, 3);
    assert_eq!(created.guest_ip.as_deref(), Some("172.20.0.2"));
}

/// A macOS image is a valid request shape everywhere, so the Linux core must
/// refuse it by naming the backend it needs, and must do so before it leases
/// a CID, an IP or a TAP that the next creation would then miss.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn macos_image_is_refused_on_linux_before_any_host_resource_is_allocated() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );

    let error = core
        .create_vm(husker_core::CreateVmRequest {
            name: "mac".into(),
            macos_image: Some("sequoia".into()),
            vcpu_count: Some(1),
            mem_size_mib: Some(128),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            CoreError::InvalidArgument(message)
                if message.contains("macOS guests require the Apple Virtualization.framework backend")
        ),
        "the refusal must name the backend a macOS guest needs, got {error:?}"
    );
    assert!(
        !network.has_tap("husker3").await,
        "a refused request must not create a TAP"
    );
    assert!(core.list_vms().unwrap().is_empty());
    let leases = husker_state::StateStore::open(&state_path)
        .unwrap()
        .list_host_resource_leases()
        .unwrap();
    assert!(
        leases.is_empty(),
        "a refused request must leave no lease behind: {leases:?}"
    );

    let created = core
        .create_vm(create_request("after-refusal", &kernel, &rootfs))
        .await
        .unwrap();
    assert_eq!(created.vsock_cid, 3, "the refusal must not consume a CID");
    assert_eq!(
        created.guest_ip.as_deref(),
        Some("172.20.0.2"),
        "the refusal must not consume an IP"
    );
}

/// The backend's runtime verdict on suspend arrives after the VM exists, so
/// the refusal must unwind everything the create had prepared: the TAP, the
/// IP and CID leases, the VM directory.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn late_idle_refusal_unwinds_tap_ip_lease_and_vm_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
        FailingVmm::refusing_suspend("framework cannot save this configuration"),
    );

    let error = core
        .create_vm(husker_core::CreateVmRequest {
            idle: Some(true),
            ..create_request("late-refusal", &kernel, &rootfs)
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            CoreError::InvalidArgument(message)
                if message.contains("framework cannot save this configuration")
        ),
        "got {error:?}"
    );
    assert!(
        !network.has_tap("husker3").await,
        "the refusal must remove the TAP"
    );
    assert!(core.list_vms().unwrap().is_empty());
    let leases = husker_state::StateStore::open(&state_path)
        .unwrap()
        .list_host_resource_leases()
        .unwrap();
    assert!(leases.is_empty(), "no lease may survive: {leases:?}");
    assert!(
        !tmp.path().join("vms").join("late-refusal").exists(),
        "the VM directory must be removed"
    );

    let created = core
        .create_vm(create_request("after-refusal", &kernel, &rootfs))
        .await
        .unwrap();
    assert_eq!(created.vsock_cid, 3, "the refusal must free the CID");
    assert_eq!(
        created.guest_ip.as_deref(),
        Some("172.20.0.2"),
        "the refusal must free the IP"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn restart_recovers_host_resources_that_rollback_could_not_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_attach();
    network.fail_next_delete_tap();

    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    let error = core
        .create_vm(create_request("interrupted", &kernel, &rootfs))
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Io(_)), "got {error:?}");
    assert!(error.to_string().contains("rollback remains pending"));
    assert!(error.to_string().contains("injected attach failure"));
    assert!(error.to_string().contains("injected TAP cleanup failure"));
    assert!(network.has_tap("husker3").await);
    drop(core);

    let restarted = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    assert_eq!(
        restarted.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 1,
            failed: 0,
        }
    );
    assert!(!network.has_tap("husker3").await);

    let created = restarted
        .create_vm(create_request("after-recovery", &kernel, &rootfs))
        .await
        .unwrap();
    assert_eq!(created.vsock_cid, 3);
    assert_eq!(created.guest_ip.as_deref(), Some("172.20.0.2"));
}

/// A lease names its VM directory and TAP by VM name. Creation refuses a
/// taken name before leasing and commit replaces the lease with the record
/// atomically, so a lease and a committed record never share a name; if they
/// ever did, reclaiming the lease would delete the committed VM's disk and
/// network. The conflict is constructed directly in the state store, which
/// is the only way to reach it.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn recovery_never_reclaims_the_resources_of_a_committed_vm() {
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("state.db");
    let state = husker_state::StateStore::open(&state_path).unwrap();
    let lease = state.begin_host_resource_lease("committed").unwrap();
    state
        .set_host_resource_lease_network(lease.id, Some("husker3"), Some("172.20.0.2"))
        .unwrap();
    let now = jiff::Timestamp::now();
    state
        .insert_vm(&husker_state::VmRecord {
            id: Uuid::new_v4(),
            name: "committed".into(),
            state: husker_state::VmLifecycleState::Running,
            pid: Some(9999),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: lease.vsock_cid,
            tap_device: Some("husker3".into()),
            host_ip: Some("172.20.0.1".into()),
            guest_ip: Some("172.20.0.2".into()),
            kernel_path: tmp.path().join("vmlinux").to_string_lossy().into_owned(),
            rootfs_path: tmp
                .path()
                .join("vms/committed/rootfs.ext4")
                .to_string_lossy()
                .into_owned(),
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
        })
        .unwrap();
    drop(state);

    let vm_dir = tmp.path().join("vms").join("committed");
    std::fs::create_dir_all(&vm_dir).unwrap();
    let disk = vm_dir.join("rootfs.ext4");
    std::fs::write(&disk, b"the committed VM's disk").unwrap();
    let network = Arc::new(TestHostNetwork::default());
    network.taps.lock().await.insert("husker3".into());

    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    let recovery = core.recover_host_resource_leases().await.unwrap();
    assert!(
        disk.exists(),
        "the committed VM's disk must survive recovery"
    );
    assert!(
        network.has_tap("husker3").await,
        "the committed VM's TAP must survive recovery"
    );
    assert_eq!(
        recovery,
        husker_core::HostResourceRecovery {
            recovered: 0,
            failed: 1,
        },
        "a lease that names a committed VM is kept, never reclaimed"
    );
    assert_eq!(core.get_vm("committed").unwrap().name, "committed");
    let leases = husker_state::StateStore::open(&state_path)
        .unwrap()
        .list_host_resource_leases()
        .unwrap();
    assert_eq!(
        leases.len(),
        1,
        "the conflicting lease is kept for an operator"
    );
    assert_eq!(leases[0].id, lease.id);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn recovery_attempts_all_cleanup_and_retains_the_lease_on_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("state.db");
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_attach();
    network.fail_next_delete_tap();

    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    core.create_vm(create_request("retry-recovery", &kernel, &rootfs))
        .await
        .unwrap_err();
    assert!(network.has_tap("husker3").await);
    drop(core);

    let restarted = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::clone(&network),
    );
    network.fail_next_remove_forward();
    assert_eq!(
        restarted.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 0,
            failed: 1,
        },
        "a lease whose cleanup fails is kept, and the failure does not abort startup"
    );
    assert!(
        !network.has_tap("husker3").await,
        "TAP cleanup must still run after nftables cleanup fails"
    );

    assert_eq!(
        restarted.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 1,
            failed: 0,
        }
    );
    let created = restarted
        .create_vm(create_request("after-retry", &kernel, &rootfs))
        .await
        .unwrap();
    assert_eq!(created.vsock_cid, 3);
    assert_eq!(created.guest_ip.as_deref(), Some("172.20.0.2"));
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn restart_preserves_factory_creation_lease_until_positive_allocation_abort() {
    use husker_state::jobs::{CollectionState, JobState};
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("factory-state.db");
    let store = husker_state::StateStore::open(&state_path).unwrap();
    let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10);
    let job = store
        .accept_job(
            "uncertain-creation",
            "{\"version\":1}",
            deadline,
            deadline + jiff::SignedDuration::from_hours(24),
        )
        .unwrap()
        .0;
    let claimed = store.claim_job_vm(job.id).unwrap();
    let name = claimed.vm_name.unwrap();
    let vm_id = Uuid::new_v4();
    store.bind_job_vm(job.id, vm_id, &name).unwrap();
    store
        .finish_job(
            job.id,
            JobState::InfrastructureFailed,
            CollectionState::Failed,
            "{\"version\":1}",
        )
        .unwrap();
    let lease = store
        .begin_host_resource_lease_for_vm(&name, vm_id)
        .unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), store, network);
    let directory = tmp.path().join("vms").join(&name);
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("rootfs.ext4"), b"uncertain owned disk").unwrap();

    assert_eq!(
        core.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 0,
            failed: 1
        }
    );
    let inspected = husker_state::StateStore::open(&state_path).unwrap();
    assert_eq!(
        inspected.list_host_resource_leases().unwrap()[0].id,
        lease.id
    );
    assert_eq!(
        std::fs::read(directory.join("rootfs.ext4")).unwrap(),
        b"uncertain owned disk"
    );
    assert_ne!(inspected.allocate_cid().unwrap(), lease.vsock_cid);

    // This fixture never entered a VMM. A positive pre-entry abort is the
    // authority to reclaim its host-only allocation, not the missing VM row.
    inspected
        .record_job_leased_prebackend_abort(job.id, vm_id, lease.id)
        .unwrap();
    assert_eq!(
        core.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 1,
            failed: 0
        }
    );
    assert!(!directory.exists());
    assert!(inspected.list_host_resource_leases().unwrap().is_empty());
    assert_eq!(inspected.allocate_cid().unwrap(), lease.vsock_cid);
    assert!(
        inspected.get_job(job.id).unwrap().cleanup_pending,
        "host lease recovery does not confirm all job cleanup"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn creation_lease_recovery_preserves_a_vm_record_and_its_disk_with_the_same_name() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let state_path = tmp.path().join("replacement-state.db");
    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open(&state_path).unwrap(),
        Arc::new(TestHostNetwork::default()),
    );
    let record = core
        .create_vm(create_request("replacement-owner", &kernel, &rootfs))
        .await
        .unwrap();
    let inspected = husker_state::StateStore::open(&state_path).unwrap();
    let lease = inspected.begin_host_resource_lease(&record.name).unwrap();
    let disk = tmp.path().join("vms/replacement-owner/rootfs.ext4");
    let before = std::fs::read(&disk).unwrap();
    assert_eq!(
        core.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 0,
            failed: 1
        }
    );
    assert_eq!(core.get_vm(&record.name).unwrap().id, record.id);
    assert_eq!(std::fs::read(&disk).unwrap(), before);
    assert_eq!(
        inspected.list_host_resource_leases().unwrap()[0].id,
        lease.id
    );
    assert_ne!(inspected.allocate_cid().unwrap(), lease.vsock_cid);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn restart_preserves_entered_generic_lease_until_durable_destruction() {
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("entered-state.db");
    let store = husker_state::StateStore::open(&state_path).unwrap();
    let lease = store.begin_host_resource_lease("entered-generic").unwrap();
    let vm_id = Uuid::new_v4();
    store
        .enter_host_resource_lease_backend(lease.id, vm_id)
        .unwrap();
    let core = fresh_linux_core_with_state(tmp.path(), store, Arc::new(TestHostNetwork::default()));
    let directory = tmp.path().join("vms/entered-generic");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("rootfs.ext4"), b"keep until proof").unwrap();
    assert_eq!(
        core.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 0,
            failed: 1
        }
    );
    assert_eq!(
        std::fs::read(directory.join("rootfs.ext4")).unwrap(),
        b"keep until proof"
    );
    let inspected = husker_state::StateStore::open(&state_path).unwrap();
    assert!(inspected.release_host_resource_lease(lease.id).is_err());
    assert_ne!(inspected.allocate_cid().unwrap(), lease.vsock_cid);
    // A receipt, rather than absence of the VM row, authorizes cleanup.
    inspected
        .record_host_resource_lease_destruction(lease.id, vm_id)
        .unwrap();
    assert_eq!(
        core.recover_host_resource_leases().await.unwrap(),
        husker_core::HostResourceRecovery {
            recovered: 1,
            failed: 0
        }
    );
    assert!(!directory.exists());
    assert_eq!(inspected.allocate_cid().unwrap(), lease.vsock_cid);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn incomplete_rollback_does_not_reuse_live_host_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_attach();
    network.fail_next_delete_tap();
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));

    core.create_vm(create_request("leaked", &kernel, &rootfs))
        .await
        .unwrap_err();
    let created = core
        .create_vm(create_request("while-leased", &kernel, &rootfs))
        .await
        .unwrap();

    assert_eq!(created.vsock_cid, 4);
    assert_eq!(created.guest_ip.as_deref(), Some("172.20.0.3"));
    assert!(network.has_tap("husker3").await);
    assert!(network.has_tap("husker4").await);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn create_finishes_after_its_caller_stops_waiting() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let gate = Arc::new(CreateGate::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        husker_state::StateStore::open_memory().unwrap(),
        Arc::clone(&network),
        FailingVmm::gated(&[], Arc::clone(&gate)),
    );
    let request = create_request("abandoned", &kernel, &rootfs);

    abandon_create(&core, request.clone(), &gate).await;
    assert!(
        network.has_tap("husker3").await,
        "the host resources were already allocated when the caller left"
    );
    assert!(core.get_vm("abandoned").is_err());

    gate.release();
    eventually("the abandoned creation to commit its VM", async || {
        core.get_vm("abandoned")
            .is_ok_and(|vm| vm.state == "running")
    })
    .await;
    assert!(network.has_tap("husker3").await);

    let retry = core.create_vm(request).await.unwrap_err();
    assert!(
        matches!(retry, CoreError::VmAlreadyExists(_)),
        "the name belongs to the committed VM, got {retry:?}"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn an_abandoned_create_still_rolls_back_when_it_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let gate = Arc::new(CreateGate::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        husker_state::StateStore::open_memory().unwrap(),
        Arc::clone(&network),
        FailingVmm::gated(&["create"], Arc::clone(&gate)),
    );
    let request = create_request("abandoned", &kernel, &rootfs);

    abandon_create(&core, request.clone(), &gate).await;
    assert!(network.has_tap("husker3").await);

    gate.release();
    eventually("the rollback to remove the TAP device", async || {
        !network.has_tap("husker3").await
    })
    .await;
    assert!(
        !tmp.path().join("vms/abandoned").exists(),
        "the rollback removes the VM directory"
    );
    assert!(core.get_vm("abandoned").is_err());

    // The rollback released the lease: the retry gets as far as the VMM step
    // (where the same failure is injected) instead of being refused for a
    // name whose host resources are still held.
    gate.release();
    let retry = core.create_vm(request).await.unwrap_err();
    assert!(
        matches!(retry, CoreError::Vmm(VmmError::ApiError(_))),
        "got {retry:?}"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn nft_failure_does_not_persist_a_port_forward() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());

    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    core.create_vm(create_request("forward-owner", &kernel, &rootfs))
        .await
        .unwrap();

    network.fail_next_forward();
    let error = core
        .add_port_forward("forward-owner", 18080, 80, None)
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert!(core.list_port_forwards("forward-owner").unwrap().is_empty());
    assert!(network.forwards.lock().await.is_empty());
}

/// A stopped VM keeps its address for a while, but no guest answers there.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_stopped_vm_takes_no_port_forward() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    core.create_vm(create_request("ended", &kernel, &rootfs))
        .await
        .unwrap();
    core.stop_vm("ended").await.unwrap();

    let error = core
        .add_port_forward("ended", 18080, 80, None)
        .await
        .unwrap_err();

    assert!(matches!(error, CoreError::InvalidState { .. }), "{error:?}");
    assert!(core.list_port_forwards("ended").unwrap().is_empty());
    assert!(network.forwards.lock().await.is_empty());
}

/// Until its pool exists, a template is a VM like any other. A forward queued
/// behind its creation must not end up on the template.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_forward_queued_behind_a_pool_creation_does_not_stay_on_the_template() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    network
        .attach_delay_ms
        .store(300, std::sync::atomic::Ordering::SeqCst);
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    let creating = tokio::spawn({
        let core = Arc::clone(&core);
        async move {
            core.create_pool(husker_core::CreatePoolRequest {
                readiness: None,
                name: "pool".into(),
                rootfs_path: Some(rootfs),
                kernel_path: Some(kernel),
                initrd_path: None,
                vcpu_count: Some(1),
                mem_size_mib: Some(128),
            })
            .await
        }
    });
    eventually("the template's creation to be under way", async || {
        !network.taps.lock().await.is_empty()
    })
    .await;

    core.add_port_forward("pool", 18080, 80, None)
        .await
        .expect("the VM is not a template yet");
    let error = creating.await.unwrap().unwrap_err();

    assert!(
        matches!(&error, CoreError::InvalidState { actual, .. } if actual.contains("port forward")),
        "{error:?}"
    );
    assert!(matches!(core.get_vm("pool"), Err(CoreError::VmNotFound(_))));
    assert!(core.list_pools().unwrap().is_empty());
    assert!(network.forwards.lock().await.is_empty());
}

/// A pool whose template never becomes ready removes that template. The error
/// keeps the console it showed and does not point at the log that went with it.
#[cfg(feature = "linux-net")]
#[tokio::test(start_paused = true)]
async fn a_failed_pool_creation_does_not_point_at_the_template_it_removed() {
    for (console, evidence) in [
        ("guest panicked\n", "guest panicked"),
        ("", "the guest serial console had no output"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (kernel, rootfs) = boot_fixture(tmp.path());
        let core = fresh_linux_core(tmp.path(), Arc::new(TestHostNetwork::default()));
        let creating = tokio::spawn({
            let core = Arc::clone(&core);
            async move {
                core.create_pool(husker_core::CreatePoolRequest {
                    readiness: None,
                    name: "pool".into(),
                    rootfs_path: Some(rootfs),
                    kernel_path: Some(kernel),
                    initrd_path: None,
                    vcpu_count: Some(1),
                    mem_size_mib: Some(128),
                })
                .await
            }
        });
        eventually("the template to run", async || {
            core.get_vm("pool")
                .is_ok_and(|vm| vm.state == husker_state::VmLifecycleState::Running)
        })
        .await;
        let log = core.serial_log_path("pool").unwrap();
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(log, console).unwrap();

        let error = creating.await.unwrap().unwrap_err();

        assert!(
            matches!(
                &error,
                CoreError::Agent(husker_core::AgentError::NotReady { .. })
            ),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains(evidence), "{message}");
        assert!(!message.contains("husker logs"), "{message}");
        assert!(
            message.contains("start a VM from the same rootfs with `husker run`"),
            "{message}"
        );
        assert!(matches!(core.get_vm("pool"), Err(CoreError::VmNotFound(_))));
    }
}

/// A host port serves one forward. Asking for it again must not disturb the
/// rule of the forward that has it.
#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_conflicting_forward_leaves_the_rule_of_the_existing_one() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    for name in ["owner", "other"] {
        core.create_vm(create_request(name, &kernel, &rootfs))
            .await
            .unwrap();
    }
    core.add_port_forward("owner", 18080, 80, None)
        .await
        .unwrap();
    let installed = network.forwards.lock().await.clone();
    assert_eq!(installed.len(), 1);

    for (name, guest_port) in [("owner", 81), ("other", 80)] {
        let error = core
            .add_port_forward(name, 18080, guest_port, None)
            .await
            .unwrap_err();
        assert!(
            matches!(error, CoreError::PortForwardConflict(18080)),
            "{name}: {error:?}"
        );
    }

    assert_eq!(*network.forwards.lock().await, installed);
    let kept = core.list_port_forwards("owner").unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].guest_port, 80);
    assert!(core.list_port_forwards("other").unwrap().is_empty());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn nft_cleanup_failure_retains_the_port_forward_record() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    core.create_vm(create_request("forward-owner", &kernel, &rootfs))
        .await
        .unwrap();
    core.add_port_forward("forward-owner", 18080, 80, None)
        .await
        .unwrap();

    network.fail_next_remove_forward();
    let error = core
        .remove_port_forward("forward-owner", 18080)
        .await
        .unwrap_err();

    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert_eq!(core.list_port_forwards("forward-owner").unwrap().len(), 1);
    assert_eq!(network.forwards.lock().await.len(), 1);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn destroy_cleanup_failure_retains_resource_ownership_for_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    let created = core
        .create_vm(create_request("cleanup-retry", &kernel, &rootfs))
        .await
        .unwrap();

    network.fail_next_delete_tap();
    let error = core.destroy_vm("cleanup-retry").await.unwrap_err();
    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    let retained = core.get_vm("cleanup-retry").unwrap();
    assert_eq!(retained.state, "stopped");
    assert_eq!(retained.vsock_cid, created.vsock_cid);
    assert_eq!(retained.tap_device, created.tap_device);
    assert_eq!(retained.guest_ip, created.guest_ip);

    core.destroy_vm("cleanup-retry").await.unwrap();
    assert!(matches!(
        core.get_vm("cleanup-retry"),
        Err(CoreError::VmNotFound(_))
    ));
    let replacement = core
        .create_vm(create_request("after-destroy", &kernel, &rootfs))
        .await
        .unwrap();
    assert_eq!(replacement.vsock_cid, created.vsock_cid);
    assert_eq!(replacement.guest_ip, created.guest_ip);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn reclaim_cleanup_failure_keeps_the_vm_resource_fields_for_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core(tmp.path(), Arc::clone(&network));
    let created = core
        .create_vm(create_request("reclaim-retry", &kernel, &rootfs))
        .await
        .unwrap();
    core.stop_vm("reclaim-retry").await.unwrap();

    network.fail_next_delete_tap();
    assert_eq!(core.reclaim_abandoned_vms(0).await, 0);
    let retained = core.get_vm("reclaim-retry").unwrap();
    assert_eq!(retained.tap_device, created.tap_device);
    assert_eq!(retained.guest_ip, created.guest_ip);

    assert_eq!(core.reclaim_abandoned_vms(0).await, 1);
    let reclaimed = core.get_vm("reclaim-retry").unwrap();
    assert_eq!(reclaimed.tap_device, None);
    assert_eq!(reclaimed.guest_ip, None);
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn create_failure_with_unconfirmed_backend_cleanup_preserves_everything() {
    // The backend cannot prove the failed attempt holds nothing: its abort
    // fails, so the attempt may still own the disk. Rollback must keep the
    // disk and the creation lease and report the cleanup as pending.
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let request = create_request("doomed", &kernel, &rootfs);

    let core = fresh_core(tmp.path(), &["create", "destroy"]);
    let err = core.create_vm(request.clone()).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Io(_)),
        "expected an unresolved rollback, got {err:?}"
    );
    let message = err.to_string();
    assert!(message.contains("injected create failure"), "{message}");
    assert!(message.contains("rollback remains pending"), "{message}");
    assert!(message.contains("injected destroy failure"), "{message}");
    assert!(tmp.path().join("vms/doomed/rootfs.ext4").is_file());
    assert!(
        core.list_vms().unwrap().is_empty(),
        "the backend never returned a VM to commit"
    );
    assert!(
        core.get_vm("doomed").is_err(),
        "a VM row must not be invented to hide the uncertain outcome"
    );

    // The lease still holds the name, so a retry is refused before it can
    // reach the VMM and reuse the preserved disk.
    let retry = core.create_vm(request).await.unwrap_err();
    assert!(
        matches!(
            retry,
            CoreError::State(husker_state::StateError::HostResourcesLeased(ref name)) if name == "doomed"
        ),
        "the retry must be refused by the unresolved lease, got {retry:?}"
    );
    assert!(tmp.path().join("vms/doomed/rootfs.ext4").is_file());
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn create_finishes_after_its_caller_stops_waiting() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let gate = Arc::new(CreateGate::default());
    let core = fresh_core_with_vmm(tmp.path(), FailingVmm::gated(&[], Arc::clone(&gate)));
    let request = create_request("abandoned", &kernel, &rootfs);

    abandon_create(&core, request.clone(), &gate).await;
    assert!(
        tmp.path().join("vms/abandoned").is_dir(),
        "the VM directory was already prepared when the caller left"
    );
    assert!(core.get_vm("abandoned").is_err());

    gate.release();
    eventually("the abandoned creation to commit its VM", async || {
        core.get_vm("abandoned")
            .is_ok_and(|vm| vm.state == "running")
    })
    .await;

    let retry = core.create_vm(request).await.unwrap_err();
    assert!(
        matches!(retry, CoreError::VmAlreadyExists(_)),
        "the name belongs to the committed VM, got {retry:?}"
    );
}

#[cfg(not(feature = "linux-net"))]
#[tokio::test]
async fn an_abandoned_create_still_rolls_back_when_it_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let gate = Arc::new(CreateGate::default());
    let core = fresh_core_with_vmm(
        tmp.path(),
        FailingVmm::gated(&["create"], Arc::clone(&gate)),
    );
    let request = create_request("abandoned", &kernel, &rootfs);

    abandon_create(&core, request.clone(), &gate).await;
    assert!(tmp.path().join("vms/abandoned").is_dir());

    gate.release();
    eventually("the rollback to remove the VM directory", async || {
        !tmp.path().join("vms/abandoned").exists()
    })
    .await;
    assert!(core.get_vm("abandoned").is_err());
    assert!(core.list_vms().unwrap().is_empty());
}

#[tokio::test]
async fn stop_failure_keeps_vm_running_in_state_store() {
    let core = core_with_vm("vm-stop-fail", "running", &["stop"]);
    let err = core.stop_vm("vm-stop-fail").await.unwrap_err();
    assert!(matches!(err, CoreError::Vmm(VmmError::ApiError(_))));
    assert_eq!(core.get_vm("vm-stop-fail").unwrap().state, "running");
}

#[tokio::test]
async fn pause_failure_keeps_vm_running_in_state_store() {
    let core = core_with_vm("vm-pause-fail", "running", &["pause"]);
    let err = core.pause_vm("vm-pause-fail").await.unwrap_err();
    assert!(matches!(err, CoreError::Vmm(VmmError::ApiError(_))));
    assert_eq!(core.get_vm("vm-pause-fail").unwrap().state, "running");
}

#[tokio::test]
async fn resume_failure_keeps_vm_paused_in_state_store() {
    let core = core_with_vm("vm-resume-fail", "paused", &["resume"]);
    let err = core.resume_vm("vm-resume-fail").await.unwrap_err();
    assert!(matches!(err, CoreError::Vmm(VmmError::ApiError(_))));
    assert_eq!(core.get_vm("vm-resume-fail").unwrap().state, "paused");
}

#[tokio::test]
async fn destroy_failure_keeps_vm_record_present() {
    let core = core_with_vm("vm-destroy-fail", "running", &["destroy"]);
    let err = core.destroy_vm("vm-destroy-fail").await.unwrap_err();
    assert!(matches!(err, CoreError::Vmm(VmmError::ApiError(_))));
    assert_eq!(core.get_vm("vm-destroy-fail").unwrap().state, "running");
}

#[cfg(feature = "linux-net")]
fn suspended_fork_source(
    data_dir: &std::path::Path,
    state: &husker_state::StateStore,
) -> husker_state::VmRecord {
    let source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    state.insert_vm(&source).unwrap();
    std::fs::create_dir_all(data_dir.join("vms/source")).unwrap();
    std::fs::write(data_dir.join("vms/source/rootfs.ext4"), b"source disk").unwrap();
    source
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn shared_host_bounds_manual_lifetimes() {
    let tmp = tempfile::tempdir().unwrap();
    let (kernel, rootfs) = boot_fixture(tmp.path());
    let core = fresh_linux_core_with_state(
        tmp.path(),
        husker_state::StateStore::open_memory().unwrap(),
        Arc::new(TestHostNetwork::default()),
    );
    let core = Arc::new(
        Arc::into_inner(core)
            .unwrap()
            .with_storage_driver(Arc::new(PreparingStorage::default()))
            .with_vm_lifetimes(Some(husker_core::VmLifetimes {
                default_secs: 1800,
                max_secs: 3600,
                reserved_max_secs: 10800,
            })),
    );
    let req = create_request("manual", &kernel, &rootfs);
    let before = jiff::Timestamp::now().as_second();
    let vm = core.create_vm(req.clone()).await.unwrap();
    let deadline = core
        .get_vm_expiration(vm.id)
        .unwrap()
        .expect("manual VM must expire");
    assert!(
        (before + 1800..=jiff::Timestamp::now().as_second() + 1800)
            .contains(&deadline.expires_at.as_second())
    );
    let err = core
        .create_ephemeral_vm(req, 3601, Some("fleet/pretend".into()))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)), "{err}");
    let mut runner = create_request("runner", &kernel, &rootfs);
    runner.reserved_slot = true;
    assert!(matches!(
        core.create_ephemeral_vm(runner.clone(), 10801, None).await,
        Err(CoreError::InvalidArgument(_))
    ));
    let before = jiff::Timestamp::now().as_second();
    let vm = core.create_ephemeral_vm(runner, 10800, None).await.unwrap();
    let deadline = core.get_vm_expiration(vm.id).unwrap().unwrap();
    assert!(
        (before + 10800..=jiff::Timestamp::now().as_second() + 10800)
            .contains(&deadline.expires_at.as_second())
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn shared_host_bounds_forks() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let core = fresh_linux_core_with_state(tmp.path(), state, Arc::new(TestHostNetwork::default()));
    let core = Arc::new(Arc::into_inner(core).unwrap().with_vm_lifetimes(Some(
        husker_core::VmLifetimes {
            default_secs: 1800,
            max_secs: 3600,
            reserved_max_secs: 10800,
        },
    )));
    let vm = core.fork_vm("source", "bounded").await.unwrap();
    assert!(core.get_vm_expiration(vm.id).unwrap().is_some());
    let err = core
        .fork_vm_with(
            "source",
            "too-long",
            husker_core::ForkOptions {
                expires_after_secs: Some(3601),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("3600"), "{err}");
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_honours_expiration_and_owner_like_create() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let core = fresh_linux_core_with_state(tmp.path(), state, Arc::new(TestHostNetwork::default()));

    let before = jiff::Timestamp::now();
    let fork = core
        .fork_vm_with(
            "source",
            "clone",
            husker_core::ForkOptions {
                expires_after_secs: Some(60),
                owner: Some("ci-run-7".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let expiration = core
        .get_vm_expiration(fork.id)
        .unwrap()
        .expect("a fork with expires_after_secs must persist an expiration");
    assert_eq!(expiration.owner.as_deref(), Some("ci-run-7"));
    let ttl = expiration.expires_at.as_second() - before.as_second();
    assert!(
        (59..=62).contains(&ttl),
        "deadline is {ttl}s from the request"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_without_options_never_expires() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let core = fresh_linux_core_with_state(tmp.path(), state, Arc::new(TestHostNetwork::default()));
    let fork = core.fork_vm("source", "clone").await.unwrap();
    assert!(core.get_vm_expiration(fork.id).unwrap().is_none());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn invalid_fork_expiration_is_rejected_before_any_host_resource() {
    for (expires_after_secs, owner) in [
        (Some(0), None),
        (None, Some("owner without a deadline".to_string())),
        (Some(60), Some(String::new())),
        (Some(60), Some("bad\nowner".to_string())),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        suspended_fork_source(tmp.path(), &state);
        let network = Arc::new(TestHostNetwork::default());
        let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
        let error = core
            .fork_vm_with(
                "source",
                "clone",
                husker_core::ForkOptions {
                    expires_after_secs,
                    owner: owner.clone(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, CoreError::InvalidArgument(_)),
            "{expires_after_secs:?}/{owner:?}: {error:?}"
        );
        assert!(network.taps.lock().await.is_empty());
        assert!(core.get_vm("clone").is_err());
    }
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn pool_checkout_honours_expiration_and_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let source = suspended_fork_source(tmp.path(), &state);
    let now = jiff::Timestamp::now();
    let pool = husker_state::PoolRecord {
        id: Uuid::new_v4(),
        name: "warm".into(),
        template_vm_id: source.id,
        readiness: None,
        rootfs_path: source.rootfs_path.clone(),
        kernel_path: source.kernel_path.clone(),
        initrd_path: None,
        vcpu_count: None,
        mem_size_mib: None,
        created_at: now,
        updated_at: now,
    };
    state.insert_pool(&pool).unwrap();
    let core = fresh_linux_core_with_state(tmp.path(), state, Arc::new(TestHostNetwork::default()));

    let member = core
        .checkout_pool(
            "warm",
            Some("member"),
            husker_core::ForkOptions {
                expires_after_secs: Some(30),
                owner: Some("agent-3".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let expiration = core.get_vm_expiration(member.id).unwrap().unwrap();
    assert_eq!(expiration.owner.as_deref(), Some("agent-3"));
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_refusal_for_a_kernel_without_vmgenid_names_the_kernel_and_the_fix() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let mut source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    source.kernel_path = "/var/lib/husker/kernels/vmlinux-old".into();
    state.insert_vm(&source).unwrap();
    std::fs::create_dir_all(tmp.path().join("vms/source")).unwrap();
    std::fs::write(tmp.path().join("vms/source/rootfs.ext4"), b"source disk").unwrap();
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        Arc::new(TestHostNetwork::default()),
        FailingVmm::new(&["agent_no_vmgenid"]),
    );

    let error = core.fork_vm("source", "clone").await.unwrap_err();

    let CoreError::InvalidArgument(message) = error else {
        panic!("expected an invalid-argument refusal, got {error:?}");
    };
    assert!(
        message.contains("/var/lib/husker/kernels/vmlinux-old"),
        "{message}"
    );
    assert!(message.contains("CONFIG_VMGENID=y"), "{message}");
    assert!(core.get_vm("clone").is_err());
}

#[cfg(feature = "linux-net")]
fn fork_network_options(network: &str, egress: &[(&str, u16)]) -> husker_core::ForkOptions {
    husker_core::ForkOptions {
        network: Some(network.into()),
        egress: egress
            .iter()
            .map(|(host, port)| husker_core::EgressRuleRequest {
                host: (*host).into(),
                port: *port,
                protocol: "tcp".into(),
            })
            .collect(),
        ..Default::default()
    }
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn none_fork_is_never_bridged_and_carries_no_address() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());

    let fork = core
        .fork_vm_with("source", "clone", fork_network_options("none", &[]))
        .await
        .unwrap();

    assert_eq!(fork.network, husker_core::NetworkMode::Isolated);
    assert!(fork.guest_ip.is_none(), "an isolated fork has no address");
    let tap = fork
        .tap_device
        .clone()
        .expect("the TAP the snapshot expects");
    assert!(network.has_tap(&tap).await);
    let operations = network.operations.lock().await.clone();
    assert!(
        operations.iter().all(|op| !op.starts_with("attach:")),
        "an isolated fork must never join the bridge: {operations:?}"
    );
    assert!(
        network.is_isolated(&tap).await,
        "an isolated fork's TAP stays dropped on the host while it lives"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_none_fork_is_dropped_on_the_host_before_the_guest_is_restored() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        network.clone(),
        FailingVmm::new(&[]).logging_restores_to(network.clone()),
    );

    let fork = core
        .fork_vm_with("source", "clone", fork_network_options("none", &[]))
        .await
        .unwrap();

    let tap = fork.tap_device.clone().unwrap();
    assert_eq!(
        network.operations.lock().await.clone(),
        vec![format!("isolate:{tap}"), "restore".to_owned()],
        "the drop is installed before the TAP exists and before the guest runs"
    );
    core.destroy_vm("clone").await.unwrap();
    assert!(
        !network.is_isolated(&tap).await,
        "destroying the fork releases the name for the next guest"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_none_fork_whose_tap_cannot_be_isolated_never_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_isolate();
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        network.clone(),
        FailingVmm::new(&[]).logging_restores_to(network.clone()),
    );

    let error = core
        .fork_vm_with("source", "clone", fork_network_options("none", &[]))
        .await
        .unwrap_err();

    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    let operations = network.operations.lock().await.clone();
    assert!(
        !operations.contains(&"restore".to_owned()),
        "the guest must not have run unisolated: {operations:?}"
    );
    assert!(network.taps.lock().await.is_empty());
    assert!(core.get_vm("clone").is_err());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn filtered_fork_applies_its_policy_before_attaching() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());

    let fork = core
        .fork_vm_with(
            "source",
            "clone",
            fork_network_options("filtered", &[("203.0.113.7", 443)]),
        )
        .await
        .unwrap();

    let tap = fork.tap_device.clone().unwrap();
    assert_eq!(
        network.operations.lock().await.clone(),
        vec![format!("egress:{tap}"), format!("attach:{tap}")],
        "the policy is installed while the TAP is still disconnected"
    );
    assert!(
        fork.egress_policy
            .as_deref()
            .unwrap()
            .contains("203.0.113.7")
    );
    assert_eq!(fork.network, husker_core::NetworkMode::Nat);
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn invalid_fork_networks_are_refused_before_any_host_resource() {
    for (options, needle) in [
        (fork_network_options("bridged", &[]), "bridged"),
        (fork_network_options("filtered", &[]), "egress"),
        (
            fork_network_options("none", &[("203.0.113.7", 443)]),
            "egress",
        ),
        (fork_network_options("bogus", &[]), "bogus"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        suspended_fork_source(tmp.path(), &state);
        let network = Arc::new(TestHostNetwork::default());
        let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
        let error = core
            .fork_vm_with("source", "clone", options)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, CoreError::InvalidArgument(m) if m.contains(needle)),
            "{needle}: {error:?}"
        );
        assert!(network.taps.lock().await.is_empty(), "{needle}");
        assert!(core.get_vm("clone").is_err(), "{needle}");
    }
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_cannot_replace_the_sources_egress_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let mut source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    source.egress_policy = Some("[]".into());
    state.insert_vm(&source).unwrap();
    std::fs::create_dir_all(tmp.path().join("vms/source")).unwrap();
    std::fs::write(tmp.path().join("vms/source/rootfs.ext4"), b"source disk").unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());
    let error = core
        .fork_vm_with(
            "source",
            "clone",
            fork_network_options("filtered", &[("203.0.113.7", 443)]),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::InvalidArgument(_)), "{error:?}");
    assert!(network.taps.lock().await.is_empty());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn startup_recreates_the_tap_of_a_suspended_isolated_fork_without_bridging_it() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    let mut source = core_with_vm("source", "suspended", &[])
        .get_vm("source")
        .unwrap();
    source.network = husker_core::NetworkMode::Isolated;
    source.guest_ip = None;
    source.tap_device = Some("husker9".into());
    state.insert_vm(&source).unwrap();
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());

    let summary = core.restore_suspended_vm_networks().await.unwrap();

    assert_eq!(
        (summary.restored, summary.recreated, summary.failed),
        (1, 1, 0)
    );
    assert!(network.has_tap("husker9").await);
    assert!(
        network
            .operations
            .lock()
            .await
            .iter()
            .all(|op| !op.starts_with("attach:")),
        "an isolated fork's TAP must stay off the bridge"
    );
    assert!(
        network.is_isolated("husker9").await,
        "a resumed isolated fork is dropped on the host again"
    );
    assert_eq!(
        network.operations.lock().await.first().map(String::as_str),
        Some("isolate:husker9"),
        "the drop precedes the TAP"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_filtered_fork_has_its_policy_before_the_guest_is_restored() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        network.clone(),
        FailingVmm::new(&[]).logging_restores_to(network.clone()),
    );

    let fork = core
        .fork_vm_with(
            "source",
            "clone",
            fork_network_options("filtered", &[("203.0.113.7", 443)]),
        )
        .await
        .unwrap();

    let tap = fork.tap_device.clone().unwrap();
    assert_eq!(
        network.operations.lock().await.clone(),
        vec![
            format!("egress:{tap}"),
            "restore".to_owned(),
            format!("attach:{tap}")
        ],
        "restore resumes the workload, so the firewall must already be in place"
    );
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_firewall_failure_means_the_guest_is_never_restored() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    network.fail_next_egress();
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        network.clone(),
        FailingVmm::new(&[]).logging_restores_to(network.clone()),
    );

    let error = core
        .fork_vm_with(
            "source",
            "clone",
            fork_network_options("filtered", &[("203.0.113.7", 443)]),
        )
        .await
        .unwrap_err();

    assert!(matches!(error, CoreError::Network(_)), "got {error:?}");
    assert!(
        !network
            .operations
            .lock()
            .await
            .contains(&"restore".to_owned()),
        "the guest must not have run without its policy"
    );
    assert!(network.taps.lock().await.is_empty());
    assert!(core.get_vm("clone").is_err());
}

/// A pool whose readiness command can never succeed against the fake agent,
/// which drops the connection on any exec.
#[cfg(feature = "linux-net")]
fn pool_with_unanswerable_readiness(
    tmp: &std::path::Path,
    timeout_secs: u32,
) -> Arc<HuskerCore<FailingVmm>> {
    let state = husker_state::StateStore::open_memory().unwrap();
    let source = suspended_fork_source(tmp, &state);
    let now = jiff::Timestamp::now();
    state
        .insert_pool(&husker_state::PoolRecord {
            id: Uuid::new_v4(),
            name: "warm".into(),
            template_vm_id: source.id,
            readiness: Some(husker_state::PoolReadiness {
                argv: vec!["ready".into()],
                timeout_secs,
            }),
            rootfs_path: source.rootfs_path.clone(),
            kernel_path: source.kernel_path.clone(),
            initrd_path: None,
            vcpu_count: None,
            mem_size_mib: None,
            created_at: now,
            updated_at: now,
        })
        .unwrap();
    fresh_linux_core_with_state(tmp, state, Arc::new(TestHostNetwork::default()))
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_readiness_deadline_lost_to_transport_errors_is_pool_not_ready() {
    let tmp = tempfile::tempdir().unwrap();
    let core = pool_with_unanswerable_readiness(tmp.path(), 2);

    let error = core
        .checkout_pool("warm", Some("member"), Default::default())
        .await
        .unwrap_err();

    let CoreError::PoolNotReady(detail) = error else {
        panic!("expected pool_not_ready, got {error:?}");
    };
    assert!(detail.contains("last error"), "{detail}");
    assert!(detail.contains("re-runs on every checkout"), "{detail}");
    assert!(core.get_vm("member").is_err());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_checkout_cannot_outlive_its_requested_lifetime_while_becoming_ready() {
    let tmp = tempfile::tempdir().unwrap();
    // The readiness would keep retrying for 30 s; the lifetime is 1 s.
    let core = pool_with_unanswerable_readiness(tmp.path(), 30);

    let started = std::time::Instant::now();
    let error = core
        .checkout_pool(
            "warm",
            Some("member"),
            husker_core::ForkOptions {
                expires_after_secs: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();

    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "checkout ran {:?} past a 1 s lifetime",
        started.elapsed()
    );
    let CoreError::InvalidArgument(message) = error else {
        panic!("expected the lifetime refusal, got {error:?}");
    };
    assert!(message.contains("expires_after_secs elapsed"), "{message}");
    assert!(core.get_vm("member").is_err(), "the fork is rolled back");
    assert!(
        core.list_vms()
            .unwrap()
            .iter()
            .all(|vm| vm.name != "member")
    );
}

#[tokio::test]
async fn destroy_by_generation_leaves_a_vm_of_another_id_alone() {
    let core = core_with_vm("tenant", "stopped", &[]);
    let current = core.get_vm("tenant").unwrap();

    let stale = uuid::Uuid::new_v4();
    let error = core
        .destroy_vm_generation("tenant", stale)
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::VmNotFound(_)), "got {error:?}");
    assert!(
        core.get_vm("tenant").is_ok(),
        "a mismatching id must not destroy the current VM"
    );

    let id: uuid::Uuid = current.id.to_string().parse().unwrap();
    core.destroy_vm_generation("tenant", id).await.unwrap();
    assert!(matches!(
        core.get_vm("tenant"),
        Err(CoreError::VmNotFound(_))
    ));
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_lifetime_spent_before_the_restore_ends_the_fork_before_the_guest_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    // Preparing the TAP outlasts the 1 s lifetime.
    network
        .isolate_delay_ms
        .store(1_300, std::sync::atomic::Ordering::SeqCst);
    let core = fresh_linux_core_with_vmm(
        tmp.path(),
        state,
        network.clone(),
        FailingVmm::new(&[]).logging_restores_to(network.clone()),
    );

    let error = core
        .fork_vm_with(
            "source",
            "clone",
            husker_core::ForkOptions {
                expires_after_secs: Some(1),
                network: Some("none".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();

    let CoreError::InvalidArgument(message) = error else {
        panic!("expected the lifetime refusal, got {error:?}");
    };
    assert!(message.contains("expires_after_secs elapsed"), "{message}");
    assert!(
        !network
            .operations
            .lock()
            .await
            .contains(&"restore".to_owned()),
        "an expired allocation must not resume the guest"
    );
    assert!(network.taps.lock().await.is_empty());
    assert!(core.get_vm("clone").is_err());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn a_bridge_attach_still_running_at_the_deadline_settles_before_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let network = Arc::new(TestHostNetwork::default());
    // The attach is still pending when the 1 s lifetime runs out.
    network
        .attach_delay_ms
        .store(1_500, std::sync::atomic::Ordering::SeqCst);
    let core = fresh_linux_core_with_state(tmp.path(), state, network.clone());

    let error = core
        .fork_vm_with(
            "source",
            "clone",
            husker_core::ForkOptions {
                expires_after_secs: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, CoreError::InvalidArgument(_)),
        "got {error:?}"
    );
    let operations = network.operations.lock().await.clone();
    assert!(
        operations.iter().any(|op| op.ends_with(":tap_present")),
        "the attach must run to completion while its TAP still exists: {operations:?}"
    );
    assert!(network.taps.lock().await.is_empty());
}

#[cfg(feature = "linux-net")]
#[tokio::test]
async fn fork_asks_the_guest_to_take_the_forks_name_as_hostname() {
    let tmp = tempfile::tempdir().unwrap();
    let state = husker_state::StateStore::open_memory().unwrap();
    suspended_fork_source(tmp.path(), &state);
    let core = fresh_linux_core_with_state(tmp.path(), state, Arc::new(TestHostNetwork::default()));
    core.fork_vm("source", "renamed-clone").await.unwrap();
    assert!(
        RESTORE_HOSTNAMES
            .lock()
            .unwrap()
            .contains(&Some("renamed-clone".to_string())),
        "the restored guest keeps its source's hostname"
    );
}

/// A teardown gives up the durable owner of a guest address before the address
/// itself, whatever interrupts it.
#[cfg(feature = "linux-net")]
mod teardown_order {
    use super::*;

    struct Rig {
        tmp: tempfile::TempDir,
        kernel: PathBuf,
        rootfs: PathBuf,
        core: Arc<HuskerCore<FailingVmm>>,
    }

    fn rig() -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let (kernel, rootfs) = boot_fixture(tmp.path());
        let state = husker_state::StateStore::open(&tmp.path().join("state.db")).unwrap();
        let core = fresh_linux_core_with_vmm(
            tmp.path(),
            state,
            Arc::new(TestHostNetwork::default()),
            FailingVmm::new(&[]),
        );
        Rig {
            tmp,
            kernel,
            rootfs,
            core,
        }
    }

    impl Rig {
        async fn create(&self, name: &str) -> String {
            self.core
                .create_vm(create_request(name, &self.kernel, &self.rootfs))
                .await
                .unwrap()
                .guest_ip
                .unwrap()
        }

        fn sql(&self, sql: &str) {
            rusqlite::Connection::open(self.tmp.path().join("state.db"))
                .unwrap()
                .execute_batch(sql)
                .unwrap();
        }

        /// Fail the last step of every destroy, after all host cleanup.
        fn block_retire(&self) {
            self.sql(
                "CREATE TRIGGER no_retire BEFORE DELETE ON vms \
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            );
        }

        fn allow_retire(&self) {
            self.sql("DROP TRIGGER no_retire;");
        }
    }

    #[tokio::test]
    async fn destroy_returns_the_address_once() {
        let r = rig();
        let a = r.create("a").await;
        r.core.destroy_vm("a").await.unwrap();
        let b = r.create("b").await;
        assert_eq!(a, b, "a destroyed VM's address is available again");
        assert_ne!(b, r.create("c").await);
    }

    #[tokio::test]
    async fn a_destroy_that_cannot_retire_the_record_keeps_its_address() {
        let r = rig();
        let a = r.create("a").await;
        r.block_retire();
        r.core.destroy_vm("a").await.unwrap_err();
        let b = r.create("b").await;
        assert_ne!(a, b, "the retained record still owns its address");

        r.allow_retire();
        r.core.destroy_vm("a").await.expect("retry must succeed");
        let c = r.create("c").await;
        assert_eq!(a, c, "the retry returns the address");
        assert_ne!(b, c);
    }

    /// A state database can already hold one address twice. Destroying one
    /// owner must not put it back in circulation under the other.
    #[tokio::test]
    async fn an_address_another_vm_still_owns_is_not_released() {
        let r = rig();
        let a = r.create("a").await;
        r.create("b").await;
        r.sql(&format!(
            "UPDATE vms SET guest_ip = '{a}' WHERE name = 'b';"
        ));

        r.core.destroy_vm("a").await.unwrap();
        assert_ne!(a, r.create("c").await, "b still owns the address");
    }

    #[tokio::test]
    async fn an_address_that_cannot_be_released_does_not_block_destroy() {
        let r = rig();
        for (name, address) in [("invalid", "not-an-address"), ("outside", "203.0.113.7")] {
            r.create(name).await;
            r.sql(&format!(
                "UPDATE vms SET guest_ip = '{address}' WHERE name = '{name}';"
            ));
            r.core.destroy_vm(name).await.unwrap();
            assert!(matches!(r.core.get_vm(name), Err(CoreError::VmNotFound(_))));
        }
    }
}

/// Dropping the caller, as an HTTP handler is when its client disconnects,
/// leaves no operation half done.
#[cfg(feature = "linux-net")]
mod abandoned_operations {
    use super::*;
    use std::time::Duration;

    const ANSWER: Duration = Duration::from_millis(400);

    struct Rig {
        tmp: tempfile::TempDir,
        kernel: PathBuf,
        rootfs: PathBuf,
        network: Arc<TestHostNetwork>,
        core: Arc<HuskerCore<FailingVmm>>,
    }

    fn rig(vmm: FailingVmm) -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let (kernel, rootfs) = boot_fixture(tmp.path());
        let network = Arc::new(TestHostNetwork::default());
        let core = fresh_linux_core_with_vmm(
            tmp.path(),
            husker_state::StateStore::open_memory().unwrap(),
            Arc::clone(&network),
            vmm,
        );
        Rig {
            tmp,
            kernel,
            rootfs,
            network,
            core,
        }
    }

    impl Rig {
        async fn create(&self, name: &str) -> husker_core::VmRecord {
            self.core
                .create_vm(create_request(name, &self.kernel, &self.rootfs))
                .await
                .unwrap()
        }

        fn slow_network(&self) {
            self.network.answer_delay_ms.store(
                ANSWER.as_millis() as u64,
                std::sync::atomic::Ordering::SeqCst,
            );
        }

        fn gone(&self, name: &str) -> bool {
            matches!(self.core.get_vm(name), Err(CoreError::VmNotFound(_)))
        }
    }

    /// Drop `operation` as soon as `effect` holds, before it is polled again.
    async fn abandon_once<T>(
        operation: impl Future<Output = Result<T, CoreError>>,
        mut effect: impl AsyncFnMut() -> bool,
    ) {
        let mut operation = Box::pin(operation);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !effect().await {
            assert!(
                std::time::Instant::now() < deadline,
                "the operation never took effect"
            );
            let poll =
                std::future::poll_fn(|cx| std::task::Poll::Ready(operation.as_mut().poll(cx)))
                    .await;
            assert!(poll.is_pending(), "finished before it could be abandoned");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn destroy() {
        let r = rig(FailingVmm::new(&[]));
        let vm = r.create("a").await;
        let tap = vm.tap_device.unwrap();
        r.slow_network();
        abandon_once(r.core.destroy_vm("a"), async || {
            !r.network.has_tap(&tap).await
        })
        .await;
        assert!(!r.gone("a"), "abandoned before the record was retired");
        eventually("the destroy to finish", async || r.gone("a")).await;
        assert_eq!(vm.guest_ip, r.create("b").await.guest_ip);
    }

    #[tokio::test]
    async fn destroy_generation() {
        let r = rig(FailingVmm::new(&[]));
        let vm = r.create("a").await;
        let tap = vm.tap_device.unwrap();
        r.slow_network();
        abandon_once(r.core.destroy_vm_generation("a", vm.id), async || {
            !r.network.has_tap(&tap).await
        })
        .await;
        eventually("the destroy to finish", async || r.gone("a")).await;
    }

    #[tokio::test]
    async fn stop() {
        let r = rig(FailingVmm::answering_after(ANSWER));
        r.create("a").await;
        let _ = tokio::time::timeout(ANSWER / 4, r.core.stop_vm("a"))
            .await
            .expect_err("the backend answers later than the caller waits");
        eventually("the VM to be recorded as stopped", async || {
            r.core.get_vm("a").unwrap().state == "stopped"
        })
        .await;
    }

    #[tokio::test]
    async fn pause() {
        let r = rig(FailingVmm::answering_after(ANSWER));
        r.create("a").await;
        let _ = tokio::time::timeout(ANSWER / 4, r.core.pause_vm("a"))
            .await
            .expect_err("the backend answers later than the caller waits");
        eventually("the VM to be recorded as paused", async || {
            r.core.get_vm("a").unwrap().state == "paused"
        })
        .await;
    }

    #[tokio::test]
    async fn port_forwards() {
        let r = rig(FailingVmm::new(&[]));
        let tap = r.create("a").await.tap_device.unwrap();
        let rule = (18080, tap);
        r.slow_network();

        abandon_once(r.core.add_port_forward("a", 18080, 80, None), async || {
            r.network.forwards.lock().await.contains(&rule)
        })
        .await;
        eventually("the new rule to be recorded", async || {
            r.core.list_port_forwards("a").unwrap().len() == 1
        })
        .await;

        abandon_once(r.core.remove_port_forward("a", 18080), async || {
            !r.network.forwards.lock().await.contains(&rule)
        })
        .await;
        eventually("the removed rule to be forgotten", async || {
            r.core.list_port_forwards("a").unwrap().is_empty()
        })
        .await;
    }

    /// A stopped VM keeps its forwards for a while, but has no guest to send
    /// the traffic to.
    #[tokio::test]
    async fn startup_restores_the_forwards_of_live_vms_only() {
        let r = rig(FailingVmm::new(&[]));
        let mut rules = Vec::new();
        for (name, port) in [("live", 18080), ("stopped", 18081)] {
            rules.push((port, r.create(name).await.tap_device.unwrap()));
            r.core.add_port_forward(name, port, 80, None).await.unwrap();
        }
        r.core.stop_vm("stopped").await.unwrap();
        r.network.forwards.lock().await.clear();

        let outcome = r.core.reconcile_port_forwards_from_state().await;

        assert_eq!(outcome.restored, 1);
        let restored = r.network.forwards.lock().await;
        assert!(restored.contains(&rules[0]));
        assert!(!restored.contains(&rules[1]));
    }

    #[tokio::test]
    async fn snapshots() {
        let r = rig(FailingVmm::new(&[]));
        r.create("a").await;
        r.core.stop_vm("a").await.unwrap();
        let dir = r.tmp.path().join("images/snapshots");
        let request = || husker_core::CreateSnapshotRequest {
            name: "snap".into(),
            vm: "a".into(),
        };

        abandon_once(r.core.create_snapshot(request()), async || {
            !files_in(&dir).is_empty()
        })
        .await;
        eventually("the snapshot to be recorded", async || {
            r.core.get_snapshot("snap").is_ok()
        })
        .await;

        let files = files_in(&dir);
        let duplicate = r.core.create_snapshot(request()).await.unwrap_err();
        assert!(
            matches!(duplicate, CoreError::SnapshotAlreadyExists(_)),
            "got {duplicate:?}"
        );
        assert_eq!(files_in(&dir), files, "a refused duplicate leaves no file");

        abandon_once(r.core.delete_snapshot("snap"), async || {
            files_in(&dir).is_empty()
        })
        .await;
        eventually("the snapshot record to be removed", async || {
            r.core.list_snapshots().unwrap().is_empty()
        })
        .await;
    }

    #[tokio::test]
    async fn one_of_two_snapshots_under_one_name_is_refused_as_a_duplicate() {
        let r = rig(FailingVmm::new(&[]));
        for vm in ["a", "b"] {
            r.create(vm).await;
            r.core.stop_vm(vm).await.unwrap();
        }
        let snapshot = |vm: &str| {
            r.core.create_snapshot(husker_core::CreateSnapshotRequest {
                name: "snap".into(),
                vm: vm.into(),
            })
        };
        let (a, b) = tokio::join!(snapshot("a"), snapshot("b"));
        let (kept, refused) = match (a, b) {
            (Ok(kept), Err(refused)) | (Err(refused), Ok(kept)) => (kept, refused),
            other => panic!("exactly one must succeed: {other:?}"),
        };
        assert!(
            matches!(refused, CoreError::SnapshotAlreadyExists(_)),
            "got {refused:?}"
        );
        assert_eq!(
            files_in(&r.tmp.path().join("images/snapshots")),
            [PathBuf::from(&kept.file_path)]
        );
    }

    /// A restore or a delete that read the record of the first snapshot must
    /// not reach the data of the second.
    #[tokio::test]
    async fn a_recreated_snapshot_does_not_reuse_the_file_of_its_predecessor() {
        let r = rig(FailingVmm::new(&[]));
        r.create("a").await;
        r.core.stop_vm("a").await.unwrap();
        let snapshot = || {
            r.core.create_snapshot(husker_core::CreateSnapshotRequest {
                name: "snap".into(),
                vm: "a".into(),
            })
        };
        let first = snapshot().await.unwrap();
        r.core.delete_snapshot("snap").await.unwrap();
        let second = snapshot().await.unwrap();
        assert_ne!(first.file_path, second.file_path);
        assert!(!std::path::Path::new(&first.file_path).exists());
    }

    /// A crash between writing a file and recording it leaves the file behind.
    #[tokio::test]
    async fn a_file_without_a_record_does_not_block_its_name() {
        let r = rig(FailingVmm::new(&[]));
        r.create("a").await;
        r.core.stop_vm("a").await.unwrap();
        let leftovers = [
            "images/snapshots/data.ext4",
            "images/catalog/data.ext4",
            "volumes/data.img",
        ]
        .map(|path| r.tmp.path().join(path));
        for leftover in &leftovers {
            std::fs::create_dir_all(leftover.parent().unwrap()).unwrap();
            std::fs::write(leftover, b"left behind").unwrap();
        }

        let snapshot = r
            .core
            .create_snapshot(husker_core::CreateSnapshotRequest {
                name: "data".into(),
                vm: "a".into(),
            })
            .await;
        let image = r
            .core
            .import_image(husker_core::ImportImageRequest {
                name: "data".into(),
                source_path: r.rootfs.clone(),
                format: None,
                kind: None,
            })
            .await;
        let volume = r
            .core
            .create_volume(husker_core::CreateVolumeRequest {
                name: "data".into(),
                size_bytes: 16 * 1024 * 1024,
            })
            .await;

        assert!(snapshot.is_ok(), "{snapshot:?}");
        assert!(image.is_ok(), "{image:?}");
        assert!(volume.is_ok(), "{volume:?}");
        for leftover in &leftovers {
            assert_eq!(std::fs::read(leftover).unwrap(), b"left behind");
        }
    }

    #[tokio::test]
    async fn images() {
        let r = rig(FailingVmm::new(&[]));
        let dir = r.tmp.path().join("images/catalog");
        let import = r.core.import_image(husker_core::ImportImageRequest {
            name: "base".into(),
            source_path: r.rootfs.clone(),
            format: None,
            kind: None,
        });
        abandon_once(import, async || !files_in(&dir).is_empty()).await;
        eventually("the image to be recorded", async || {
            r.core.get_image("base").is_ok()
        })
        .await;

        abandon_once(r.core.delete_image("base"), async || {
            files_in(&dir).is_empty()
        })
        .await;
        eventually("the image record to be removed", async || {
            r.core.list_images().unwrap().is_empty()
        })
        .await;
    }

    /// Materializes like `RecordingOciMaterializer`, then answers late.
    struct SlowOciMaterializer(RecordingOciMaterializer);

    impl husker_core::OciImageMaterializer for SlowOciMaterializer {
        fn materialize<'a>(
            &'a self,
            request: husker_core::OciMaterializationRequest<'a>,
        ) -> husker_core::OciMaterializationFuture<'a> {
            Box::pin(async move {
                let image = self.0.materialize(request).await;
                tokio::time::sleep(ANSWER).await;
                image
            })
        }
    }

    #[tokio::test]
    async fn oci_import() {
        let tmp = tempfile::tempdir().unwrap();
        let core = Arc::new(
            HuskerCore::new(
                FailingVmm::new(&[]),
                husker_state::StateStore::open_memory().unwrap(),
                husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
                husker_storage::StorageConfig {
                    data_dir: tmp.path().to_path_buf(),
                    state_dir: tmp.path().to_path_buf(),
                },
                "husker0".into(),
                vec![],
                tmp.path().join("run"),
            )
            .with_embedded_agent(b"embedded-agent")
            .with_oci_materializer(Arc::new(SlowOciMaterializer(
                RecordingOciMaterializer::default(),
            ))),
        );
        let dir = tmp.path().join("images/catalog");
        abandon_once(
            core.import_oci_image("web", "example/web:latest"),
            async || !files_in(&dir).is_empty(),
        )
        .await;
        eventually("the image to be recorded", async || {
            core.get_image("web").is_ok()
        })
        .await;
    }

    #[tokio::test]
    async fn volumes() {
        let r = rig(FailingVmm::new(&[]));
        let dir = r.tmp.path().join("volumes");
        let create = r.core.create_volume(husker_core::CreateVolumeRequest {
            name: "data".into(),
            size_bytes: 16 * 1024 * 1024,
        });
        abandon_once(create, async || !files_in(&dir).is_empty()).await;
        eventually("the volume to be recorded", async || {
            r.core.get_volume("data").is_ok()
        })
        .await;

        abandon_once(r.core.delete_volume("data"), async || {
            r.core.list_volumes().unwrap().is_empty()
        })
        .await;
        eventually("the volume image to be removed", async || {
            files_in(&dir).is_empty()
        })
        .await;
    }
}

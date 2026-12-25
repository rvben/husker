use super::*;
use crate::long_ops::{Abandoned, OperationKind};
#[cfg(feature = "linux-net")]
use crate::port_proxy::GuestDialer;

/// How long an operation that holds a VM's name lock waits for the backend to
/// say how the guest is doing.
const GUEST_INSPECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

impl<B: VmmBackend> HuskerCore<B> {
    /// Durable per-VM suspend slot: `<data_dir>/suspend/<vm_id>/`.
    pub(crate) fn suspend_slot_dir(&self, id: Uuid) -> PathBuf {
        self.storage.data_dir.join("suspend").join(id.to_string())
    }

    /// Suspend a VM to disk: pause, capture full state, terminate the process.
    ///
    /// Networking (TAP/IP/CID) and the VM's rootfs are intentionally preserved so
    /// `resume_vm` can restore the same identity in place. Idempotent.
    ///
    /// Takes `Arc<Self>` (rather than `&self`) because a VM suspended with
    /// `auto_resume` and active port forwards needs `install_resume_listeners`
    /// to bind a resume hook that owns a clone of the core so it can call
    /// `resume_vm` on first connection, long after this call returns.
    pub async fn suspend_vm(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        info!(%name, "suspending VM");
        // Serialize against a concurrent resume/fork of this VM: fork moves the
        // source's rootfs aside during `/snapshot/load`,
        // so suspend/resume/fork on one name must not interleave. `fork_vm` takes
        // this same lock on the source name.
        let _guard = self.vm_name_lock(name).lock_owned().await;
        let record = self.lookup_vm(name)?;
        match record.state {
            VmLifecycleState::Running | VmLifecycleState::Paused => {}
            VmLifecycleState::Suspended => {
                debug!(%name, "VM already suspended; suspend is a no-op");
                return Ok(());
            }
            _ => {
                return Err(CoreError::InvalidState {
                    name: name.into(),
                    actual: record.state.to_string(),
                    expected: "running or paused".into(),
                });
            }
        }
        // The save waits on the framework with no deadline of its own, so a
        // client that disconnects must not abandon it between the pause and
        // the published state.
        let core = Arc::clone(self);
        self.run_to_completion("suspend", name, async move {
            let _guard = _guard;
            core.suspend_vm_locked(&record).await
        })
        .await
    }

    async fn bind_paused_fork(&self, record: &VmRecord) -> Result<(), CoreError> {
        if record.forked_from.is_some() {
            let rootfs = self.storage.vm_dir(&record.name).join("rootfs.ext4");
            self.vmm.bind_fork_rootfs(record.id, &rootfs).await?;
        }
        Ok(())
    }

    pub(crate) async fn resume_paused_guest(&self, record: &VmRecord) -> Result<(), CoreError> {
        self.bind_paused_fork(record).await?;
        self.vmm.resume_vm(record.id).await?;
        Ok(())
    }

    /// Suspend logic assuming the caller already holds `name`'s `vm_name_lock`
    /// and has validated `record.state` is `"running"` or `"paused"`. Captures
    /// full VM state to disk, then (Linux) transitions the network path from
    /// kernel DNAT to a userspace resume listener (if `auto_resume`) or tears
    /// the forward down entirely.
    pub(crate) async fn suspend_vm_locked(
        self: &Arc<Self>,
        record: &VmRecord,
    ) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let name = &record.name;

        // Registered before anything is touched, so the daemon's shutdown
        // either waits for this save or refuses it.
        let Some(_pass) = self.suspend_gate.enter() else {
            return Err(CoreError::Io(format!(
                "daemon is shutting down; '{name}' was not suspended"
            )));
        };

        // Fail fast before pausing: only backends with full-state snapshot can be
        // suspended. Otherwise a QEMU/Apple VZ VM would be paused, hit
        // `Unsupported` at snapshot time, and have to be un-paused again.
        if !husker_vmm::Capabilities::for_backend_kind(record.vmm).snapshot {
            return Err(CoreError::Vmm(husker_vmm::VmmError::Unsupported(format!(
                "backend '{}' does not support suspend (full-state snapshot)",
                record.vmm
            ))));
        }
        // The backend kind supports snapshots, but a particular VM may not
        // (Apple VZ refuses shapes and configurations it cannot save). Ask
        // before pausing so the caller learns why and the guest is untouched.
        self.vmm.suspend_support(record.id).await?;

        // A manual suspend can race startup execution even though the idle
        // policy is shielded by the agent session. End that session before
        // snapshotting so no guest command straddles the suspend boundary.
        let interrupted = self.cancel_userdata_job(record.id).await;

        let paused_by_us = record.state == VmLifecycleState::Running;
        let original_state = record.state;

        // Persist the transient "suspending" state up front, BEFORE pausing or
        // capturing anything. A crash anywhere in the capture window then leaves a
        // "suspending" VM that startup `reconcile_suspended_vms` resolves from the
        // on-disk slot (a complete slot -> "suspended", an incomplete one ->
        // "stopped"), instead of a "running"/"paused" row that startup downgrades
        // to "stopped" even though a complete, resumable slot exists on disk.
        if let Err(error) = self
            .state
            .update_vm_state(record.id, VmLifecycleState::Suspending)
        {
            self.recover_userdata_after_lifecycle_failure_locked(record, interrupted)
                .await;
            return Err(error.into());
        }

        let slot = self.suspend_slot_dir(record.id);
        let paths = SnapshotPaths::in_dir(&slot);

        // Capture the full state (pause -> snapshot -> manifest). On any failure,
        // resume the original state unless disk ownership is uncertain. In that
        // case keep vCPUs paused so an operator can preserve and inspect the disks.
        let mut binding_failed = false;
        let mut abandoned = false;
        let capture = async {
            if paused_by_us {
                self.vmm.pause_vm(record.id).await?;
            }
            tokio::fs::create_dir_all(&slot)
                .await
                .map_err(|e| CoreError::Io(format!("create suspend slot: {e}")))?;
            if let Err(error) = self.bind_paused_fork(record).await {
                binding_failed = true;
                return Err(error);
            }
            // The framework's completion handler is awaited without a
            // deadline, so an operator's stop or destroy may take the save over.
            let saved = self
                .long_ops
                .run(
                    record.id,
                    OperationKind::Save,
                    self.vmm.snapshot_vm(record.id, &paths),
                )
                .await;
            let meta = match saved {
                Ok(saved) => saved?,
                Err(Abandoned) => {
                    abandoned = true;
                    return Err(CoreError::Io(format!(
                        "the save of '{name}' was taken over by a stop or destroy"
                    )));
                }
            };
            let mut manifest = serde_json::json!({
                "kind": "full",
                "backend": meta.backend,
                "vmm_version": meta.vmm_version,
                "vcpu_count": record.vcpu_count,
                "mem_size_mib": record.mem_size_mib,
                "vsock_cid": record.vsock_cid,
                "rootfs_path": record.rootfs_path,
            });
            if record.forked_from.is_some() {
                manifest["fork_rootfs_owner"] = serde_json::json!(record.id);
            }
            // No await between the saved state and the finished manifest: see
            // `write_private_file_atomic`.
            write_private_file_atomic(
                &paths.manifest,
                &serde_json::to_vec_pretty(&manifest).expect("manifest serializes"),
            )
            .map_err(|e| CoreError::Io(format!("write suspend manifest: {e}")))?;
            Ok::<(), CoreError>(())
        };
        if let Err(e) = capture.await {
            if abandoned {
                // The taker owns the VM now: no rollback, and the files stay.
                self.finish_userdata_interruption(record.id);
                return Err(e);
            }
            let _ = tokio::fs::remove_dir_all(&slot).await;
            if binding_failed {
                self.state
                    .update_vm_state(record.id, VmLifecycleState::Paused)?;
                self.finish_userdata_interruption(record.id);
                return Err(CoreError::Io(format!(
                    "fork disk binding failed; '{name}' stays paused to preserve its disks: {e}"
                )));
            }
            if paused_by_us && let Err(resume) = self.vmm.resume_vm(record.id).await {
                // The guest may still be paused. Recording it as running would
                // hide that, so it stays paused for an explicit resume.
                let _ = self
                    .state
                    .update_vm_state(record.id, VmLifecycleState::Paused);
                self.finish_userdata_interruption(record.id);
                return Err(CoreError::Io(format!(
                    "suspend of '{name}' failed ({e}) and the guest could not be resumed ({resume}); it stays paused"
                )));
            }
            let _ = self.state.update_vm_state(record.id, original_state);
            self.recover_userdata_after_lifecycle_failure_locked(record, interrupted)
                .await;
            return Err(e);
        }

        // The slot is complete and durable; freeing the memory and the final state
        // write are both covered by reconcile (state is already "suspending").
        // This is the backend process kill (`self.vmm.destroy_vm`), not core's
        // public `destroy_vm`, which also takes `vm_name_lock` and would deadlock
        // re-entering it here.
        if let Err(error) = self.vmm.destroy_vm(record.id).await {
            // The checkpoint is the only copy of the guest's memory, and a
            // teardown error does not say what became of the VM: a backend can
            // fail after it confirmed the guest stopped. Keep the slot unless
            // the original VM is confirmed running again.
            match self.vmm.vm_info(record.id).await {
                Ok(info)
                    if !matches!(
                        info.state,
                        husker_vmm::VmState::Stopped | husker_vmm::VmState::Failed
                    ) =>
                {
                    // Still alive: undo the suspend and drop the checkpoint
                    // only once the guest runs again.
                    if paused_by_us && let Err(resume) = self.vmm.resume_vm(record.id).await {
                        // The row stays "suspending" with the complete slot:
                        // startup turns a "paused" row into "stopped" before
                        // reconciliation and would orphan the checkpoint, while
                        // reconciliation publishes a "suspending" one as
                        // suspended.
                        self.finish_userdata_interruption(record.id);
                        return Err(CoreError::Io(format!(
                            "suspend of '{name}' failed ({error}) and the guest could not be resumed ({resume}); it stays suspending with its checkpoint kept, which the next daemon start publishes as suspended"
                        )));
                    }
                    let _ = tokio::fs::remove_dir_all(&slot).await;
                    let _ = self.state.update_vm_state(record.id, original_state);
                    self.recover_userdata_after_lifecycle_failure_locked(record, interrupted)
                        .await;
                    return Err(error.into());
                }
                Err(husker_vmm::VmmError::VmNotFound(_)) => {
                    // The backend no longer tracks the VM: the teardown
                    // completed and the checkpoint is complete.
                    warn!(%name, %error, "VM is gone although its teardown reported an error; keeping the checkpoint");
                }
                Ok(_) => {
                    // A backend reports a VM that is still stopping as
                    // stopped, so the teardown must be confirmed by finishing
                    // it. While VZ may still own the machine, publishing
                    // "suspended" would let an immediate resume collide with
                    // it.
                    warn!(%name, %error, "VM stopped but its teardown reported an error; finishing it");
                    match self.vmm.abort_create(record.id).await {
                        Ok(()) | Err(husker_vmm::VmmError::VmNotFound(_)) => {}
                        Err(abort) => {
                            self.finish_userdata_interruption(record.id);
                            return Err(CoreError::Io(format!(
                                "suspend of '{name}' saved its state but teardown is unconfirmed ({error}; retry: {abort}); the checkpoint is kept and the VM stays suspending until the daemon restarts"
                            )));
                        }
                    }
                }
                Err(unknown) => {
                    self.finish_userdata_interruption(record.id);
                    return Err(CoreError::Io(format!(
                        "suspend of '{name}' saved its state but teardown failed ({error}) and the VM could not be inspected ({unknown}); the checkpoint is kept and the VM stays suspending until the daemon restarts"
                    )));
                }
            }
        }
        // State and the reap anchor go in one statement: a crash between two
        // writes would leave a suspended row whose TTL never runs.
        if let Err(error) = self
            .state
            .mark_vm_suspended(record.id, jiff::Timestamp::now())
        {
            self.finish_userdata_interruption(record.id);
            return Err(error.into());
        }
        self.finish_userdata_interruption(record.id);

        #[cfg(feature = "linux-net")]
        {
            let forwards = self
                .state
                .list_port_forwards_for_vm(record.id)
                .unwrap_or_default();
            if !record.auto_resume {
                // A forward whose kernel rule could not be installed keeps its
                // listener while the VM runs; it must not wake this one.
                self.close_resume_listeners(record.id, &[]);
            } else if !forwards.is_empty() {
                // Bind the resume listeners FIRST, so there is no window where
                // neither the kernel DNAT nor a userspace listener is accepting
                // connections on the forwarded host ports.
                self.install_resume_listeners(record, &forwards).await;
            }
            for pf in &forwards {
                if let Some(tap) = record.tap_device.as_deref() {
                    let _ = self
                        .host_network
                        .remove_port_forward(pf.host_port, tap, &self.bridge_name)
                        .await;
                }
            }
        }

        info!(%name, "VM suspended");
        Ok(())
    }

    /// Bind a userspace `PortProxy` per forwarded port so a suspended,
    /// `auto_resume` VM keeps accepting connections on its host ports after
    /// the kernel DNAT rule is removed: the first connection resumes the VM
    /// (idempotently) via the captured `Arc<Self>`, then relays through once
    /// the guest is back up.
    ///
    /// A port that already has a listener keeps it. Returns the ports that could
    /// not be bound; the others are served.
    #[cfg(feature = "linux-net")]
    pub(crate) async fn install_resume_listeners(
        self: &Arc<Self>,
        record: &VmRecord,
        forwards: &[husker_state::PortForwardRecord],
    ) -> Vec<(u16, std::io::Error)>
    where
        B: 'static,
    {
        if record.tap_device.is_none() {
            return Vec::new();
        }
        let Some(guest_ip) = record.guest_ip.as_deref().and_then(|ip| ip.parse().ok()) else {
            return Vec::new();
        };
        let core = Arc::clone(self);
        let (vm_id, vm_name) = (record.id, record.name.clone());
        let resume = move || {
            let core = Arc::clone(&core);
            let name = vm_name.clone();
            async move {
                match core.resume_vm_with_id(&name, vm_id).await {
                    // Only a real suspended->running transition counts as an
                    // auto-resume: concurrent connections racing the same
                    // suspended VM all land here, but only the first actually
                    // resumes it (the rest observe `false`, an already-running
                    // no-op), so gating on `true` keeps the counter from
                    // over-counting a single resume N times.
                    Ok(true) => {
                        core.idle_metrics
                            .auto_resumed_connect_total
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        Ok(())
                    }
                    Ok(false) => Ok(()),
                    Err(e) => Err(std::io::Error::other(e.to_string())),
                }
            }
        };
        let dialer = crate::port_proxy::ResumeDialer::new(
            VmAddressDialer {
                core: Arc::clone(self),
                vm_id,
            },
            resume,
        );
        let proxy = crate::port_proxy::PortProxy::new(dialer);
        let mut failed = Vec::new();
        let mut bound = false;
        for pf in forwards {
            if self.has_resume_listener(record.id, pf.host_port) {
                continue;
            }
            let bind_addr = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
            match proxy
                .add_guarded(
                    record.id,
                    bind_addr,
                    pf.host_port,
                    guest_ip,
                    pf.guest_port,
                    Arc::clone(&self.active_sessions),
                )
                .await
            {
                Ok(_) => bound = true,
                Err(e) => {
                    warn!(
                        vm = %record.name,
                        host_port = pf.host_port,
                        error = %e,
                        "failed to bind resume listener; suspended VM will not auto-resume on this port"
                    );
                    failed.push((pf.host_port, e));
                }
            }
        }
        if bound {
            self.resume_listeners
                .lock()
                .entry(record.id)
                .or_default()
                .push(Box::new(proxy));
        }
        failed
    }

    /// Whether a userspace listener serves this VM's `host_port`, so that a
    /// connection to it wakes the VM if it is suspended.
    #[cfg(feature = "linux-net")]
    pub(crate) fn has_resume_listener(&self, id: Uuid, host_port: u16) -> bool {
        self.resume_listeners
            .lock()
            .get(&id)
            .is_some_and(|listeners| listeners.iter().any(|l| l.serves(id, host_port)))
    }

    /// Close the resume listeners of a VM, except those on the host ports in
    /// `keep`, handing connections that already queued on them to a relay
    /// first. Without this the host ports stay bound and keep accepting
    /// connections for a VM they can no longer wake.
    #[cfg(feature = "linux-net")]
    pub(crate) fn close_resume_listeners(&self, id: Uuid, keep: &[u16]) {
        let mut resume_listeners = self.resume_listeners.lock();
        if let Some(listeners) = resume_listeners.get_mut(&id) {
            listeners.retain(|listener| listener.drain_and_close(id, keep));
            if listeners.is_empty() {
                resume_listeners.remove(&id);
            }
        }
    }

    /// Test-only: how many resume listener proxies are registered for `id`.
    #[cfg(all(test, feature = "linux-net"))]
    pub(crate) fn resume_listeners_for_test(&self, id: Uuid) -> usize {
        self.resume_listeners.lock().get(&id).map_or(0, Vec::len)
    }

    /// Take over a save or restore of `id` that has been waiting on the
    /// backend past the stuck threshold. The caller then takes the name lock,
    /// which the interrupted operation releases, and calls
    /// [`Self::finish_taken_over`] under it.
    pub(crate) fn take_over_stuck_operation(&self, id: Uuid) -> Option<OperationKind> {
        let kind = self.long_ops.take_over(id)?;
        warn!(%id, ?kind, "taking over an operation that the backend never completed");
        Some(kind)
    }

    /// Tear down what an interrupted `kind` of operation left behind. Runs
    /// under the VM's name lock; returns whether anything was torn down. The
    /// checkpoint files stay on disk. A save leaves the VM stopped; a restore
    /// leaves it suspended, as a failed restore does, so the caller must not
    /// treat the VM as stopped.
    ///
    /// A backend whose framework still holds the machine inside the operation
    /// cannot be torn down. The VM then stays in the state the operation left,
    /// is remembered as wedged so a later stop or destroy retries the
    /// teardown and every other operation refuses, and the error says that
    /// only a daemon restart ends it. The record is never marked stopped
    /// while the machine still exists.
    pub(crate) async fn finish_taken_over(
        &self,
        record: &VmRecord,
        kind: OperationKind,
    ) -> Result<bool, CoreError> {
        // The operation may have completed between the interruption and the
        // lock, so only the state the interrupted operation leaves behind is
        // cleaned up.
        let expected = match kind {
            OperationKind::Save => VmLifecycleState::Suspending,
            OperationKind::Restore => VmLifecycleState::Suspended,
        };
        if record.state != expected {
            self.wedged.lock().remove(&record.id);
            return Ok(false);
        }
        match self.vmm.abort_create(record.id).await {
            Ok(()) | Err(husker_vmm::VmmError::VmNotFound(_)) => {}
            Err(husker_vmm::VmmError::Wedged(detail)) => {
                warn!(id = %record.id, name = %record.name, %detail, "VM is wedged in an operation the framework never completed");
                self.wedged.lock().insert(record.id, kind);
                return Err(wedged_error(record));
            }
            Err(error) => {
                return Err(CoreError::Io(format!(
                    "could not tear down '{}' after taking over its stuck operation: {error}",
                    record.name
                )));
            }
        }
        self.wedged.lock().remove(&record.id);
        if kind == OperationKind::Save {
            self.state.mark_vm_stopped(record.id)?;
            self.finish_userdata_interruption(record.id);
        }
        Ok(true)
    }

    /// The operation a VM was found wedged in by an earlier take-over, if any.
    pub(crate) fn wedged_operation(&self, id: Uuid) -> Option<OperationKind> {
        self.wedged.lock().get(&id).copied()
    }

    /// Refuse an operation on a VM that is wedged until the daemon restarts.
    pub(crate) fn ensure_not_wedged(&self, record: &VmRecord) -> Result<(), CoreError> {
        if self.wedged_operation(record.id).is_some() {
            return Err(wedged_error(record));
        }
        Ok(())
    }

    /// Stop admitting saves for the daemon's shutdown.
    pub fn quiesce_suspends(&self) {
        self.suspend_gate.close();
    }

    /// Wait for the saves in flight, at most `grace`, and return how many are
    /// still running. A save that outlives the grace leaves its VM
    /// `suspending` with whatever it wrote; the next start reconciles it.
    pub async fn wait_for_suspends(&self, grace: std::time::Duration) -> usize {
        self.suspend_gate.wait_idle(grace).await
    }

    /// Recover VMs interrupted mid-suspend on a previous daemon run.
    ///
    /// A VM in the transient `"suspending"` state was past its snapshot + manifest
    /// write (so its guest memory may already be freed) when the daemon stopped.
    /// If a complete suspend slot is on disk the VM is resumable, so finish the
    /// transition to `"suspended"`; otherwise the capture never completed and the
    /// memory state is unrecoverable, so fall back to `"stopped"` (the rootfs is
    /// intact, so the VM can be re-run). Returns the number of VMs reconciled.
    /// Call at daemon startup, before serving requests.
    pub async fn reconcile_suspended_vms(&self) -> Result<usize, CoreError> {
        let mut reconciled = 0;
        let mut inspection_error = None;
        for vm in self.state.list_vms()? {
            if vm.state != VmLifecycleState::Suspending {
                continue;
            }
            // A hard crash between the snapshot write and destroy_vm can leave the
            // pre-crash firecracker alive (reparented), still bound to this VM's
            // rootfs/vsock/CID/TAP. Reap it before trusting the slot, so a later
            // resume/fork cannot race a surviving VMM over the same resources.
            // (`reap_orphaned_vmms` does not: it targets running/paused, not
            // suspending.)
            if let Some(pid) = vm.pid
                && reap_vmm_if_orphaned(vm.id, pid)
            {
                warn!(pid, vm = %vm.name, "reaped firecracker orphaned by an interrupted suspend");
            }
            let paths = SnapshotPaths::in_dir(self.suspend_slot_dir(vm.id));
            let slot_complete = match inspect_suspend_slot(&paths, vm.vmm).await {
                Ok(complete) => complete,
                Err(error) => {
                    warn!(vm = %vm.name, %error, "preserving unreadable suspend slot");
                    inspection_error = Some(error);
                    continue;
                }
            };
            let recovered_to = if slot_complete {
                // One statement, keeping an existing anchor: the TTL clock
                // must start with the state change or never.
                self.state.mark_vm_suspended(
                    vm.id,
                    vm.suspended_at.unwrap_or_else(jiff::Timestamp::now),
                )?;
                "suspended"
            } else {
                let _ = tokio::fs::remove_dir_all(self.suspend_slot_dir(vm.id)).await;
                self.state.mark_vm_stopped(vm.id)?;
                "stopped"
            };
            warn!(vm = %vm.name, recovered_to, "reconciled interrupted suspend");
            reconciled += 1;
        }
        inspection_error.map_or(Ok(reconciled), Err)
    }

    /// Inspect source rootfs backups stranded by an interrupted fork. Startup
    /// cannot infer that a former fork has stopped opening the alias merely from
    /// the absence of a registered instance, so both paths are preserved for
    /// reconciliation and the source stays blocked. Returns the number found.
    pub fn inspect_stranded_fork_rootfs(&self) -> usize {
        let vms = match self.state.list_vms() {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "failed to inspect stranded fork sources");
                return 0;
            }
        };
        let mut stranded = 0;
        for vm in vms {
            if let Err(error) = self.require_reconciled_fork_source(&vm) {
                warn!(vm = %vm.name, %error, "preserving stranded fork source until prior holder termination is confirmed");
                stranded += 1;
            }
        }
        stranded
    }

    /// Refuse an operation on a fork source whose disk is still stranded.
    ///
    /// A backup that is still present means a former fork may hold the source
    /// rootfs path as an alias of its clone. Only backends that can fork are
    /// checked: a file of that name beside another backend's disk is not a
    /// fork artifact.
    pub(crate) fn require_reconciled_fork_source(
        &self,
        record: &VmRecord,
    ) -> Result<(), CoreError> {
        if !husker_vmm::Capabilities::for_backend_kind(record.vmm).fork {
            return Ok(());
        }
        let backup = self
            .storage
            .vm_dir(&record.name)
            .join("rootfs.ext4.fork-src-bak");
        match std::fs::symlink_metadata(&backup) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CoreError::Io(format!("inspect fork source backup: {e}"))),
            Ok(_) => Err(CoreError::Io(
                "fork source reconciliation pending; restore the source disk offline \
                 (docs/operations/runbooks.md, \"Fork source reconciliation pending\")"
                    .into(),
            )),
        }
    }

    async fn legacy_fork_restore_target(
        &self,
        record: &VmRecord,
        parent_id: Uuid,
        rootfs: PathBuf,
    ) -> Result<RestoreTarget, CoreError> {
        // An earlier failed abort can still own the parent's alias and lock.
        // Complete that cleanup before trying to acquire the same lock again.
        match self.vmm.vm_info(record.id).await {
            Ok(info)
                if matches!(
                    info.state,
                    husker_vmm::VmState::Failed
                        | husker_vmm::VmState::Creating
                        | husker_vmm::VmState::Stopped
                ) =>
            {
                self.vmm.abort_create(record.id).await?;
            }
            Ok(_) => {
                return Err(CoreError::Io(
                    "legacy fork has a live restore attempt; inspect its runtime before retrying"
                        .into(),
                ));
            }
            Err(husker_vmm::VmmError::VmNotFound(_)) => {}
            Err(error) => return Err(error.into()),
        }
        // The legacy device names its original source. Hold that exact source's
        // lock while loading paused, just as on the original fork operation.
        let parent = match self.state.get_vm(parent_id) {
            Ok(parent) => parent,
            Err(husker_state::StateError::VmNotFound(_)) => {
                return Err(CoreError::InvalidArgument(format!(
                    "legacy fork checkpoint requires original source {parent_id}; restore the matching source from backup or recover files from the child's private disk offline"
                )));
            }
            Err(error) => return Err(error.into()),
        };
        if parent.forked_from.is_some() || parent.id == record.id {
            return Err(CoreError::InvalidArgument(
                "cannot verify the disk path of a nested legacy fork checkpoint; \
                 recover files from the private disk offline"
                    .into(),
            ));
        }
        let guard = self
            .vm_name_lock(&parent.name)
            .try_lock_owned()
            .map_err(|_| {
                CoreError::InvalidArgument(
                    "legacy fork source is busy; retry resume after its operation finishes".into(),
                )
            })?;
        if self.lookup_vm(&parent.name)?.id != parent_id {
            return Err(CoreError::InvalidArgument(
                "legacy fork source identity changed; restore the original source before retrying"
                    .into(),
            ));
        }
        self.require_reconciled_fork_source(&parent)?;
        Ok(RestoreTarget::Fork {
            new_allocation: false,
            id: record.id,
            name: record.name.clone(),
            vcpu_count: record.vcpu_count,
            mem_size_mib: record.mem_size_mib,
            vsock_cid: record.vsock_cid,
            tap_device: record.tap_device.clone().ok_or_else(|| {
                CoreError::InvalidArgument("legacy fork is missing its TAP device".into())
            })?,
            source_rootfs: self.storage.vm_dir(&parent.name).join("rootfs.ext4"),
            fork_rootfs: rootfs,
            source_lock: Arc::new(guard),
        })
    }

    /// Restore a suspended VM in place (same id/IP/CID/MAC).
    ///
    /// When the backend confirms that it cannot load the saved state and the
    /// caller allows it (`allow_cold_boot`), it boots the VM from its disk
    /// instead (reported as [`ResumeOutcome::ColdBooted`]). Every other failure,
    /// and every failure for a caller that may not cold boot, keeps the VM
    /// suspended with its slot and the original error.
    async fn restore_from_suspend(
        &self,
        record: &VmRecord,
        allow_cold_boot: bool,
    ) -> Result<ResumeOutcome, CoreError> {
        self.require_reconciled_fork_source(record)?;
        let slot = self.suspend_slot_dir(record.id);
        let paths = SnapshotPaths::in_dir(&slot);

        let manifest = read_suspend_manifest(&paths).await?;
        let backend = manifest
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if backend != record.vmm.as_str() {
            return Err(CoreError::InvalidArgument(format!(
                "suspend snapshot backend '{backend}' does not match VM backend '{}'",
                record.vmm
            )));
        }

        let bound = checkpoint_binds_fork(record.id, &manifest)?;
        let rootfs = self.storage.vm_dir(&record.name).join("rootfs.ext4");
        let target = if let Some(parent_id) = record.forked_from
            && !bound
        {
            self.legacy_fork_restore_target(record, parent_id, rootfs)
                .await?
        } else {
            RestoreTarget::Resume {
                id: record.id,
                name: record.name.clone(),
                vcpu_count: record.vcpu_count,
                mem_size_mib: record.mem_size_mib,
                vsock_cid: record.vsock_cid,
                private_rootfs: bound.then_some(rootfs),
            }
        };
        self.ensure_accepting_guests(&record.name)?;
        let cold_boot_target = match &target {
            RestoreTarget::Resume { .. } => Some(target.clone()),
            _ => None,
        };
        let restore = self
            .long_ops
            .run(
                record.id,
                OperationKind::Restore,
                self.vmm.restore_vm(&paths, target),
            )
            .await;
        let restored = match restore {
            Err(Abandoned) => {
                return Err(CoreError::Io(format!(
                    "the restore of '{}' was taken over by a stop or destroy",
                    record.name
                )));
            }
            Ok(Ok(restored)) => restored,
            Ok(Err(error)) => {
                // A failed restore can retain the process it spawned, which
                // would refuse every later resume of this UUID. Release it;
                // the VM stays suspended with its snapshot for a retry unless
                // the backend can boot it from its disk.
                if let Err(abort) = self.vmm.abort_create(record.id).await {
                    return Err(CoreError::Io(format!(
                        "resume failed ({error}); restore attempt cleanup pending: {abort}"
                    )));
                }
                // Only the backend's own refusal of the saved state justifies
                // discarding it. A timeout, a registry that still holds the
                // earlier attempt or any other error says nothing about the
                // state, which a later resume may still load.
                let state_is_unusable =
                    matches!(error, husker_vmm::VmmError::SavedStateUnusable(_));
                let Some(target) =
                    cold_boot_target.filter(|_| allow_cold_boot && state_is_unusable)
                else {
                    return Err(error.into());
                };
                // The failed restore can have taken long enough for the daemon
                // to start shutting down. The saved state is still there.
                self.ensure_accepting_guests(&record.name)?;
                return self
                    .cold_boot_after_failed_restore(record, &paths, target, error)
                    .await;
            }
        };
        // The vCPUs already run and the guest may write to its disk, so the
        // row says running before anything else can delay or fail.
        self.publish_running_or_abort(record, restored.pid).await?;

        // A restored realtime clock can retain the snapshot's old wall time.
        // Current agents reconcile it from the host without altering monotonic
        // timers. Keep old snapshots resumable and report unavailable hooks.
        // The agent may not be listening yet right after a restore, so retry
        // the connection until it answers or the window closes.
        let mut guest_ended = false;
        let correction = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut backoff = std::time::Duration::from_millis(10);
            loop {
                let attempt = async {
                    let stream = self
                        .vmm
                        .vsock_connect(record.id, husker_agent_proto::AGENT_VSOCK_PORT)
                        .await?;
                    let mut connection = crate::agent_client::AgentConnection::new(stream)
                        .with_protocol_cache(Arc::clone(&self.guest_protocol_versions), record.id);
                    connection
                        .restore_guest(false, None)
                        .await
                        .map_err(CoreError::Agent)
                }
                .await;
                // A VM the backend does not know will never answer, so only
                // other failures are retried.
                match &attempt {
                    Err(CoreError::Vmm(husker_vmm::VmmError::VmNotFound(_))) | Ok(_) => {
                        break attempt;
                    }
                    // Nor will a guest that has ended.
                    Err(_) if self.guest_has_stopped(record.id).await => {
                        guest_ended = true;
                        break attempt;
                    }
                    Err(_) => {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
                    }
                }
            }
        })
        .await;
        if !matches!(correction, Ok(Ok(true))) {
            if guest_ended || self.guest_has_stopped(record.id).await {
                return Err(self.retire_guest_that_ended_on_restore(record, &slot).await);
            }
            warn!(vm = %record.name, ?correction, "guest wall-clock reconciliation unavailable; use a current guest agent");
        }

        let _ = tokio::fs::remove_dir_all(&slot).await;
        Ok(ResumeOutcome::Restored)
    }

    /// Whether the backend confirms that this VM's guest has ended. A backend
    /// that cannot tell (an unknown VM, a failed inspection, a VM it reports as
    /// `Failed`, no answer in time) is not a confirmation.
    pub(crate) async fn guest_has_stopped(&self, id: Uuid) -> bool {
        matches!(
            self.inspect_guest(id).await,
            Ok(info) if info.state == husker_vmm::VmState::Stopped
        )
    }

    /// The backend's view of a VM, or an error when it does not answer in
    /// time. Callers hold the VM's name lock, which a hypervisor that stopped
    /// answering must not keep.
    async fn inspect_guest(&self, id: Uuid) -> Result<husker_vmm::VmInfo, husker_vmm::VmmError> {
        tokio::time::timeout(GUEST_INSPECTION_TIMEOUT, self.vmm.vm_info(id))
            .await
            .unwrap_or_else(|_| {
                Err(husker_vmm::VmmError::ProcessError(
                    "the backend did not answer in time".into(),
                ))
            })
    }

    /// Record that a guest ended right after its saved state was restored, and
    /// return the error its caller reports.
    ///
    /// The saved state is discarded like after any other restore: the guest ran
    /// and may have written to its disk, which the saved memory then no longer
    /// matches.
    async fn retire_guest_that_ended_on_restore(
        &self,
        record: &VmRecord,
        slot: &std::path::Path,
    ) -> CoreError {
        self.log_guest_failure(
            record.id,
            &record.name,
            "guest stopped right after its saved state was restored",
        )
        .await;
        self.guest_protocol_versions.lock().remove(&record.id);
        // The guest is gone whether or not its row can be updated, so a failed
        // write must not leave its ports bound or its stale memory on disk.
        if let Err(error) = self.release_forwards_of_ended_vm(record.id) {
            warn!(vm = %record.name, %error, "could not release the port forwards of a VM whose guest ended");
        }
        let _ = tokio::fs::remove_dir_all(slot).await;
        let recorded = match self.state.mark_vm_stopped(record.id) {
            Ok(()) => "the VM is now stopped".to_owned(),
            Err(error) => format!("recording the VM as stopped failed: {error}"),
        };
        CoreError::Io(format!(
            "the guest of '{}' stopped right after its saved state was restored; its memory is \
             lost, its disk is kept and {recorded} (the daemon log has the end of the guest \
             console)",
            record.name
        ))
    }

    /// Log what is known about a guest that did not survive a restore: the end
    /// of its serial console shows the guest's side; the VMM state and its own
    /// log show whether the VMM process was still there at all.
    pub(crate) async fn log_guest_failure(&self, id: Uuid, name: &str, reason: &str) {
        let serial = self.runtime_dir.join(self.vmm.serial_log_file(id));
        let vmm_log = self.runtime_dir.join(format!("{id}.boot.log"));
        let vmm_state = crate::fork::describe_vmm_state(self.inspect_guest(id).await);
        warn!(
            vm = %name,
            vmm_state,
            serial_tail = crate::tail_last_lines(&serial, 40).as_deref().unwrap_or("(empty)"),
            vmm_log_tail = crate::tail_last_lines(&vmm_log, 40).as_deref().unwrap_or("(empty)"),
            "{reason}"
        );
    }

    /// Record a VM that the backend just brought up as running. If the write
    /// fails the guest is torn down again: a running guest behind a
    /// `suspended` row would write to its disk while the daemon still
    /// advertises, and may later restore, the old checkpoint.
    async fn publish_running_or_abort(
        &self,
        record: &VmRecord,
        pid: Option<u32>,
    ) -> Result<(), CoreError> {
        self.guest_protocol_versions.lock().remove(&record.id);
        if let Err(error) = self
            .state
            .update_vm_runtime(record.id, VmLifecycleState::Running, pid)
        {
            if let Err(abort) = self.vmm.abort_create(record.id).await {
                warn!(vm = %record.name, %abort, "could not tear down a VM whose running state was not recorded");
            }
            return Err(error.into());
        }
        Ok(())
    }

    /// Boot a VM from its disk after its saved state failed to load. The
    /// failed attempt was already aborted. Applications and in-memory state of
    /// the suspended guest are lost; the caller is told why.
    async fn cold_boot_after_failed_restore(
        &self,
        record: &VmRecord,
        paths: &SnapshotPaths,
        target: RestoreTarget,
        restore_error: husker_vmm::VmmError,
    ) -> Result<ResumeOutcome, CoreError> {
        let booted = match self.vmm.cold_boot_from_snapshot(paths, target).await {
            Ok(booted) => booted,
            Err(husker_vmm::VmmError::Unsupported(_)) => return Err(restore_error.into()),
            Err(boot_error) => {
                let _ = self.vmm.abort_create(record.id).await;
                return Err(CoreError::Io(format!(
                    "resume failed ({restore_error}); cold boot also failed: {boot_error}"
                )));
            }
        };
        let reason = restore_error.to_string();
        warn!(vm = %record.name, %reason, "saved state could not be restored; cold booted from disk");
        self.publish_running_or_abort(record, booted.pid).await?;
        let _ = tokio::fs::remove_dir_all(self.suspend_slot_dir(record.id)).await;
        Ok(ResumeOutcome::ColdBooted { reason })
    }

    /// Resume a paused or suspended VM.
    ///
    /// - `paused`: un-pauses the running VMM process. Pausing never removed
    ///   DNAT or installed a resume listener (see `suspend_vm_locked`), so
    ///   resuming from `paused` touches no networking and is not part of the
    ///   idle-suspend lifecycle: `suspended_at` and the idle timers are left
    ///   untouched.
    /// - `suspended`: restores full VM state from the suspend slot on disk,
    ///   re-adds DNAT, drains and closes any resume listener, and resets both
    ///   idle timers so the woken VM gets a fresh full window.
    /// - `running`: idempotent no-op.
    ///
    /// Returns `true` only for a real `suspended` -> `running` restore;
    /// `paused` -> `running` and the already-running no-op both return
    /// `false`. Callers that bump an "auto-resumed from idle-suspend" metric
    /// should gate on `true` so neither an already-running race nor an
    /// unrelated pause/unpause cycle is miscounted as an idle auto-resume.
    ///
    /// This is the implicit wake used by agent connects, readiness probes and
    /// connection-triggered resumes. It restores the saved state or fails: a
    /// cold boot discards guest memory, which only a caller that can tell the
    /// user (see [`Self::resume_vm_reported`]) may do.
    pub async fn resume_vm(self: &Arc<Self>, name: &str) -> Result<bool, CoreError>
    where
        B: 'static,
    {
        Ok(self.resume_with(name, None, false).await?.transitioned())
    }

    /// [`Self::resume_vm`] for a connection to a forward of one VM. A different
    /// VM that has taken over the name is left alone, and so is a paused VM: a
    /// listener whose kernel rule could not be installed also serves the VM
    /// after its resume, and a connection must not undo an explicit pause.
    #[cfg(feature = "linux-net")]
    async fn resume_vm_with_id(self: &Arc<Self>, name: &str, id: Uuid) -> Result<bool, CoreError>
    where
        B: 'static,
    {
        Ok(self
            .resume_with(name, Some(id), false)
            .await?
            .transitioned())
    }

    /// The explicit resume: says how the VM came back, and boots a VM from its
    /// disk when the backend confirms its saved state cannot be loaded (a
    /// [`ResumeOutcome::ColdBooted`] the caller reports to the user).
    pub async fn resume_vm_reported(
        self: &Arc<Self>,
        name: &str,
    ) -> Result<ResumeOutcome, CoreError>
    where
        B: 'static,
    {
        self.resume_with(name, None, true).await
    }

    async fn resume_with(
        self: &Arc<Self>,
        name: &str,
        expected_id: Option<Uuid>,
        allow_cold_boot: bool,
    ) -> Result<ResumeOutcome, CoreError>
    where
        B: 'static,
    {
        let guard = self.vm_name_lock(name).lock_owned().await;
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        // A disconnected client or timed-out readiness probe must not strand
        // the restored process or an aliased legacy source disk.
        self.run_to_completion("resume", name, async move {
            let _guard = guard;
            core.resume_vm_locked(&owned_name, expected_id, allow_cold_boot)
                .await
        })
        .await
    }

    async fn resume_vm_locked(
        &self,
        name: &str,
        expected_id: Option<Uuid>,
        allow_cold_boot: bool,
    ) -> Result<ResumeOutcome, CoreError> {
        info!(%name, "resuming VM");
        self.ensure_accepting_guests(name)?;
        let record = self.lookup_vm(name)?;
        if expected_id.is_some_and(|id| id != record.id) {
            return Err(CoreError::VmNotFound(format!(
                "{name}: another VM now has this name"
            )));
        }
        self.ensure_not_wedged(&record)?;
        self.require_reconciled_fork_source(&record)?;
        self.ensure_vm_is_not_pool_template(&record)?;
        // Only a "suspended" restore removed DNAT and installed resume
        // listeners (see `suspend_vm_locked`); a "paused" VM never touched
        // networking, so its resume must not either, and it is not part of
        // the idle-suspend lifecycle (no `suspended_at` to clear, no idle
        // timers to reset).
        let restoring_from_suspend = record.state == VmLifecycleState::Suspended;
        let mut outcome = ResumeOutcome::Unpaused;
        match record.state {
            // A forwarded connection waits for a paused guest, as it does when
            // a kernel rule serves the forward.
            VmLifecycleState::Paused if expected_id.is_some() => {
                debug!(%name, "VM is paused; a connection does not resume it");
                return Ok(ResumeOutcome::AlreadyRunning);
            }
            VmLifecycleState::Paused => {
                self.resume_paused_guest(&record).await?;
                self.state
                    .update_vm_state(record.id, VmLifecycleState::Running)?;
            }
            VmLifecycleState::Suspended => {
                // The guest must never run with its TAP disconnected or its
                // egress policy missing: a host reboot drops both while the
                // snapshot survives, and the startup restore can fail. Restore
                // the network first; a failure keeps the VM suspended.
                #[cfg(feature = "linux-net")]
                self.restore_suspended_vm_network(&record).await?;
                outcome = self.restore_from_suspend(&record, allow_cold_boot).await?;
            }
            VmLifecycleState::Running => {
                debug!(%name, "VM already running; resume is a no-op");
                return Ok(ResumeOutcome::AlreadyRunning);
            }
            _ => {
                return Err(CoreError::InvalidState {
                    name: name.into(),
                    actual: record.state.to_string(),
                    expected: "paused or suspended".into(),
                });
            }
        }

        if restoring_from_suspend {
            #[cfg(feature = "linux-net")]
            {
                let forwards = self
                    .state
                    .list_port_forwards_for_vm(record.id)
                    .unwrap_or_default();
                // Re-add DNAT before draining the resume listener, so new
                // connections use the kernel path while ones already queued on
                // the userspace listener are still relayed. A forward whose
                // rule cannot be installed keeps its listener, which relays to
                // the running guest just as well.
                let mut without_rule = Vec::new();
                for pf in &forwards {
                    if let (Some(tap), Some(gip)) =
                        (record.tap_device.as_deref(), record.guest_ip.as_deref())
                        && let Ok(gip) = gip.parse()
                        && let Err(error) = self
                            .host_network
                            .add_port_forward(
                                pf.host_port,
                                gip,
                                pf.guest_port,
                                tap,
                                &self.bridge_name,
                            )
                            .await
                    {
                        warn!(
                            vm = %name,
                            host_port = pf.host_port,
                            %error,
                            served = self.has_resume_listener(record.id, pf.host_port),
                            "could not install the rule of a port forward; adding the forward again retries it"
                        );
                        without_rule.push(pf.host_port);
                    }
                }
                self.close_resume_listeners(record.id, &without_rule);
                // Drop stale counter baselines: the DNAT rules were just
                // recreated at 0, so any pre-suspend baseline is invalid.
                // Clear this VM's comment keys so the next tick re-baselines
                // instead of comparing new(small) against old(large) and
                // missing traffic.
                {
                    let mut nc = self.network_counters.lock();
                    for pf in &forwards {
                        if let Some(tap) = record.tap_device.as_deref() {
                            nc.remove(&format!("husker-pf:{tap}:{}", pf.host_port));
                        }
                    }
                }
            }

            // Reset idle timers so the woken VM gets a fresh full window
            // (in-memory + the DB mirror, so the fallback in idle_for is also
            // fresh if the maps are ever lost).
            let now = std::time::Instant::now();
            self.control_plane_last_active.lock().insert(record.id, now);
            self.network_last_active.lock().insert(record.id, now);
            let _ = self
                .state
                .touch_last_activity(record.id, jiff::Timestamp::now());
            self.state.set_suspended_at(record.id, None)?;
        }

        Ok(outcome)
    }
}

/// Connects to a VM's address on behalf of a client of one of its forwards.
///
/// The connection is made after the wake released the VM's name lock, so the
/// VM can be destroyed and its address leased to another VM in between. An
/// address stays leased for as long as the VM's record holds it, so checking
/// the record after connecting tells whose guest answered.
#[cfg(feature = "linux-net")]
pub(crate) struct VmAddressDialer<B: VmmBackend> {
    pub(crate) core: Arc<HuskerCore<B>>,
    pub(crate) vm_id: Uuid,
}

#[cfg(feature = "linux-net")]
impl<B: VmmBackend> Clone for VmAddressDialer<B> {
    fn clone(&self) -> Self {
        Self {
            core: Arc::clone(&self.core),
            vm_id: self.vm_id,
        }
    }
}

#[cfg(feature = "linux-net")]
impl<B: VmmBackend + 'static> GuestDialer for VmAddressDialer<B> {
    type Stream = tokio::net::TcpStream;

    async fn dial(
        &self,
        guest_ip: std::net::Ipv4Addr,
        guest_port: u16,
    ) -> std::io::Result<Self::Stream> {
        let stream = crate::port_proxy::DirectIpDialer
            .dial(guest_ip, guest_port)
            .await?;
        let record = self
            .core
            .state
            .get_vm(self.vm_id)
            .map_err(std::io::Error::other)?;
        if record.guest_ip != Some(guest_ip.to_string()) {
            return Err(std::io::Error::other(
                "the VM no longer has the address of this forward",
            ));
        }
        Ok(stream)
    }
}

/// How a resume brought the VM back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// The VM was already running; nothing changed.
    AlreadyRunning,
    /// A paused VM was un-paused.
    Unpaused,
    /// A suspended VM was restored from its saved state.
    Restored,
    /// The saved state could not be loaded, so the VM was booted from its
    /// disk. Guest memory and running processes were lost.
    ColdBooted {
        /// Why the saved state could not be restored.
        reason: String,
    },
}

impl ResumeOutcome {
    /// True when the VM left the `suspended` state (restored or cold booted).
    pub fn transitioned(&self) -> bool {
        matches!(self, Self::Restored | Self::ColdBooted { .. })
    }
}

/// Only confirmed absence permits recovery to discard an incomplete capture.
///
/// The files a complete slot holds follow from the VM's backend as recorded in
/// the state database, never from the manifest: an unreadable manifest must not
/// make a complete slot of one layout look incomplete under another.
async fn inspect_suspend_slot(
    paths: &SnapshotPaths,
    vmm: husker_vmm::BackendKind,
) -> Result<bool, CoreError> {
    let exists = |path: &PathBuf| {
        let path = path.clone();
        async move {
            tokio::fs::try_exists(&path)
                .await
                .map_err(|e| CoreError::Io(format!("inspect suspend slot {}: {e}", path.display())))
        }
    };
    if !exists(&paths.manifest).await? {
        return Ok(false);
    }
    // Apple VZ saves one state file plus its configuration; the others save
    // guest memory and device state separately.
    let required = if vmm == husker_vmm::BackendKind::AppleVz {
        [&paths.vmstate, &paths.config]
    } else {
        [&paths.memory, &paths.vmstate]
    };
    let mut complete = true;
    for path in required {
        complete &= exists(path).await?;
    }
    Ok(complete)
}

pub(super) async fn read_suspend_manifest(
    paths: &SnapshotPaths,
) -> Result<serde_json::Value, CoreError> {
    let bytes = tokio::fs::read(&paths.manifest)
        .await
        .map_err(|e| CoreError::Io(format!("read suspend manifest: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| CoreError::InvalidArgument(format!("invalid suspend manifest: {e}")))
}

pub(super) fn checkpoint_binds_fork(
    id: Uuid,
    manifest: &serde_json::Value,
) -> Result<bool, CoreError> {
    match manifest.get("fork_rootfs_owner") {
        None => Ok(false),
        Some(value) if value.as_str().and_then(|s| Uuid::parse_str(s).ok()) == Some(id) => Ok(true),
        Some(_) => Err(CoreError::InvalidArgument(
            "suspend manifest's fork root disk owner does not match the VM".into(),
        )),
    }
}

/// The error for a VM that a hypervisor operation holds until the daemon
/// restarts.
fn wedged_error(record: &VmRecord) -> CoreError {
    CoreError::InvalidState {
        name: record.name.clone(),
        actual: "held by a save or restore that the hypervisor never completed; restart the daemon to end it".into(),
        expected: "a VM the host can tear down".into(),
    }
}

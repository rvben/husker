//! Periodic reclamation of host resources leaked by crashed VMs.
//!
//! When a guest crashes, [`HuskerCore::refresh_vm_liveness`] marks the VM
//! `stopped` but does not release its TAP device, nftables port-forward rules,
//! or /30 IP - those are freed only by an explicit destroy. On a long-running
//! daemon these leak. This sweep releases them for genuinely-abandoned VMs while
//! keeping the stopped record (with its network fields cleared) visible in
//! `husker list`.
//!
//! Deliberately NOT run in the liveness read path: an earlier read-path attempt
//! cleared `guest_ip` on every liveness-detected stop, breaking the contract
//! that a just-stopped VM retains its network identity. The sweep runs only
//! against VMs abandoned past a grace period, in a dedicated task.

// The predicate is used by the linux-net sweep below and by the tests. On a
// macOS build (no linux-net) there are no host-network leaks to reclaim, so it
// is intentionally absent there rather than silenced with `allow(dead_code)`.
#[cfg(any(feature = "linux-net", test))]
use husker_state::VmRecord;
#[cfg(test)]
use husker_state::{BackendKind, BootKind, NetworkMode, VmLifecycleState};

/// Whether a VM is a reclaimable resource leak: a genuinely-abandoned stopped
/// VM still holding host network resources.
///
/// Excludes service instances (the reconciler owns those), suspended VMs (they
/// keep TAP/IP for resume), and VMs stopped more recently than `grace` (so a
/// user about to inspect or replace a just-crashed VM is not surprised).
/// `now - updated_at` approximates the stopped-for duration: `update_vm_state`
/// stamps `updated_at` on the stop and nothing mutates a stopped VM afterward.
#[cfg(any(feature = "linux-net", test))]
pub(crate) fn is_reclaimable_leak(
    vm: &VmRecord,
    now: jiff::Timestamp,
    grace: jiff::SignedDuration,
) -> bool {
    let terminal = vm.state.is_terminal();
    let standalone = vm.service_id.is_none();
    let not_suspended = vm.suspended_at.is_none();
    let holds_resources = vm.tap_device.is_some() || vm.guest_ip.is_some() || vm.host_ip.is_some();
    let stopped_long_enough = now.duration_since(vm.updated_at) >= grace;
    terminal && standalone && not_suspended && holds_resources && stopped_long_enough
}

/// Whether a terminal VM still owns host resources that must be released before
/// the daemon removes its Linux bridge. Unlike the periodic crash-reclaim
/// policy, shutdown has no grace period and includes service instances because
/// their reconciler has already stopped. Suspended VMs remain excluded: their
/// network identity is part of the durable suspend slot contract.
#[cfg(any(feature = "linux-net", test))]
pub(crate) fn is_stopped_reclaimable(vm: &VmRecord) -> bool {
    let terminal = vm.state.is_terminal();
    let not_suspended = vm.suspended_at.is_none();
    let holds_resources = vm.tap_device.is_some() || vm.guest_ip.is_some() || vm.host_ip.is_some();
    terminal && not_suspended && holds_resources
}

#[cfg(feature = "linux-net")]
impl<B: husker_vmm::VmmBackend> super::HuskerCore<B> {
    /// Release leaked host resources (TAP, nftables port forwards, /30 IP) for
    /// every abandoned crashed VM past `grace`, clearing the record's network
    /// fields but keeping the stopped record. Returns the number reclaimed.
    ///
    /// Mirrors the network-release half of `destroy_vm_locked` without removing
    /// the VMM/record/rootfs, so a subsequent same-name re-create still replaces
    /// the record cleanly (its cleared fields make the destroy-on-replace a
    /// no-op, so nothing is double-released).
    pub async fn reclaim_abandoned_vms(&self, grace_secs: u64) -> usize {
        let grace = jiff::SignedDuration::from_secs(grace_secs as i64);
        let now = jiff::Timestamp::now();
        self.reclaim_vm_network_resources(
            |vm| is_reclaimable_leak(vm, now, grace),
            ReclaimReason::Abandoned,
        )
        .await
    }

    /// Release the host networking of every stopped VM. Normal `stop` keeps
    /// network identity for a grace period; daemon shutdown cannot, because the
    /// bridge is about to be removed. The VM rows remain visible as stopped
    /// while their TAP/IP/forward fields are cleared.
    ///
    /// A VM whose name is still locked is skipped: whatever holds it outlasted
    /// shutdown's wait for operations. The daemon calls this again at startup
    /// for what a shutdown skipped or a crash left behind.
    pub async fn reclaim_stopped_vms(&self) -> usize {
        self.reclaim_vm_network_resources(is_stopped_reclaimable, ReclaimReason::Stopped)
            .await
    }

    async fn reclaim_vm_network_resources(
        &self,
        eligible: impl Fn(&VmRecord) -> bool,
        reason: ReclaimReason,
    ) -> usize {
        use tracing::{info, warn};

        let vms = match self.state.list_vms() {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "failed to list VMs for network resource reclamation");
                return 0;
            }
        };

        let mut reclaimed = 0;
        for vm in vms {
            if !eligible(&vm) {
                continue;
            }
            // Hold the per-VM name lock so a concurrent create/destroy/replace of
            // the same name cannot race the resource release.
            let lock = self.vm_name_lock(&vm.name);
            let _guard = match reason {
                ReclaimReason::Abandoned => lock.lock_owned().await,
                ReclaimReason::Stopped => match lock.try_lock_owned() {
                    Ok(guard) => guard,
                    Err(_) => {
                        warn!(name = %vm.name, "reclaim: stopped VM is busy; its host resources are left to the next start");
                        continue;
                    }
                },
            };
            // Re-read under the lock: the VM may have been replaced (new id) or
            // resumed between listing and locking.
            let current = match self.state.get_vm(vm.id) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if !eligible(&current) {
                continue;
            }

            let forwards = self
                .state
                .list_port_forwards_for_vm(current.id)
                .unwrap_or_default();
            if let Err(error) = self.release_vm_host_network(&current).await {
                warn!(name = %current.name, %error, "reclaim: host cleanup failed; retained ownership for retry");
                continue;
            }
            if let Some(ref tap) = current.tap_device {
                let mut nc = self.network_counters.lock();
                for pf in &forwards {
                    nc.remove(&format!("husker-pf:{tap}:{}", pf.host_port));
                }
            }
            if let Err(e) = self.state.delete_port_forwards_for_vm(current.id) {
                warn!(name = %current.name, error = %e, "reclaim: delete port-forward rows failed");
            }
            let cleared = self
                .retire_address_owner(crate::host_resources::guest_address(&current), || {
                    self.state.clear_vm_network_resources(current.id)
                });
            if let Err(e) = cleared {
                warn!(name = %current.name, error = %e, "reclaim: clear network fields failed");
                continue;
            }
            match reason {
                ReclaimReason::Abandoned => {
                    info!(name = %current.name, "reclaimed host resources from abandoned crashed VM");
                }
                ReclaimReason::Stopped => {
                    info!(name = %current.name, "released the host resources of a stopped VM");
                }
            }
            reclaimed += 1;
        }
        reclaimed
    }
}

#[cfg(feature = "linux-net")]
#[derive(Clone, Copy)]
enum ReclaimReason {
    Abandoned,
    Stopped,
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// A fully-populated running VM record; tests tweak only the fields under
    /// test. Mirrors the shape of the production record so field additions
    /// surface here.
    fn base_vm() -> VmRecord {
        let now = jiff::Timestamp::now();
        VmRecord {
            id: Uuid::new_v4(),
            name: "vm".into(),
            state: VmLifecycleState::Stopped,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
            tap_device: Some("tap-vm".into()),
            host_ip: Some("192.0.2.1".into()),
            guest_ip: Some("192.0.2.2".into()),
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

    const GRACE: jiff::SignedDuration = jiff::SignedDuration::from_secs(300);

    /// A stopped VM whose resources were leaked long ago is reclaimable.
    fn stopped_long_ago() -> VmRecord {
        let mut vm = base_vm();
        vm.updated_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(600);
        vm
    }

    #[test]
    fn abandoned_stopped_vm_is_reclaimable() {
        assert!(is_reclaimable_leak(
            &stopped_long_ago(),
            jiff::Timestamp::now(),
            GRACE
        ));
    }

    #[test]
    fn failed_state_is_also_reclaimable() {
        let mut vm = stopped_long_ago();
        vm.state = VmLifecycleState::Failed;
        assert!(is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE));
    }

    #[test]
    fn running_or_paused_vm_is_never_reclaimed() {
        for state in ["running", "paused", "creating", "suspended"] {
            let mut vm = stopped_long_ago();
            vm.state = state.parse().expect("test fixture uses a known VM state");
            assert!(
                !is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE),
                "state {state} must not be reclaimed"
            );
        }
    }

    #[test]
    fn recently_stopped_vm_is_within_grace() {
        let mut vm = base_vm();
        vm.updated_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60); // < 300s grace
        assert!(!is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE));
    }

    #[test]
    fn exactly_at_grace_boundary_is_reclaimable() {
        let now = jiff::Timestamp::now();
        let mut vm = base_vm();
        vm.updated_at = now - GRACE; // now - updated_at == grace, `>=` holds
        assert!(is_reclaimable_leak(&vm, now, GRACE));
    }

    #[test]
    fn service_instance_is_left_to_the_reconciler() {
        let mut vm = stopped_long_ago();
        vm.service_id = Some(Uuid::new_v4());
        assert!(!is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE));
    }

    #[test]
    fn shutdown_reclaims_recent_and_service_vm_resources() {
        let mut vm = base_vm();
        vm.service_id = Some(Uuid::new_v4());
        assert!(is_stopped_reclaimable(&vm));
    }

    #[test]
    fn shutdown_does_not_reclaim_running_or_suspended_vm_resources() {
        for state in ["running", "paused", "suspended"] {
            let mut vm = base_vm();
            vm.state = state.parse().expect("test fixture uses a known VM state");
            if state == "suspended" {
                vm.suspended_at = Some(jiff::Timestamp::now());
            }
            assert!(!is_stopped_reclaimable(&vm), "state {state}");
        }
    }

    #[test]
    fn suspended_vm_keeps_its_resources_for_resume() {
        let mut vm = stopped_long_ago();
        vm.suspended_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(600));
        assert!(!is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE));
    }

    #[test]
    fn vm_without_host_resources_has_nothing_to_reclaim() {
        let mut vm = stopped_long_ago();
        vm.tap_device = None;
        vm.host_ip = None;
        vm.guest_ip = None;
        assert!(!is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE));
    }

    #[test]
    fn a_lingering_guest_ip_alone_is_still_reclaimable() {
        let mut vm = stopped_long_ago();
        vm.tap_device = None;
        vm.host_ip = None;
        // guest_ip still set -> the IP allocation is leaked.
        assert!(is_reclaimable_leak(&vm, jiff::Timestamp::now(), GRACE));
    }
}

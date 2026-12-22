use super::*;

/// The error for a host port whose userspace listener could not be bound.
fn listener_bind_error(host_port: u16, error: &std::io::Error) -> CoreError {
    match error.kind() {
        std::io::ErrorKind::AddrInUse => CoreError::PortForwardConflict(host_port),
        std::io::ErrorKind::PermissionDenied => CoreError::PortForwardDenied(host_port),
        _ => CoreError::Io(error.to_string()),
    }
}

/// No guest service can listen on port 0, so a forward to it never works.
fn validate_guest_port(guest_port: u16) -> Result<(), CoreError> {
    if guest_port == 0 {
        return Err(CoreError::InvalidArgument(
            "guest port must be between 1 and 65535".into(),
        ));
    }
    Ok(())
}

/// A forward belongs to a VM identity, never to a guest-reported IP address.
/// Weak ownership avoids a cycle from core -> proxy -> dialer -> core.
#[cfg(not(feature = "linux-net"))]
struct AgentTunnelDialer<B: VmmBackend> {
    core: std::sync::Weak<HuskerCore<B>>,
    vm_id: Uuid,
    name: String,
}

#[cfg(not(feature = "linux-net"))]
impl<B: VmmBackend> Clone for AgentTunnelDialer<B> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            vm_id: self.vm_id,
            name: self.name.clone(),
        }
    }
}

#[cfg(not(feature = "linux-net"))]
impl<B: VmmBackend + 'static> crate::port_proxy::GuestDialer for AgentTunnelDialer<B> {
    type Stream = crate::agent_client::AgentTunnel<B::VsockStream>;

    async fn dial(
        &self,
        _guest_ip: std::net::Ipv4Addr,
        port: u16,
    ) -> std::io::Result<Self::Stream> {
        use std::io::{Error, ErrorKind};
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let core = self
                .core
                .upgrade()
                .ok_or_else(|| Error::new(ErrorKind::NotConnected, "VM controller stopped"))?;
            let _guard = core.vm_name_lock(&self.name).lock_owned().await;
            let vm = core.lookup_vm(&self.name).map_err(Error::other)?;
            if vm.id != self.vm_id || vm.state != VmLifecycleState::Running {
                return Err(Error::new(
                    ErrorKind::NotConnected,
                    "forward's VM instance is no longer running",
                ));
            }
            let session = core.begin_session(self.vm_id);
            core.note_activity(self.vm_id);
            // The backend dials the captured VM ID, so a concurrent stop or
            // name replacement cannot redirect it. Do not serialize slow
            // agent handshakes with other connections or lifecycle operations.
            drop(_guard);
            let stream = core
                .vmm
                .vsock_connect(self.vm_id, husker_agent_proto::AGENT_VSOCK_PORT)
                .await
                .map_err(Error::other)?;
            crate::agent_client::AgentConnection::new(stream)
                .with_session_guard(session)
                .tunnel(port)
                .await
                .map_err(Error::other)
        })
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "guest tunnel connection timed out"))?
    }
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Fill guest_ip for a running EFI-boot VM that does not have one yet.
    ///
    /// Attempts vsock connect (1-second timeout) then a GuestInfo request
    /// (1-second timeout) - at most 2 seconds per call in the worst case.
    /// Persists on success. Never fails the read - any error or timeout is
    /// silently discarded (debug! at most).
    ///
    /// Boot modes "efi" (VZ cloud images) and "macos" (VZ macOS guests) get a
    /// DHCP-assigned guest IP that is not known at creation time. On Linux, boot
    /// mode is always direct or UEFI, so this function is a no-op.
    pub(crate) async fn discover_guest_ip(&self, vm: &mut VmRecord) {
        if vm.guest_ip.is_some()
            || vm.state != VmLifecycleState::Running
            || !vm.boot_mode.learns_guest_ip_from_agent()
        {
            return;
        }

        let connect_result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            self.vmm
                .vsock_connect(vm.id, husker_agent_proto::AGENT_VSOCK_PORT),
        )
        .await;

        let stream = match connect_result {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!(name = %vm.name, error = %e, "discover_guest_ip: vsock connect failed");
                return;
            }
            Err(_) => {
                debug!(name = %vm.name, "discover_guest_ip: vsock connect timed out");
                return;
            }
        };

        let mut conn = crate::agent_client::AgentConnection::new(stream);
        let info_result =
            tokio::time::timeout(std::time::Duration::from_secs(1), conn.guest_info()).await;

        let info = match info_result {
            Ok(Ok(i)) => i,
            Ok(Err(e)) => {
                debug!(name = %vm.name, error = %e, "discover_guest_ip: GuestInfo request failed");
                return;
            }
            Err(_) => {
                debug!(name = %vm.name, "discover_guest_ip: GuestInfo request timed out");
                return;
            }
        };

        let Some(ip) = info.ipv4.into_iter().next() else {
            debug!(name = %vm.name, "discover_guest_ip: agent returned no IPv4 addresses");
            return;
        };

        // The agent's reported address is untrusted guest input. Check it against
        // the host's own interfaces before persisting, so a compromised guest
        // cannot point the VM's port forwards at the host's services or at an
        // address outside the links a VM can sit on. A report that cannot be
        // checked is dropped; the next read asks the agent again.
        let parsed = match ip.parse::<std::net::Ipv4Addr>() {
            Ok(addr) => {
                let host_links = match host_ipv4_links() {
                    Ok(links) => links,
                    Err(e) => {
                        warn!(name = %vm.name, reported = %addr, error = %e, "discover_guest_ip: cannot list the host's interfaces to check the reported guest IP; ignoring it");
                        return;
                    }
                };
                match check_guest_ip(&addr, &host_links) {
                    Ok(()) => addr,
                    Err(reason) => {
                        warn!(name = %vm.name, reported = %addr, %reason, "discover_guest_ip: agent reported an untrustworthy guest IP; ignoring");
                        return;
                    }
                }
            }
            Err(e) => {
                warn!(name = %vm.name, reported = %ip, error = %e, "discover_guest_ip: agent reported an unparseable IPv4; ignoring");
                return;
            }
        };

        let canonical = parsed.to_string();
        if let Err(e) = self.state.update_vm_guest_ip(vm.id, &canonical) {
            warn!(name = %vm.name, error = %e, "discover_guest_ip: failed to persist guest IP");
        }
        vm.guest_ip = Some(canonical);
    }

    /// Refresh a persisted VM record against the backend's live process view.
    ///
    /// The backend's `vm_info` performs the actual liveness check (`try_wait`,
    /// which also reaps a child that exited on its own, e.g. a guest-initiated
    /// `poweroff`/`reboot`). When the DB says running/paused but the backend
    /// reports the guest ended, or no longer tracks the VM at all, the record is
    /// marked stopped in state and the updated record is returned. Errors
    /// persisting the state are logged, not fatal: the caller still sees the
    /// corrected in-memory record.
    ///
    /// A backend that cannot tell (a failed or timed-out inspection, a VM it
    /// reports as `Failed`) leaves the record alone. A stopped VM cannot be
    /// started again, so a slow answer must not turn a live guest into one.
    ///
    /// Platform scope: Firecracker and QEMU backends detect process exit via
    /// `try_wait` on the child process. The Apple VZ backend queries the live
    /// `VZVirtualMachine.state()` on the VM's dispatch queue so guest-initiated
    /// shutdown (poweroff, kernel panic) is also detected on macOS.
    pub async fn refresh_vm_liveness(&self, vm: &VmRecord) -> VmRecord {
        if !vm.state.is_live() {
            return vm.clone();
        }
        match self.vmm.vm_info(vm.id).await {
            Ok(info) if info.state == VmState::Stopped => {}
            // Backend does not track this VM (e.g. process reaped or daemon
            // restarted): it is not running.
            Err(husker_vmm::VmmError::VmNotFound(_)) => {}
            Ok(info) => {
                if info.state == VmState::Failed {
                    warn!(name = %vm.name, "the backend cannot tell whether the VM still runs; keeping its state");
                }
                return vm.clone();
            }
            Err(error) => {
                warn!(name = %vm.name, %error, "could not inspect the VM; keeping its state");
                return vm.clone();
            }
        }
        let mut updated = vm.clone();
        updated.state = VmLifecycleState::Stopped;
        updated.pid = None;
        // The row and the forwards change together under the name lock, so a
        // forward being added or removed never sees one without the other. An
        // operation that holds the lock may take minutes and a read must not
        // wait for it: that operation, or the next read, records the end.
        let Ok(_guard) = self.vm_name_lock(&vm.name).try_lock_owned() else {
            debug!(name = %vm.name, "VM process is gone; an operation in progress owns its record");
            // That operation may have published a newer state since the probe,
            // such as a suspend, which ends the process on purpose.
            return match self.state.get_vm(vm.id) {
                Ok(current) if current.updated_at != vm.updated_at => current,
                _ => updated,
            };
        };
        info!(name = %vm.name, "VM process is gone; marking stopped");
        // The probe ran outside the name lock. Stop the row only if it is
        // still the one that was probed; a suspend or resume that published a
        // newer state in the meantime owns it now.
        match self.state.mark_vm_stopped_if_unchanged(vm) {
            Ok(true) => {
                if let Err(error) = self.release_forwards_of_ended_vm(vm.id) {
                    warn!(name = %vm.name, %error, "failed to release the port forwards of a stopped VM");
                }
            }
            Ok(false) => {
                info!(name = %vm.name, "VM changed during the liveness probe; keeping its newer state");
                return self.state.get_vm(vm.id).unwrap_or_else(|_| vm.clone());
            }
            Err(e) => warn!(name = %vm.name, error = %e, "failed to persist stopped state"),
        }
        updated
    }

    /// Add a port forward from a host port to a guest port on a VM.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    #[cfg(feature = "linux-net")]
    pub async fn add_port_forward(
        self: &Arc<Self>,
        name: &str,
        host_port: u16,
        guest_port: u16,
        bind_addr: Option<std::net::IpAddr>,
    ) -> Result<husker_state::PortForwardRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("add port forward", name, async move {
            core.add_port_forward_inner(&owned_name, host_port, guest_port, bind_addr)
                .await
        })
        .await
    }

    #[cfg(feature = "linux-net")]
    async fn add_port_forward_inner(
        self: &Arc<Self>,
        name: &str,
        host_port: u16,
        guest_port: u16,
        bind_addr: Option<std::net::IpAddr>,
    ) -> Result<husker_state::PortForwardRecord, CoreError>
    where
        B: 'static,
    {
        // Port 0 asks the OS to pick a port, which a kernel rule cannot do.
        if host_port == 0 {
            return Err(CoreError::InvalidArgument(
                "host port must be between 1 and 65535".into(),
            ));
        }
        validate_guest_port(guest_port)?;

        let _guard = self.vm_name_lock(name).lock_owned().await;
        let record = self.lookup_vm(name)?;
        // No connection may wake a pool template, so a forward to one would
        // only hold the host port.
        self.ensure_vm_is_not_pool_template(&record)?;

        if record.network != NetworkMode::Nat {
            return Err(CoreError::InvalidArgument(format!(
                "VM '{name}' uses {} networking; port forwards apply to NAT VMs only",
                record.network
            )));
        }

        // The Linux nftables backend exposes forwards on all host interfaces; a
        // specific bind address is not supported here.
        if let Some(addr) = bind_addr
            && !addr.is_unspecified()
        {
            return Err(CoreError::InvalidArgument(format!(
                "--bind {addr} is not supported on the Linux nftables backend; \
                 forwards are reachable on all host interfaces"
            )));
        }

        let guest_ip: std::net::Ipv4Addr = record
            .guest_ip
            .as_deref()
            .ok_or_else(|| CoreError::VmNotFound(format!("{name}: no guest IP")))?
            .parse()
            .map_err(|_| CoreError::VmNotFound(format!("{name}: invalid guest IP")))?;
        let tap_name = record
            .tap_device
            .as_deref()
            .ok_or_else(|| CoreError::VmNotFound(format!("{name}: no TAP device")))?;

        // A suspended guest cannot answer, so its forwards live in userspace
        // resume listeners and the resume installs the kernel rules.
        let suspended = match record.state {
            VmLifecycleState::Suspended => true,
            state if state.is_live() => false,
            // A VM that ended keeps its address until its host resources are
            // reclaimed, but no guest will answer there again.
            state => {
                return Err(CoreError::InvalidState {
                    name: name.into(),
                    actual: state.to_string(),
                    expected: "running, paused or suspended".into(),
                });
            }
        };

        // Idempotent behavior: if this exact forward already exists on this VM,
        // treat it as success, once it is served. Its port may have been held by
        // another process when the VM was suspended, or its kernel rule may have
        // failed to install when the VM was resumed.
        if let Ok(existing) = self.state.list_port_forwards_for_vm(record.id)
            && let Some(found) = existing
                .iter()
                .find(|pf| pf.host_port == host_port && pf.guest_port == guest_port)
        {
            if !suspended {
                let rules = self
                    .host_network
                    .read_all_port_forward_counters(&self.bridge_name)
                    .await?;
                if !rules.contains_key(&format!("husker-pf:{tap_name}:{host_port}")) {
                    self.host_network
                        .add_port_forward(
                            host_port,
                            guest_ip,
                            guest_port,
                            tap_name,
                            &self.bridge_name,
                        )
                        .await?;
                }
                let others: Vec<u16> = existing
                    .iter()
                    .map(|pf| pf.host_port)
                    .filter(|port| *port != host_port)
                    .collect();
                self.close_resume_listeners(record.id, &others);
            } else if record.auto_resume && !self.has_resume_listener(record.id, host_port) {
                self.serve_from_resume_listener(&record, found).await?;
            }
            info!(%name, host_port, guest_port, "port forward already present (no-op)");
            return Ok(found.clone());
        }

        // The row reserves the host port, so it is written first: a port that
        // another forward holds is refused before any rule or listener exists.
        let pf_record = husker_state::PortForwardRecord {
            id: 0,
            vm_id: record.id,
            host_port,
            guest_port,
            protocol: "tcp".into(),
            bind_addr: None,
            created_at: jiff::Timestamp::now(),
        };
        self.state
            .insert_port_forward(&pf_record)
            .map_err(|e| match e {
                husker_state::StateError::PortAlreadyForwarded(port) => {
                    CoreError::PortForwardConflict(port)
                }
                other => CoreError::State(other),
            })?;

        let served = if !suspended {
            self.host_network
                .add_port_forward(host_port, guest_ip, guest_port, tap_name, &self.bridge_name)
                .await
                .map_err(CoreError::from)
        } else if record.auto_resume {
            self.serve_from_resume_listener(&record, &pf_record).await
        } else {
            Ok(())
        };
        // A row left behind would make a retry look like a success.
        if let Err(error) = served {
            if let Err(rollback) = self.state.delete_port_forward(host_port) {
                warn!(%name, host_port, error = %rollback, "failed to remove the row of a port forward that could not be served");
            }
            return Err(error);
        }

        info!(%name, host_port, guest_port, "port forward added");
        Ok(pf_record)
    }

    /// Bind the resume listener of one forward of a suspended VM.
    #[cfg(feature = "linux-net")]
    async fn serve_from_resume_listener(
        self: &Arc<Self>,
        record: &VmRecord,
        forward: &husker_state::PortForwardRecord,
    ) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let unbound = self
            .install_resume_listeners(record, std::slice::from_ref(forward))
            .await;
        match unbound.first() {
            Some((host_port, error)) => Err(listener_bind_error(*host_port, error)),
            None => Ok(()),
        }
    }

    /// Remove a port forward.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    #[cfg(feature = "linux-net")]
    pub async fn remove_port_forward(
        self: &Arc<Self>,
        name: &str,
        host_port: u16,
    ) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("remove port forward", name, async move {
            core.remove_port_forward_inner(&owned_name, host_port).await
        })
        .await
    }

    #[cfg(feature = "linux-net")]
    async fn remove_port_forward_inner(&self, name: &str, host_port: u16) -> Result<(), CoreError> {
        let _guard = self.vm_name_lock(name).lock_owned().await;
        let record = self.lookup_vm(name)?;
        let tap_name = record
            .tap_device
            .as_deref()
            .ok_or_else(|| CoreError::VmNotFound(format!("{name}: no TAP device")))?;

        // Match macOS semantics: only remove a forward owned by this VM.
        // Deleting an unscoped host_port could drop another VM's row and orphan
        // its nftables rule; treat non-owned ports as an idempotent no-op.
        let owned = self
            .state
            .list_port_forwards_for_vm(record.id)?
            .into_iter()
            .any(|pf| pf.host_port == host_port);
        if !owned {
            return Ok(());
        }

        self.host_network
            .remove_port_forward(host_port, tap_name, &self.bridge_name)
            .await?;
        self.state.delete_port_forward(host_port)?;
        // A suspended VM serves the port from a resume listener instead of a
        // kernel rule; left open it would still wake the VM and relay to it.
        {
            let mut resume_listeners = self.resume_listeners.lock();
            if let Some(listeners) = resume_listeners.get_mut(&record.id) {
                listeners.retain(|listener| listener.stop(record.id, host_port));
                if listeners.is_empty() {
                    resume_listeners.remove(&record.id);
                }
            }
        }
        self.network_counters
            .lock()
            .remove(&format!("husker-pf:{tap_name}:{host_port}"));

        info!(%name, host_port, "port forward removed");
        Ok(())
    }

    /// Add a port forward via the userspace proxy (macOS).
    ///
    /// Binds a host TCP listener and relays accepted connections to the guest.
    /// The guest agent connects to guest loopback over vsock; no host-to-guest
    /// IP permission is needed. Guests need a tunnel-capable agent (protocol 5+).
    /// The forward is bound to the running VM instance; it is torn down on stop
    /// or destroy and does not survive a daemon restart.
    #[cfg(not(feature = "linux-net"))]
    pub async fn add_port_forward(
        self: &Arc<Self>,
        name: &str,
        host_port: u16,
        guest_port: u16,
        bind_addr: Option<std::net::IpAddr>,
    ) -> Result<husker_state::PortForwardRecord, CoreError>
    where
        B: 'static,
    {
        validate_guest_port(guest_port)?;
        let _guard = self.vm_name_lock(name).lock_owned().await;
        let record = self.lookup_vm(name)?;
        if record.network != NetworkMode::Nat {
            return Err(CoreError::InvalidArgument(format!(
                "VM '{name}' uses {} networking; port forwards apply to NAT VMs only",
                record.network
            )));
        }
        if record.state != VmLifecycleState::Running {
            return Err(CoreError::InvalidState {
                name: name.into(),
                actual: record.state.to_string(),
                expected: "running".into(),
            });
        }
        let bind = bind_addr.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let bind_str = bind.to_string();

        // Idempotent only when host port, guest port, AND bind address all match
        // an existing forward. A re-add with a different bind on the same host
        // port falls through and is rejected as a conflict by the bind below.
        if let Ok(existing) = self.state.list_port_forwards_for_vm(record.id)
            && let Some(found) = existing.iter().find(|pf| {
                pf.host_port == host_port
                    && pf.guest_port == guest_port
                    && pf.bind_addr.as_deref() == Some(bind_str.as_str())
            })
        {
            return Ok(found.clone());
        }

        let bound = self
            .port_proxy
            .add_with_dialer(
                record.id,
                bind,
                host_port,
                std::net::Ipv4Addr::LOCALHOST,
                guest_port,
                AgentTunnelDialer {
                    core: Arc::downgrade(self),
                    vm_id: record.id,
                    name: name.into(),
                },
            )
            .await
            .map_err(|e| listener_bind_error(host_port, &e))?;

        let pf_record = husker_state::PortForwardRecord {
            id: 0,
            vm_id: record.id,
            host_port: bound,
            guest_port,
            protocol: "tcp".into(),
            bind_addr: Some(bind_str),
            created_at: jiff::Timestamp::now(),
        };
        if let Err(e) = self
            .state
            .insert_port_forward(&pf_record)
            .map_err(|e| match e {
                husker_state::StateError::PortAlreadyForwarded(_) => {
                    CoreError::PortForwardConflict(bound)
                }
                other => CoreError::State(other),
            })
        {
            self.port_proxy.stop(record.id, bound);
            return Err(e);
        }
        info!(%name, host_port = bound, guest_port, "port forward added (userspace proxy)");
        Ok(pf_record)
    }

    /// Remove a port forward (macOS userspace proxy).
    #[cfg(not(feature = "linux-net"))]
    pub async fn remove_port_forward(&self, name: &str, host_port: u16) -> Result<(), CoreError> {
        let _guard = self.vm_name_lock(name).lock_owned().await;
        let record = self.lookup_vm(name)?;
        // Only remove a forward that belongs to this VM. `delete_port_forward`
        // keys on host_port globally, so an unscoped delete could drop another
        // VM's row and orphan its listener. No-op (idempotent) otherwise.
        let owned = self
            .state
            .list_port_forwards_for_vm(record.id)?
            .iter()
            .any(|pf| pf.host_port == host_port);
        if owned {
            self.port_proxy.stop(record.id, host_port);
            self.state.delete_port_forward(host_port)?;
            info!(%name, host_port, "port forward removed (userspace proxy)");
        }
        Ok(())
    }

    /// Close the userspace listeners that serve the forwarded ports of a VM
    /// whose guest has ended.
    ///
    /// On macOS a forward belongs to the running instance, so its row goes too.
    /// On Linux the rows and kernel rules stay until the VM's host resources
    /// are reclaimed.
    pub(crate) fn release_forwards_of_ended_vm(&self, id: Uuid) -> Result<(), CoreError> {
        #[cfg(feature = "linux-net")]
        self.close_resume_listeners(id, &[]);
        #[cfg(not(feature = "linux-net"))]
        {
            self.port_proxy.stop_all(id);
            self.state.delete_port_forwards_for_vm(id)?;
        }
        Ok(())
    }

    /// List port forwards for a VM.
    pub fn list_port_forwards(
        &self,
        name: &str,
    ) -> Result<Vec<husker_state::PortForwardRecord>, CoreError> {
        let record = self.lookup_vm(name)?;
        Ok(self.state.list_port_forwards_for_vm(record.id)?)
    }

    /// The IPv4 resolvers a pinned egress policy admits so the guest can still
    /// resolve names. The policy lives in the bridge-family IPv4 rules, so a
    /// configured resolver that is not an IPv4 address gets no carve-out and
    /// stays denied like any other unlisted destination.
    #[cfg(feature = "linux-net")]
    pub(crate) fn egress_resolvers(&self) -> Vec<Ipv4Addr> {
        self.dns_servers
            .iter()
            .filter_map(|value| value.parse().ok())
            .collect()
    }

    /// Re-install a VM's persisted egress policy on its TAP. Persisted rules
    /// are security state: a policy that no longer parses is an error, never
    /// an empty allow-list.
    #[cfg(feature = "linux-net")]
    pub(crate) async fn apply_persisted_egress_policy(
        &self,
        tap: &str,
        serialized: &str,
    ) -> Result<(), CoreError> {
        let persisted = crate::egress::parse_persisted_rules(serialized)?;
        let rules = crate::egress::net_rules(&persisted);
        self.host_network
            .apply_egress_policy(
                tap,
                &self.bridge_name,
                self.ip_allocator.gateway(),
                &self.egress_resolvers(),
                &rules,
            )
            .await?;
        Ok(())
    }

    /// The bridge a suspended VM's preserved TAP belongs to, or `None` for an
    /// isolated VM that never had one.
    #[cfg(feature = "linux-net")]
    fn suspended_vm_bridge(&self, vm: &VmRecord) -> Result<Option<&str>, CoreError> {
        match vm.network {
            NetworkMode::Isolated => Ok(None),
            NetworkMode::Nat => Ok(Some(self.bridge_name.as_str())),
            NetworkMode::Bridged => {
                self.lan_bridge
                    .as_deref()
                    .map(Some)
                    .ok_or_else(|| CoreError::InvalidState {
                        name: vm.name.clone(),
                        actual: "suspended with bridged networking but no LAN bridge configured"
                            .into(),
                        expected: "a configured LAN bridge".into(),
                    })
            }
        }
    }

    /// Put a suspended VM's host network back the way its snapshot expects it
    /// before the guest runs again: the persisted egress policy on the TAP,
    /// then the TAP enslaved to its bridge. Both steps are idempotent, so this
    /// is safe to run at every daemon start and again on every resume.
    ///
    /// Suspending keeps the TAP so the snapshot resumes with the same network
    /// identity, but deleting the managed bridge at daemon shutdown detaches
    /// it, and a host reboot removes it altogether while the snapshot on disk
    /// survives. A detached TAP is re-enslaved; a vanished one is recreated
    /// under its persisted name so the restore can open it.
    ///
    /// Returns whether the TAP had to be recreated (`false` for an isolated
    /// VM without a TAP, which has no host network). An error means the guest must not run:
    /// the policy is applied before the attach, so a policy failure leaves the
    /// TAP disconnected instead of connected and unfiltered.
    #[cfg(feature = "linux-net")]
    pub(crate) async fn restore_suspended_vm_network(
        &self,
        vm: &VmRecord,
    ) -> Result<bool, CoreError> {
        if self.guest_source_binding && vm.network == NetworkMode::Bridged {
            return Err(CoreError::InvalidArgument(
                "isolated workers refuse bridged networking".into(),
            ));
        }
        let Some(bridge) = self.suspended_vm_bridge(vm)? else {
            // An isolated fork keeps the TAP its snapshot was taken with, but
            // no bridge ever owned it, so only its existence needs restoring.
            return match vm.tap_device.as_deref() {
                Some(tap) => {
                    // The drop goes in first and stays for the TAP's life, so a
                    // resumed fork is isolated whatever state the link is in.
                    self.host_network.isolate_tap(tap).await?;
                    Ok(self.host_network.restore_tap(tap).await?)
                }
                None => Ok(false),
            };
        };
        let tap = vm
            .tap_device
            .as_deref()
            .ok_or_else(|| CoreError::InvalidState {
                name: vm.name.clone(),
                actual: "suspended without a preserved TAP device".into(),
                expected: "suspended with a preserved TAP device".into(),
            })?;
        if let Some(serialized) = vm.egress_policy.as_deref() {
            self.apply_persisted_egress_policy(tap, serialized).await?;
        }
        if self.guest_source_binding {
            let ip = vm
                .guest_ip
                .as_deref()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    CoreError::InvalidArgument(
                        "NAT guest has no valid persisted source address".into(),
                    )
                })?;
            self.host_network
                .bind_guest_source(
                    tap,
                    ip,
                    &husker_net::generate_mac(vm.vsock_cid),
                    self.ip_allocator.gateway(),
                )
                .await?;
        }
        match self.host_network.attach_to_bridge(tap, bridge).await {
            Ok(()) => Ok(false),
            Err(error) if error.is_missing_interface(tap) => {
                info!(
                    name = %vm.name,
                    tap,
                    "preserved TAP of suspended VM is gone; recreating it for the snapshot"
                );
                self.host_network.create_tap(tap).await?;
                if let Err(error) = self.host_network.attach_to_bridge(tap, bridge).await {
                    // A masterless TAP carries no traffic, but it would still
                    // occupy the name on the next attempt.
                    if let Err(cleanup) = self.host_network.delete_tap(tap).await {
                        warn!(name = %vm.name, tap, error = %cleanup, "failed to remove the recreated TAP after its attach failed");
                    }
                    return Err(error.into());
                }
                Ok(true)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Restore the host network of every suspended VM during daemon startup.
    ///
    /// This must run after the managed bridge and nftables tables exist and
    /// before resume listeners or the API become reachable; otherwise a
    /// connect can resume a guest whose network is still disconnected. Each VM
    /// is handled on its own: one whose network cannot be restored is logged
    /// and counted, and its resume repeats the attempt and fails with the real
    /// error, while every other VM and the daemon itself keep going. Only a
    /// state-store failure is fatal, since nothing can be served without it.
    #[cfg(feature = "linux-net")]
    pub async fn restore_suspended_vm_networks(
        &self,
    ) -> Result<SuspendedNetworkRestore, CoreError> {
        let mut summary = SuspendedNetworkRestore::default();
        for vm in self.state.list_vms()? {
            if vm.state != VmLifecycleState::Suspended
                || (vm.network == NetworkMode::Isolated && vm.tap_device.is_none())
            {
                continue;
            }
            match self.restore_suspended_vm_network(&vm).await {
                Ok(recreated) => {
                    summary.restored += 1;
                    if recreated {
                        summary.recreated += 1;
                    }
                }
                Err(error) => {
                    summary.failed += 1;
                    warn!(
                        name = %vm.name,
                        tap = vm.tap_device.as_deref().unwrap_or("-"),
                        error = %error,
                        "failed to restore suspended VM network during startup; its resume will retry and report this error"
                    );
                }
            }
        }
        Ok(summary)
    }

    /// Rebuild nftables port-forward rules from persisted state on startup.
    ///
    /// This closes drift after daemon restarts because `init_nat` recreates the
    /// nftables table while port-forward records remain in SQLite.
    #[cfg(feature = "linux-net")]
    pub async fn reconcile_port_forwards_from_state(&self) -> PortForwardReconcile {
        let vms = match self.state.list_vms() {
            Ok(vms) => vms,
            Err(e) => {
                warn!(error = %e, "failed to list VMs for port-forward reconciliation");
                return PortForwardReconcile::default();
            }
        };

        let mut restored = 0usize;
        let mut skipped_suspended = 0usize;
        for vm in vms {
            if vm.network != NetworkMode::Nat {
                continue;
            }
            if vm.state == VmLifecycleState::Suspended {
                // A suspended VM has no live guest; DNAT would blackhole traffic to a
                // dead IP and bypass the resume listener. Skip; listeners are
                // re-installed separately by `reinstall_resume_listeners`.
                skipped_suspended += 1;
                continue;
            }
            if !vm.state.is_live() {
                // A stopped VM keeps its forwards until its host resources are
                // reclaimed, but no guest answers at its address.
                continue;
            }
            let Some(guest_ip_str) = vm.guest_ip.as_deref() else {
                continue;
            };
            let Some(tap_name) = vm.tap_device.as_deref() else {
                continue;
            };
            let guest_ip: Ipv4Addr = match guest_ip_str.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    warn!(name = %vm.name, guest_ip = %guest_ip_str, "skipping invalid guest IP during reconciliation");
                    continue;
                }
            };

            let forwards = match self.state.list_port_forwards_for_vm(vm.id) {
                Ok(f) => f,
                Err(e) => {
                    warn!(name = %vm.name, error = %e, "failed to list port forwards during reconciliation");
                    continue;
                }
            };

            for pf in forwards {
                match self
                    .host_network
                    .add_port_forward(
                        pf.host_port,
                        guest_ip,
                        pf.guest_port,
                        tap_name,
                        &self.bridge_name,
                    )
                    .await
                {
                    Ok(()) => {
                        restored += 1;
                    }
                    Err(e) => {
                        warn!(
                            name = %vm.name,
                            tap = tap_name,
                            host_port = pf.host_port,
                            guest_port = pf.guest_port,
                            error = %e,
                            "failed to restore port-forward rule"
                        );
                    }
                }
            }
        }
        PortForwardReconcile {
            restored,
            skipped_suspended,
        }
    }

    /// Re-bind userspace resume listeners for `suspended` + `auto_resume` VMs
    /// after a daemon restart.
    ///
    /// `reconcile_port_forwards_from_state` intentionally skips DNAT restore
    /// for `suspended` VMs (see above); without this, a suspended VM that was
    /// relying on a resume listener before the restart would come back up
    /// with neither kernel DNAT nor a userspace listener on its forwarded
    /// ports, so nothing would ever auto-resume it on connect. Call after
    /// `reconcile_port_forwards_from_state` at startup.
    #[cfg(feature = "linux-net")]
    pub async fn reinstall_resume_listeners(self: &Arc<Self>)
    where
        B: 'static,
    {
        let vms = match self.state.list_vms() {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "failed to list VMs for resume-listener reinstall");
                return;
            }
        };
        for vm in vms {
            if vm.network != NetworkMode::Nat
                || vm.state != VmLifecycleState::Suspended
                || !vm.auto_resume
            {
                continue;
            }
            let forwards = self
                .state
                .list_port_forwards_for_vm(vm.id)
                .unwrap_or_default();
            if forwards.is_empty() {
                continue;
            }
            self.install_resume_listeners(&vm, &forwards).await;
        }
    }

    /// No-op on macOS: the userspace port-forward proxy there relays
    /// continuously regardless of VM state and has no separate DNAT/listener
    /// split, so there is nothing to reinstall after a restart.
    #[cfg(not(feature = "linux-net"))]
    pub async fn reinstall_resume_listeners(self: &Arc<Self>) {}
}

use super::*;

/// Everything a fork needs beyond its source and name, resolved before any host
/// resource is allocated.
#[cfg(feature = "linux-net")]
struct ForkPlan<'a> {
    readiness: Option<&'a PoolReadiness>,
    expiration: Option<&'a PendingVmExpiration>,
    network: &'a ForkNetwork,
}

/// The network a fork runs on, decided before it is restored.
#[cfg(feature = "linux-net")]
#[derive(Debug)]
enum ForkNetwork {
    /// Its own address on the NAT bridge, behind `egress_policy` if any.
    Nat { egress_policy: Option<String> },
    /// A TAP that is never attached to a bridge: no route to the internet, the
    /// host's other guests or the LAN. The agent and vsock still work.
    Isolated,
}

#[cfg(feature = "linux-net")]
impl ForkNetwork {
    fn mode(&self) -> NetworkMode {
        match self {
            Self::Nat { .. } => NetworkMode::Nat,
            Self::Isolated => NetworkMode::Isolated,
        }
    }

    fn egress_policy(&self) -> Option<&str> {
        match self {
            Self::Nat { egress_policy } => egress_policy.as_deref(),
            Self::Isolated => None,
        }
    }
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Fork a suspended VM into a new running VM with a fresh host identity.
    ///
    /// Clones the source's rootfs (reflink, copy-on-write), restores a new
    /// Firecracker VM from the source's snapshot (the memory file is mapped
    /// copy-on-write, so the source is untouched), binds it to a freshly
    /// allocated TAP/IP/MAC, and re-homes the guest's network in place via the
    /// agent. The source stays suspended.
    ///
    /// NAT-mode, Firecracker-backed, volume-free sources only. Each fork owns
    /// its disk clone, TAP and vsock socket; multiple forks and the resumed
    /// source can coexist. Attached volumes are rejected because their writable
    /// backing files are outside the rootfs clone. Existing TCP/vsock connections
    /// must reconnect after restore; guest processes and disk state survive.
    ///
    /// The fork finishes (or rolls back) even when the caller stops waiting
    /// for it (see [`Self::run_to_completion`]).
    #[cfg(feature = "linux-net")]
    pub async fn fork_vm(
        self: &Arc<Self>,
        source_name: &str,
        fork_name: &str,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        self.fork_vm_with(source_name, fork_name, ForkOptions::default())
            .await
    }

    /// [`Self::fork_vm`] with per-fork options (lifetime and owner).
    #[cfg(feature = "linux-net")]
    pub async fn fork_vm_with(
        self: &Arc<Self>,
        source_name: &str,
        fork_name: &str,
        options: ForkOptions,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let source = source_name.to_string();
        let fork = fork_name.to_string();
        self.run_to_completion("fork", fork_name, async move {
            core.fork_vm_inner(&source, &fork, None, &options).await
        })
        .await
    }

    /// Lock two VM names without holding either one while waiting for the other.
    ///
    /// Forks of `a` into `b` and of `b` into `a` would each hold what the other
    /// waits for. Lock order alone does not prevent that: the backend keeps a
    /// source's lock after a fork it could not clean up, until an operation
    /// that needs the fork's lock retries the cleanup.
    #[cfg(feature = "linux-net")]
    async fn lock_vm_name_pair(
        &self,
        first: &str,
        second: &str,
    ) -> (
        tokio::sync::OwnedMutexGuard<()>,
        tokio::sync::OwnedMutexGuard<()>,
    ) {
        loop {
            let held = self.vm_name_lock(first).lock_owned().await;
            if let Ok(other) = self.vm_name_lock(second).try_lock_owned() {
                return (held, other);
            }
            drop(held);
            let held = self.vm_name_lock(second).lock_owned().await;
            if let Ok(other) = self.vm_name_lock(first).try_lock_owned() {
                return (other, held);
            }
        }
    }

    #[cfg(feature = "linux-net")]
    pub(super) async fn fork_vm_inner(
        &self,
        source_name: &str,
        fork_name: &str,
        pool: Option<&PoolRecord>,
        options: &ForkOptions,
    ) -> Result<VmRecord, CoreError> {
        info!(%source_name, %fork_name, "forking VM");
        // Validate the caller-supplied fork name before it is used to build any
        // filesystem path (the fork's vm_dir is `data_dir/vms/<fork_name>`, which is
        // deleted and recreated). Without this, an absolute or `..`-laden name escapes
        // the data dir. Every other resource-creation path validates its name; fork
        // must too.
        validate_resource_name("vm", fork_name)?;
        self.ensure_accepting_guests(fork_name)?;
        let expiration =
            self.vm_deadline(options.expires_after_secs, options.owner.clone(), false)?;
        crate::validate_egress_network_contract(
            options.network.as_deref(),
            !options.egress.is_empty(),
        )?;
        if source_name == fork_name {
            return Err(CoreError::InvalidArgument(
                "fork name must differ from the source name".into(),
            ));
        }
        // Serialize forks of the same source (the rootfs alias moves the source's
        // disk aside during load) and guard the new name against a racing create.
        // `src_guard` transfers to the backend before load; it survives a cancelled
        // observer until alias restoration. `_fork_guard` covers this operation.
        let waiting = std::time::Instant::now();
        let (src_guard, _fork_guard) = self.lock_vm_name_pair(source_name, fork_name).await;
        info!(
            source = %source_name,
            fork = %fork_name,
            lock_wait_us = waiting.elapsed().as_micros() as u64,
            "fork name locks acquired"
        );

        let source = self.lookup_vm(source_name)?;
        if let Some(pool) = pool
            && source.id != pool.template_vm_id
        {
            return Err(CoreError::PoolTemplateUnavailable {
                pool: pool.name.clone(),
                template: pool.template_vm_id,
            });
        }
        if source.state != VmLifecycleState::Suspended {
            return Err(CoreError::InvalidState {
                name: source_name.into(),
                actual: source.state.to_string(),
                expected: "suspended".into(),
            });
        }
        if !husker_vmm::Capabilities::for_backend_kind(source.vmm).fork {
            return Err(CoreError::Vmm(husker_vmm::VmmError::Unsupported(format!(
                "backend '{}' does not support fork",
                source.vmm
            ))));
        }
        if source.network != NetworkMode::Nat {
            return Err(CoreError::InvalidArgument(
                "fork is only supported for NAT-mode VMs".into(),
            ));
        }
        // The snapshot embeds the source's writable volume disk, and the fork only
        // clones the rootfs, so a fork would silently share (and corrupt) the
        // source's volume. Reject volume-backed sources.
        if source.volume.is_some() {
            return Err(CoreError::InvalidArgument(
                "cannot fork a VM with an attached volume (the fork would share the \
                 source's writable volume)"
                    .into(),
            ));
        }
        match self.lookup_vm(fork_name) {
            Ok(_) => return Err(CoreError::VmAlreadyExists(fork_name.into())),
            Err(CoreError::VmNotFound(_)) => {}
            Err(error) => return Err(error),
        }

        self.require_reconciled_fork_source(&source)?;
        if source.forked_from.is_some() {
            let paths = SnapshotPaths::in_dir(self.suspend_slot_dir(source.id));
            let manifest = crate::suspend::read_suspend_manifest(&paths).await?;
            if !crate::suspend::checkpoint_binds_fork(source.id, &manifest)? {
                return Err(CoreError::InvalidArgument(
                    "resume and suspend the legacy fork before using it as a fork source".into(),
                ));
            }
        }
        // Validate security state before allocating or restoring any resources.
        if let Some(serialized) = source.egress_policy.as_deref() {
            crate::egress::parse_persisted_rules(serialized)?;
        }
        let network = self.resolve_fork_network(&source, options).await?;

        let mut resources = AllocatedResources::default();
        match self
            .try_fork_vm(
                &source,
                fork_name,
                &mut resources,
                src_guard,
                ForkPlan {
                    readiness: pool.and_then(|p| p.readiness.as_ref()),
                    expiration: expiration.as_ref(),
                    network: &network,
                },
            )
            .await
        {
            Ok(rec) => {
                info!(%source_name, %fork_name, "VM forked");
                self.seed_activity(rec.id);
                Ok(rec)
            }
            Err(e) => {
                // Log the reason server-side: fork failures previously surfaced
                // only in the HTTP 500 body, leaving the daemon journal silent.
                warn!(%source_name, %fork_name, error = %e, "fork failed; rolling back");
                if let Err(rollback) = self.rollback_create(resources).await {
                    return Err(CoreError::Io(format!(
                        "VM fork failed ({e}); rollback remains pending: {rollback}"
                    )));
                }
                Err(e)
            }
        }
    }

    /// Decide the fork's network from the request and its source, before any
    /// host resource exists. Hostnames in `egress` are resolved here, so the
    /// policy is pinned to addresses before the restored guest can run.
    #[cfg(feature = "linux-net")]
    async fn resolve_fork_network(
        &self,
        source: &VmRecord,
        options: &ForkOptions,
    ) -> Result<ForkNetwork, CoreError> {
        match validate_network_mode(options.network.as_deref())? {
            NetworkMode::Isolated => Ok(ForkNetwork::Isolated),
            NetworkMode::Bridged => Err(CoreError::InvalidArgument(
                "a fork cannot use bridged networking; choose nat, filtered or none".into(),
            )),
            NetworkMode::Nat if options.egress.is_empty() => Ok(ForkNetwork::Nat {
                egress_policy: source.egress_policy.clone(),
            }),
            NetworkMode::Nat => {
                if source.egress_policy.is_some() {
                    return Err(CoreError::InvalidArgument(
                        "the source already carries an egress policy, which every fork inherits; \
                         it cannot be replaced at fork time"
                            .into(),
                    ));
                }
                let resolved = crate::egress::resolve_egress_rules(&options.egress).await?;
                Ok(ForkNetwork::Nat {
                    egress_policy: Some(
                        serde_json::to_string(&resolved).expect("egress rules serialize"),
                    ),
                })
            }
        }
    }

    /// Inner fork logic that tracks allocated resources for rollback.
    #[cfg(feature = "linux-net")]
    async fn try_fork_vm(
        &self,
        source: &VmRecord,
        fork_name: &str,
        resources: &mut AllocatedResources,
        src_guard: tokio::sync::OwnedMutexGuard<()>,
        plan: ForkPlan<'_>,
    ) -> Result<VmRecord, CoreError> {
        let ForkPlan {
            readiness,
            expiration,
            network,
        } = plan;
        // Fresh host identity for the fork. `cid` is the fork's host-side id: it
        // names the TAP (`husker{cid}`) and derives the MAC, and is what we
        // persist. The guest's internal vsock CID stays the source's (baked in
        // the snapshot), which is harmless because host->guest agent connections
        // are Unix-socket-path based, not CID-addressed.
        // Measure allocation and restore separately from the fork-only tail.
        let t_start = std::time::Instant::now();
        // An isolated fork keeps the address baked into its snapshot, which no
        // bridge ever sees, so it takes none from the pool.
        let guest_ip = match network {
            ForkNetwork::Nat { .. } => {
                let ip = self.ip_allocator.allocate()?;
                resources.guest_ip = Some(ip);
                Some(ip)
            }
            ForkNetwork::Isolated => None,
        };
        let fork_id = Uuid::new_v4();
        let lease = self
            .state
            .begin_host_resource_lease_for_vm(fork_name, fork_id)?;
        let cid = lease.vsock_cid;
        resources.cid = Some(cid);
        resources.host_resource_lease_id = Some(lease.id);
        let tap_name = format!("husker{cid}");
        let mac = husker_net::generate_mac(cid);
        let gateway = self.ip_allocator.gateway();
        let prefix_len = self.ip_allocator.prefix_len();
        self.state.set_host_resource_lease_network(
            lease.id,
            Some(&tap_name),
            guest_ip.map(|ip| ip.to_string()).as_deref(),
        )?;

        // Clone the source's live rootfs into the fork's dir (reflink CoW).
        let fork_dir = self.storage.vm_dir(fork_name);
        if fork_dir.exists() {
            let _ = tokio::fs::remove_dir_all(&fork_dir).await;
        }
        tokio::fs::create_dir_all(&fork_dir)
            .await
            .map_err(|e| CoreError::Io(format!("create fork dir: {e}")))?;
        resources.vm_dir = Some(fork_dir.clone());
        let source_rootfs = self.storage.vm_dir(&source.name).join("rootfs.ext4");
        let fork_rootfs = fork_dir.join("rootfs.ext4");

        // Create the TAP (Firecracker binds it during restore) but do NOT attach it
        // to the bridge yet: the fork resumes with the source's IP and MAC, so
        // bridging it before the guest is re-homed would put a duplicate identity on
        // the shared L2. It joins the bridge only after ReconfigureNetwork below.
        resources.tap_name = Some(tap_name.clone());
        let prepare_tap = async {
            // An isolated fork's TAP is dropped on the host before it exists, so no
            // address the link might later acquire can ever reach a host service.
            // The rule is keyed by name and stays until the TAP is deleted.
            if let ForkNetwork::Isolated = network {
                self.host_network.isolate_tap(&tap_name).await?;
            }
            self.host_network.create_tap(&tap_name).await?;
            if self.guest_source_binding
                && let Some(ip) = guest_ip
            {
                self.host_network
                    .bind_guest_source(&tap_name, ip, &mac, gateway)
                    .await?;
            }
            Ok::<_, CoreError>(())
        };
        // Both operations own resources tracked above. Wait for both even on
        // failure so a blocking copy or host command cannot race rollback.
        let (tap, disk) = tokio::join!(
            prepare_tap,
            self.storage_driver
                .clone_rootfs(&source_rootfs, &fork_rootfs)
        );
        tap?;
        disk?;

        // A filtered fork's policy goes in before the guest can run: the
        // restore resumes the workload, and the TAP is still unbridged, so a
        // firewall failure rolls the fork back without ever exposing it.
        if let ForkNetwork::Nat {
            egress_policy: Some(serialized),
        } = network
        {
            self.apply_persisted_egress_policy(&tap_name, serialized)
                .await?;
        }

        // The restore resumes the workload, so a lifetime that ran out while
        // waiting for the source lock or cloning the disk ends the fork here,
        // before the guest runs. Past this point the deadline only bounds what
        // follows the restore.
        if expiry_remaining(expiration).is_some_and(|left| left.is_zero()) {
            return Err(lifetime_elapsed());
        }

        // Restore the fork from the source's snapshot, bound to its own TAP and
        // its own vsock UDS path (via FC `vsock_override`), so the source can be
        // forked many times concurrently without a host-socket collision.
        let src_snapshot = SnapshotPaths::in_dir(self.suspend_slot_dir(source.id));
        self.ensure_accepting_guests(fork_name)?;
        self.state
            .enter_host_resource_lease_backend(lease.id, fork_id)?;
        resources.vm_id = Some(fork_id);
        resources.backend_allocation_entered = true;
        let info = self
            .vmm
            .restore_vm(
                &src_snapshot,
                RestoreTarget::Fork {
                    new_allocation: true,
                    id: fork_id,
                    name: fork_name.into(),
                    vcpu_count: source.vcpu_count,
                    mem_size_mib: source.mem_size_mib,
                    vsock_cid: cid,
                    tap_device: tap_name.clone(),
                    source_rootfs,
                    fork_rootfs,
                    source_lock: Arc::new(src_guard),
                },
            )
            .await?;
        if info.id != fork_id {
            resources.vm_id = None;
            return Err(CoreError::Io(
                "backend returned a different leased fork UUID".into(),
            ));
        }
        resources.vm_id = Some(info.id);
        let disk_phase = t_start.elapsed();

        // The backend releases the source lock only after acknowledging load and
        // restoring the source path. The network re-home below touches the fork
        // alone; ambiguous loads retain the source lock until backend cleanup.

        // Everything between the restore and publication shares the lifetime
        // the caller asked for: a fork that outlives it before the reaper can
        // see it would be handed back already expired.
        let deadline = expiry_remaining(expiration).map(|left| tokio::time::Instant::now() + left);
        // Re-home the guest's network identity (new MAC + IP + gateway + DNS)
        // live. Only the wait on the guest is bounded: abandoning it holds no
        // host resource.
        let identity = guest_ip.map(|ip| (ip, prefix_len, gateway, mac.as_str()));
        within_deadline(
            deadline,
            self.reconfigure_fork_network(source, info.id, fork_name, identity),
        )
        .await??;

        // An isolated fork's TAP is never bridged: it is the guest's only link
        // and leads nowhere, so there is no network to join. Now that the guest
        // carries its own MAC and IP, a NAT fork joins the bridge; its egress
        // policy has been in place since before the guest ran. The attach runs
        // to completion even past the deadline: it spawns `ip` against this
        // TAP's name, and rollback must not release the TAP and its CID while
        // that helper may still be pending, because the next fork to lease the
        // CID would receive the stale attach.
        if let ForkNetwork::Nat { .. } = network {
            self.host_network
                .attach_to_bridge(&tap_name, &self.bridge_name)
                .await?;
        }

        if let Some(check) = readiness {
            within_deadline(
                deadline,
                self.wait_pool_workload(
                    fork_id,
                    &checkout_readiness(check),
                    pools::ReadinessPhase::Checkout,
                ),
            )
            .await?
            .map_err(explain_checkout_not_ready)?;
        }
        if expiry_remaining(expiration).is_some_and(|left| left.is_zero()) {
            return Err(lifetime_elapsed());
        }

        // Persist the fork as a running VM.
        let now = jiff::Timestamp::now();
        let record = VmRecord {
            id: fork_id,
            name: fork_name.into(),
            state: VmLifecycleState::Running,
            pid: info.pid,
            vcpu_count: source.vcpu_count,
            mem_size_mib: source.mem_size_mib,
            vsock_cid: cid,
            tap_device: Some(tap_name),
            host_ip: guest_ip.map(|_| gateway.to_string()),
            guest_ip: guest_ip.map(|ip| ip.to_string()),
            kernel_path: source.kernel_path.clone(),
            rootfs_path: source.rootfs_path.clone(),
            created_at: now,
            updated_at: now,
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: source.vmm,
            boot_mode: source.boot_mode,
            balloon: false,
            volume: None,
            network: network.mode(),
            egress_policy: network.egress_policy().map(str::to_owned),
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: Some(source.id),
        };
        let expiration = expiration.map(|value| VmExpirationRecord {
            vm_id: record.id,
            owner: value.owner.clone(),
            expires_at: value.expires_at,
        });
        self.state
            .commit_vm_from_host_resource_lease_with_expiration(
                &record,
                lease.id,
                expiration.as_ref(),
            )
            .map_err(|e| match e {
                husker_state::StateError::VmAlreadyExists(name) => CoreError::VmAlreadyExists(name),
                other => CoreError::State(other),
            })?;
        let total = t_start.elapsed();
        info!(
            source = %source.name,
            fork = %fork_name,
            disk_phase_ms = disk_phase.as_millis() as u64,
            tail_ms = (total - disk_phase).as_millis() as u64,
            total_ms = total.as_millis() as u64,
            "fork phase timing (disk_phase includes restore; tail is fork-only)"
        );
        Ok(record)
    }

    /// Connect to a just-restored fork's agent and apply its new network identity.
    /// A failure logs what is known about the fork first: rollback deletes it,
    /// and with it the only record of what happened after restore.
    #[cfg(feature = "linux-net")]
    async fn reconfigure_fork_network(
        &self,
        source: &VmRecord,
        fork_id: Uuid,
        fork_name: &str,
        identity: Option<(std::net::Ipv4Addr, u8, std::net::Ipv4Addr, &str)>,
    ) -> Result<(), CoreError> {
        let result = self
            .rehome_fork_guest(source, fork_id, fork_name, identity)
            .await;
        if let Err(error) = &result {
            self.log_guest_failure(
                fork_id,
                fork_name,
                &format!("fork guest re-home failed: {error}"),
            )
            .await;
        }
        result
    }

    /// The agent was already running when the source was suspended, so it
    /// returns with the snapshot. Restore resets the guest's vsock transport,
    /// so the first connections can be refused or closed while the guest
    /// settles; both are transport failures and are retried until the
    /// deadline, or until the backend reports that the guest has ended.
    #[cfg(feature = "linux-net")]
    async fn rehome_fork_guest(
        &self,
        source: &VmRecord,
        fork_id: Uuid,
        fork_name: &str,
        identity: Option<(std::net::Ipv4Addr, u8, std::net::Ipv4Addr, &str)>,
    ) -> Result<(), CoreError> {
        const BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
        let deadline = tokio::time::Instant::now() + BUDGET;
        let mut last_error: Option<CoreError> = None;
        let mut backoff = std::time::Duration::from_millis(10);
        loop {
            let attempt = tokio::time::timeout_at(deadline, async {
                let stream = self
                    .vmm
                    .vsock_connect(fork_id, husker_agent_proto::AGENT_VSOCK_PORT)
                    .await?;
                let mut conn = crate::agent_client::AgentConnection::new(stream)
                    .with_protocol_cache(Arc::clone(&self.guest_protocol_versions), fork_id);
                conn.restore_guest(true, Some(fork_name)).await?;
                if let Some((guest_ip, prefix_len, gateway, mac)) = identity {
                    conn.reconfigure_network(
                        "eth0",
                        &guest_ip.to_string(),
                        prefix_len,
                        &gateway.to_string(),
                        Some(mac),
                        &self.dns_servers,
                    )
                    .await?;
                }
                Ok::<(), CoreError>(())
            })
            .await;
            let timed_out = |last_error: Option<CoreError>| {
                let detail = match last_error {
                    Some(error) => format!(": fork restoration timed out; last attempt: {error}"),
                    None => ": fork restoration timed out".into(),
                };
                CoreError::Agent(AgentError::NotReady {
                    timeout: BUDGET,
                    detail,
                    next_step: None,
                })
            };
            let Ok(attempt) = attempt else {
                return Err(timed_out(last_error));
            };
            match attempt {
                Ok(()) => return Ok(()),
                // The agent decoded the request and classified it as one it
                // does not implement, so it predates the request and retrying
                // cannot help: fail fast with an actionable message.
                // `restore_guest` has already refused any agent older than
                // protocol 5, and every such agent implements
                // `ReconfigureNetwork`, so this is a guard against a future
                // request rather than a path today's agents reach. A closed
                // connection is not evidence of an old agent: restore resets
                // the guest's vsock transport, so it is retried below.
                Err(CoreError::Agent(AgentError::Rejected {
                    code: husker_agent_proto::AgentErrorCode::UnsupportedRequest,
                    ..
                })) => {
                    return Err(CoreError::InvalidArgument(
                        "fork requires live network reconfiguration, but the guest \
                         agent does not support it; rebuild the source VM's rootfs \
                         with a current husker-agent, then suspend it again before \
                         forking"
                            .into(),
                    ));
                }
                // Any other refusal the agent spelled out is deterministic:
                // the same request gets the same answer, so retrying is a stall.
                Err(CoreError::Agent(
                    AgentError::Agent(message) | AgentError::Rejected { message, .. },
                )) => {
                    return Err(CoreError::InvalidArgument(explain_fork_refusal(
                        &message,
                        &source.name,
                        &source.kernel_path,
                    )));
                }
                Err(e) => {
                    if self.guest_has_stopped(fork_id).await {
                        return Err(CoreError::Io(format!(
                            "the guest of fork '{fork_name}' stopped right after its saved state \
                             was restored (last attempt: {e}); the daemon log has the end of its \
                             console"
                        )));
                    }
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(timed_out(Some(e)));
                    }
                    debug!(fork = %fork_name, error = %e, "fork guest re-home attempt failed; retrying");
                    last_error = Some(e);
                    let sleep = backoff.min(deadline - now);
                    tokio::time::sleep(sleep).await;
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(300));
                }
            }
        }
    }

    /// Fork is only available on Linux (Firecracker); the macOS/Apple VZ build
    /// has no snapshot support, so this rejects rather than silently no-opping.
    #[cfg(not(feature = "linux-net"))]
    pub async fn fork_vm(&self, source_name: &str, fork_name: &str) -> Result<VmRecord, CoreError> {
        self.fork_vm_with(source_name, fork_name, ForkOptions::default())
            .await
    }

    /// [`Self::fork_vm`] with per-fork options; rejected like every fork here.
    #[cfg(not(feature = "linux-net"))]
    pub async fn fork_vm_with(
        &self,
        _source_name: &str,
        fork_name: &str,
        options: ForkOptions,
    ) -> Result<VmRecord, CoreError> {
        self.vm_deadline(options.expires_after_secs, options.owner.clone(), false)?;
        // Reject unsafe fork names identically to the Linux path, so the
        // name-validation contract does not depend on the build feature set.
        validate_resource_name("vm", fork_name)?;
        Err(CoreError::Vmm(husker_vmm::VmmError::Unsupported(
            "fork is only supported on Linux (Firecracker)".into(),
        )))
    }
}

/// Time left before `expiration`, or `None` for a fork without a lifetime.
/// Zero once the deadline has passed.
#[cfg(feature = "linux-net")]
fn expiry_remaining(expiration: Option<&PendingVmExpiration>) -> Option<std::time::Duration> {
    expiration.map(|pending| {
        let left = pending.expires_at.duration_since(jiff::Timestamp::now());
        if left.is_negative() {
            std::time::Duration::ZERO
        } else {
            left.unsigned_abs()
        }
    })
}

/// Await `work` until `deadline` (no bound without one). Only for work whose
/// abandonment leaves nothing running against host resources: the future is
/// dropped when the deadline passes.
#[cfg(feature = "linux-net")]
async fn within_deadline<T>(
    deadline: Option<tokio::time::Instant>,
    work: impl std::future::Future<Output = T>,
) -> Result<T, CoreError> {
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, work)
            .await
            .map_err(|_| lifetime_elapsed()),
        None => Ok(work.await),
    }
}

/// The refusal for a fork whose requested lifetime ran out before it was ready.
#[cfg(feature = "linux-net")]
fn lifetime_elapsed() -> CoreError {
    CoreError::InvalidArgument(
        "expires_after_secs elapsed before the fork was ready; the lifetime must cover \
         the restore and the pool's readiness check"
            .into(),
    )
}

/// Longest a pool's readiness command may run on a checkout. The template
/// already passed its check, so a restored member needs only a moment to
/// answer again. A command that cannot, such as one that is not idempotent,
/// must fail the checkout promptly rather than hold it for the template-time
/// deadline of up to 300 seconds.
#[cfg(any(feature = "linux-net", test))]
const CHECKOUT_READINESS_MAX_SECS: u32 = 30;

/// The readiness check as it applies to a checkout: the pool's own deadline,
/// capped at [`CHECKOUT_READINESS_MAX_SECS`].
#[cfg(any(feature = "linux-net", test))]
fn checkout_readiness(check: &PoolReadiness) -> PoolReadiness {
    PoolReadiness {
        argv: check.argv.clone(),
        timeout_secs: check.timeout_secs.min(CHECKOUT_READINESS_MAX_SECS),
    }
}

/// Say why a checkout failed its readiness check and what the command must be.
#[cfg(any(feature = "linux-net", test))]
fn explain_checkout_not_ready(error: CoreError) -> CoreError {
    match error {
        CoreError::PoolNotReady(detail) => CoreError::PoolNotReady(format!(
            "{detail}; the pool's readiness command re-runs on every checkout \
             (at most {CHECKOUT_READINESS_MAX_SECS}s), so it must be idempotent, \
             side-effect free and quick"
        )),
        other => other,
    }
}

/// Agent text when the guest kernel has no bound VMGenID driver.
#[cfg(any(feature = "linux-net", test))]
const VMGENID_REFUSAL: &str = "bound VMGenID guest driver";

/// Add what the operator needs to act on to an agent's fork refusal. The agent
/// only sees the guest, so it cannot say which kernel image the VM booted.
#[cfg(any(feature = "linux-net", test))]
fn explain_fork_refusal(message: &str, vm_name: &str, kernel_path: &str) -> String {
    if !message.contains(VMGENID_REFUSAL) {
        return message.to_owned();
    }
    format!(
        "{message}. VM '{name}' booted kernel '{kernel}', which does not bind the \
         VMGenID driver, so a fork would resume with the source's random state. \
         Boot the source from a kernel built with CONFIG_VMGENID=y (for example \
         the kernel the daemon is configured with), then suspend the VM again \
         before forking; no fork or pool checkout from this snapshot can succeed",
        name = vm_name,
        kernel = kernel_path,
    )
}

/// Name a restored VM's VMM state for a failure log. A VMM process that has exited
/// cannot accept a vsock connection, which is a different fault from a guest
/// agent that is not listening yet, and both surface as a refused connect.
pub(crate) fn describe_vmm_state(info: Result<husker_vmm::VmInfo, husker_vmm::VmmError>) -> String {
    match info {
        Ok(info) => match info.pid {
            Some(pid) => format!("{} (pid {pid})", info.state),
            None => format!("{} (no VMM process)", info.state),
        },
        Err(error) => format!("unknown: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm_info(state: husker_vmm::VmState, pid: Option<u32>) -> husker_vmm::VmInfo {
        husker_vmm::VmInfo {
            id: Uuid::nil(),
            name: "fork".into(),
            state,
            pid,
            vcpu_count: 1,
            mem_size_mib: 256,
            vsock_cid: 3,
        }
    }

    #[test]
    fn vmm_state_distinguishes_a_live_vmm_from_an_exited_one() {
        let live = describe_vmm_state(Ok(vm_info(husker_vmm::VmState::Running, Some(4242))));
        assert!(live.contains("4242"), "{live}");
        let exited = describe_vmm_state(Ok(vm_info(husker_vmm::VmState::Stopped, None)));
        assert!(exited.contains("no VMM process"), "{exited}");
        assert_ne!(
            describe_vmm_state(Ok(vm_info(husker_vmm::VmState::Running, None))),
            exited,
            "the state itself must be in the description"
        );
        let unknown = describe_vmm_state(Err(husker_vmm::VmmError::VmNotFound(Uuid::nil())));
        assert!(unknown.starts_with("unknown: "), "{unknown}");
    }

    #[test]
    fn vmgenid_refusal_names_the_kernel_and_the_fix() {
        let message = explain_fork_refusal(
            "fork requires a bound VMGenID guest driver; rebuild the guest kernel with CONFIG_VMGENID=y",
            "template",
            "/var/lib/husker/kernels/vmlinux-old",
        );
        assert!(
            message.contains("/var/lib/husker/kernels/vmlinux-old"),
            "{message}"
        );
        assert!(message.contains("'template'"), "{message}");
        assert!(message.contains("CONFIG_VMGENID=y"), "{message}");
        assert!(message.contains("suspend the VM again"), "{message}");
    }

    #[test]
    fn checkout_readiness_is_capped_but_never_extended() {
        let long = PoolReadiness {
            argv: vec!["pg_isready".into()],
            timeout_secs: 300,
        };
        let short = PoolReadiness {
            argv: vec!["pg_isready".into()],
            timeout_secs: 5,
        };
        assert_eq!(checkout_readiness(&long).timeout_secs, 30);
        assert_eq!(checkout_readiness(&short).timeout_secs, 5);
        assert_eq!(checkout_readiness(&long).argv, long.argv);
    }

    #[test]
    fn checkout_readiness_failure_explains_the_rerun() {
        let CoreError::PoolNotReady(message) =
            explain_checkout_not_ready(CoreError::PoolNotReady("deadline of 30s elapsed".into()))
        else {
            panic!("a readiness failure stays a readiness failure");
        };
        assert!(message.contains("deadline of 30s elapsed"), "{message}");
        assert!(message.contains("re-runs on every checkout"), "{message}");
        assert!(message.contains("idempotent"), "{message}");
        assert!(matches!(
            explain_checkout_not_ready(CoreError::InvalidArgument("x".into())),
            CoreError::InvalidArgument(_)
        ));
    }

    #[test]
    fn other_refusals_pass_through_unchanged() {
        let text = "reconcile guest wall clock: Operation not permitted";
        assert_eq!(explain_fork_refusal(text, "template", "/k"), text);
    }
}

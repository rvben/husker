use super::*;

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
    /// for it (see [`crate::run_to_completion`]).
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
        crate::run_to_completion("fork", fork_name, async move {
            core.fork_vm_inner(&source, &fork, None, &options).await
        })
        .await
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
        let expiration = options.pending_expiration()?;
        if source_name == fork_name {
            return Err(CoreError::InvalidArgument(
                "fork name must differ from the source name".into(),
            ));
        }
        // Serialize forks of the same source (the rootfs alias moves the source's
        // disk aside during load) and guard the new name against a racing create.
        // `src_guard` transfers to the backend before load; it survives a cancelled
        // observer until alias restoration. `_fork_guard` covers this operation.
        let src_guard = self.vm_name_lock(source_name).lock_owned().await;
        let _fork_guard = self.vm_name_lock(fork_name).lock_owned().await;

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

        let mut resources = AllocatedResources::default();
        match self
            .try_fork_vm(
                &source,
                fork_name,
                &mut resources,
                src_guard,
                pool.and_then(|p| p.readiness.as_ref()),
                expiration.as_ref(),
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

    /// Inner fork logic that tracks allocated resources for rollback.
    #[cfg(feature = "linux-net")]
    async fn try_fork_vm(
        &self,
        source: &VmRecord,
        fork_name: &str,
        resources: &mut AllocatedResources,
        src_guard: tokio::sync::OwnedMutexGuard<()>,
        readiness: Option<&PoolReadiness>,
        expiration: Option<&PendingVmExpiration>,
    ) -> Result<VmRecord, CoreError> {
        // Fresh host identity for the fork. `cid` is the fork's host-side id: it
        // names the TAP (`husker{cid}`) and derives the MAC, and is what we
        // persist. The guest's internal vsock CID stays the source's (baked in
        // the snapshot), which is harmless because host->guest agent connections
        // are Unix-socket-path based, not CID-addressed.
        // PERF-1 measurement: split the source-lock-serialized disk work
        // (allocate/clone/restore) from the fork-only tail (reconfigure/attach).
        let t_start = std::time::Instant::now();
        let guest_ip = self.ip_allocator.allocate()?;
        resources.guest_ip = Some(guest_ip);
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
            Some(&guest_ip.to_string()),
        )?;

        // Create the TAP (Firecracker binds it during restore) but do NOT attach it
        // to the bridge yet: the fork resumes with the source's IP and MAC, so
        // bridging it before the guest is re-homed would put a duplicate identity on
        // the shared L2. It joins the bridge only after ReconfigureNetwork below.
        resources.tap_name = Some(tap_name.clone());
        self.host_network.create_tap(&tap_name).await?;
        if self.guest_source_binding {
            self.host_network
                .bind_guest_source(&tap_name, guest_ip, &mac, gateway)
                .await?;
        }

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
        self.storage_driver
            .clone_rootfs(&source_rootfs, &fork_rootfs)
            .await?;

        // Restore the fork from the source's snapshot, bound to its own TAP and
        // its own vsock UDS path (via FC `vsock_override`), so the source can be
        // forked many times concurrently without a host-socket collision.
        let src_snapshot = SnapshotPaths::in_dir(self.suspend_slot_dir(source.id));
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

        // Re-home the guest's network identity (new MAC + IP + gateway + DNS) live.
        self.reconfigure_fork_network(source, info.id, &guest_ip, prefix_len, gateway, &mac)
            .await?;

        if let Some(serialized) = source.egress_policy.as_deref() {
            self.apply_persisted_egress_policy(&tap_name, serialized)
                .await?;
        }

        // Install inherited restrictions while the TAP is still disconnected.
        // A firewall failure rolls back the fork without exposing it to the LAN.
        // Now that the guest carries its own MAC and IP, join it to the bridge.
        self.host_network
            .attach_to_bridge(&tap_name, &self.bridge_name)
            .await?;

        if let Some(check) = readiness {
            self.wait_pool_workload(fork_id, &checkout_readiness(check))
                .await
                .map_err(explain_checkout_not_ready)?;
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
            host_ip: Some(gateway.to_string()),
            guest_ip: Some(guest_ip.to_string()),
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
            network: NetworkMode::Nat,
            egress_policy: source.egress_policy.clone(),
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
            "fork phase timing (disk_phase holds the source lock; tail is fork-only)"
        );
        Ok(record)
    }

    /// Connect to a just-restored fork's agent and apply its new network identity.
    /// The agent was already running when the source was suspended, so it returns
    /// with the snapshot; retry briefly to race the vsock rebind.
    #[cfg(feature = "linux-net")]
    async fn reconfigure_fork_network(
        &self,
        source: &VmRecord,
        fork_id: Uuid,
        guest_ip: &std::net::Ipv4Addr,
        prefix_len: u8,
        gateway: std::net::Ipv4Addr,
        mac: &str,
    ) -> Result<(), CoreError> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let attempt = tokio::time::timeout_at(deadline, async {
                let stream = self
                    .vmm
                    .vsock_connect(fork_id, husker_agent_proto::AGENT_VSOCK_PORT)
                    .await?;
                let mut conn = crate::agent_client::AgentConnection::new(stream);
                conn.restore_guest(true).await?;
                conn.reconfigure_network(
                    "eth0",
                    &guest_ip.to_string(),
                    prefix_len,
                    &gateway.to_string(),
                    Some(mac),
                    &self.dns_servers,
                )
                .await?;
                Ok::<(), CoreError>(())
            })
            .await
            .map_err(|_| {
                CoreError::Agent(AgentError::NotReady {
                    timeout: std::time::Duration::from_secs(10),
                    detail: ": fork restoration timed out".into(),
                })
            })?;
            match attempt {
                Ok(()) => return Ok(()),
                // The agent connected but does not implement the restore or
                // reconfigure request: a current agent says so with the
                // `unsupported_request` code, an older one closes the
                // connection or answers with the wrong reply. Either way it
                // predates `ReconfigureNetwork` and is too old for fork.
                // Retrying for the full 10s deadline cannot help, so fail fast
                // with an actionable message instead of an opaque agent error
                // after a long stall.
                Err(CoreError::Agent(
                    AgentError::UnexpectedResponse
                    | AgentError::Rejected {
                        code: husker_agent_proto::AgentErrorCode::UnsupportedRequest,
                        ..
                    },
                )) => {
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
                    if tokio::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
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
        options.pending_expiration()?;
        // Reject unsafe fork names identically to the Linux path, so the
        // name-validation contract does not depend on the build feature set.
        validate_resource_name("vm", fork_name)?;
        Err(CoreError::Vmm(husker_vmm::VmmError::Unsupported(
            "fork is only supported on Linux (Firecracker)".into(),
        )))
    }
}

/// Longest a pool's readiness command may run on a checkout. The template
/// already passed its check, so a restored member needs only a moment to
/// answer again. A command that cannot, such as one that is not idempotent,
/// must fail the checkout promptly rather than hold it for the template-time
/// deadline of up to 300 seconds.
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

#[cfg(test)]
mod tests {
    use super::*;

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

use super::*;

fn resolve_host_shares(specs: &[String]) -> Result<Vec<husker_vmm::HostShare>, CoreError> {
    specs
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            let share = parse_mount_spec(spec, index).map_err(CoreError::InvalidArgument)?;
            validate_host_path("mount", &share.host)?;
            Ok(share)
        })
        .collect()
}

/// VZ attaches directories by URL and the Linux initramfs reads each mount
/// point as one shell word. Reject a request the guest cannot mount as named.
#[cfg(not(feature = "linux-net"))]
fn validate_vz_host_shares(shares: &[husker_vmm::HostShare]) -> Result<(), CoreError> {
    for share in shares {
        if !share.host.is_dir() {
            return Err(CoreError::InvalidArgument(format!(
                "mount source must be an existing directory: {}",
                share.host.display()
            )));
        }
        if share.guest.contains(|c: char| {
            c.is_whitespace() || c.is_control() || matches!(c, '"' | '*' | '?' | '[')
        }) || std::path::Path::new(&share.guest)
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(CoreError::InvalidArgument(format!(
                "invalid guest mount point {:?}; supply an absolute guest path without whitespace, quotes, glob characters or '..'",
                share.guest
            )));
        }
    }
    Ok(())
}

fn append_host_share_args(args: &mut String, shares: &[husker_vmm::HostShare]) {
    for share in shares {
        let mode = if share.read_only { ":ro" } else { "" };
        args.push_str(&format!(
            " husker.share={}={}{}",
            share.tag, share.guest, mode
        ));
    }
}

impl<B: VmmBackend> HuskerCore<B> {
    pub(crate) async fn create_leased_vm(
        &self,
        selection: husker_vmm::BackendSelection,
        mut config: husker_vmm::VmConfig,
        resources: &mut AllocatedResources,
    ) -> Result<husker_vmm::CreatedVm, CoreError> {
        let lease = resources
            .host_resource_lease_id
            .ok_or_else(|| CoreError::Io("VM creation has no durable resource lease".into()))?;
        let id = self
            .state
            .get_host_resource_lease(lease)?
            .vm_id
            .ok_or_else(|| CoreError::Io("creation lease has no planned VM UUID".into()))?;
        if config.requested_id.is_some_and(|requested| requested != id) {
            return Err(CoreError::Io(
                "requested UUID differs from planned creation lease".into(),
            ));
        }
        config.requested_id = Some(id);
        // Preparing the disk can outlast shutdown's wait for operations in
        // flight. Until the drain starts, a creation admitted earlier goes on:
        // it may have destroyed the stopped VM it replaces.
        self.ensure_not_draining(&config.name)?;
        self.state.enter_host_resource_lease_backend(lease, id)?;
        resources.vm_id = Some(id);
        resources.backend_allocation_entered = true;
        let created = self.vmm.create_vm(selection, config).await?;
        if created.info.id != id {
            // A contract-violating backend may own either identity. Preserve the
            // lease/files instead of treating one destroyed ID as full cleanup.
            resources.vm_id = None;
            tracing::error!(planned_vm = %id, returned_vm = %created.info.id,
                "backend returned a different leased VM UUID; both identities require reconciliation");
            return Err(CoreError::Io(format!(
                "backend returned VM {} instead of leased VM {id}",
                created.info.id
            )));
        }
        Ok(created)
    }

    /// Create and boot a new VM.
    ///
    /// Allocates network, storage, and VMM resources. On failure, all
    /// partially allocated resources are rolled back when destruction is
    /// confirmed; a failed rollback preserves the resources and is reported
    /// to the caller. A stopped or failed VM with the same name is
    /// automatically replaced. The creation finishes (or rolls back) even when
    /// the caller stops waiting for it.
    pub async fn create_vm(self: &Arc<Self>, req: CreateVmRequest) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        let expiration = self.vm_deadline(None, None, req.reserved_slot)?;
        self.create_to_completion(req, None, true, expiration).await
    }

    pub(crate) fn vm_deadline(
        &self,
        requested: Option<u64>,
        owner: Option<String>,
        reserved: bool,
    ) -> Result<Option<PendingVmExpiration>, CoreError> {
        if requested.is_none() && owner.is_some() {
            return Err(CoreError::InvalidArgument(
                "owner requires expires_after_secs".into(),
            ));
        }
        let seconds = match self.lifetimes {
            Some(policy) => {
                let maximum = if reserved {
                    policy.reserved_max_secs
                } else {
                    policy.max_secs
                };
                let seconds = requested.unwrap_or(policy.default_secs);
                if seconds > maximum {
                    return Err(CoreError::InvalidArgument(format!(
                        "expires_after_secs exceeds the shared host limit of {maximum} seconds"
                    )));
                }
                seconds
            }
            None => match requested {
                Some(seconds) => seconds,
                None => return Ok(None),
            },
        };
        PendingVmExpiration::new(seconds, owner).map(Some)
    }

    /// Create a VM with a durable hard lifetime.
    ///
    /// The expiration is persisted atomically with the final VM record, so an
    /// external orchestrator can crash after a successful response without
    /// leaking the guest indefinitely. Activity does not extend the deadline.
    pub async fn create_ephemeral_vm(
        self: &Arc<Self>,
        req: CreateVmRequest,
        expires_after_secs: u64,
        owner: Option<String>,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        let expiration = self.vm_deadline(Some(expires_after_secs), owner, req.reserved_slot)?;
        self.create_to_completion(req, None, true, expiration).await
    }

    /// Resolve a `run`/`job` rootfs argument to a host path. Accepts a literal
    /// path (used as-is), a catalog image name (resolved to its file), or an
    /// OCI/Docker reference (auto-imported on first use, then cached). A bare
    /// unknown name is a clear error rather than a confusing missing-file one.
    pub(crate) async fn resolve_rootfs_arg(
        self: &Arc<Self>,
        arg: &std::path::Path,
    ) -> Result<std::path::PathBuf, CoreError>
    where
        B: 'static,
    {
        // An existing file is a literal path.
        if arg.is_file() {
            return Ok(arg.to_path_buf());
        }
        let s = arg.to_string_lossy().to_string();
        // A path-shaped argument that does not exist: leave it for the rootfs
        // validator to report clearly (don't treat a mistyped path as an image).
        if looks_like_path(&s) {
            return Ok(arg.to_path_buf());
        }
        // A known catalog image name.
        if let Ok(img) = self.state.get_image_by_name(&s) {
            return Ok(std::path::PathBuf::from(img.file_path));
        }
        // An OCI/Docker reference (`repo:tag` or `host/path[:tag]`): import + cache.
        if s.contains(':') || s.contains('/') {
            let name = oci_ref_to_catalog_name(&s);
            if let Ok(img) = self.state.get_image_by_name(&name) {
                return Ok(std::path::PathBuf::from(img.file_path));
            }
            info!(reference = %s, name = %name, "auto-importing OCI image for run/job");
            let rec = self.import_oci_image(&name, &s).await?;
            return Ok(std::path::PathBuf::from(rec.file_path));
        }
        // A bare name that is not a path and not in the catalog.
        Err(CoreError::InvalidArgument(format!(
            "'{s}' is not a rootfs path, a catalog image, or an OCI reference; \
             pass a path, a catalog image name, or a reference like 'repo:tag'"
        )))
    }

    /// Internal/advanced: prefer `create_vm`. Used by the reconciler to stamp service ownership.
    ///
    /// `tags` stamps service ownership atomically onto the new VM record.
    /// `replace_existing_stopped` controls whether an existing stopped/failed
    /// same-named VM is auto-replaced (public API: true; reconciler: false to
    /// avoid clobbering a foreign stopped VM).
    pub async fn create_vm_record(
        self: &Arc<Self>,
        req: CreateVmRequest,
        tags: Option<ServiceTag>,
        replace_existing_stopped: bool,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        self.create_to_completion(req, tags, replace_existing_stopped, None)
            .await
    }

    /// Run the creation on its own task (see [`Self::run_to_completion`]):
    /// every allocation step is followed by its commit or its rollback, even
    /// when the request that started it is gone.
    async fn create_to_completion(
        self: &Arc<Self>,
        req: CreateVmRequest,
        tags: Option<ServiceTag>,
        replace_existing_stopped: bool,
        expiration: Option<PendingVmExpiration>,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let name = req.name.clone();
        self.run_to_completion("creation", &name, async move {
            core.create_vm_record_inner(req, tags, replace_existing_stopped, expiration, None)
                .await
        })
        .await
    }

    pub(crate) async fn create_vm_record_inner(
        self: &Arc<Self>,
        mut req: CreateVmRequest,
        tags: Option<ServiceTag>,
        replace_existing_stopped: bool,
        expiration: Option<PendingVmExpiration>,
        prepared_boot: Option<&PreparedBoot>,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        validate_resource_name("vm", &req.name)?;
        self.ensure_accepting_guests(&req.name)?;
        if req.trust_policy.is_some() && req.image_digest.is_none() {
            return Err(CoreError::InvalidArgument(
                "trust_policy requires image_digest".into(),
            ));
        }
        if req.image_digest.is_some() && (req.cloud_image.is_some() || req.macos_image.is_some()) {
            return Err(CoreError::InvalidArgument(
                "image_digest cannot be combined with cloud_image or macos_image".into(),
            ));
        }
        // Hold the image-store reservation for the whole creation attempt.
        // It counts as an in-use reference under the same per-digest lock prune
        // checks, so the verified files cannot be deleted between path resolution
        // and the committed VM record that keeps referencing them.
        let _image_reservation = if let Some(digest) = req.image_digest.as_deref() {
            let reservation = self
                .reserve_image_for_create(digest, req.trust_policy.as_deref())
                .await
                .map_err(|failure| match failure.code {
                    crate::ImageErrorCode::ImageNotPresent => {
                        CoreError::ImageNotPresent(digest.to_string())
                    }
                    crate::ImageErrorCode::ImagePolicyUnverified => {
                        CoreError::ImagePolicyUnverified {
                            digest: digest.to_string(),
                            policy: req.trust_policy.clone().unwrap_or_default(),
                        }
                    }
                    _ => CoreError::ImageNotPresent(digest.to_string()),
                })?;
            let paths = reservation.paths();
            req.rootfs_path = Some(paths.rootfs_path.clone());
            req.kernel_path = Some(paths.kernel_path.clone());
            req.initrd_path = paths.initrd_path.clone();
            Some(reservation)
        } else {
            None
        };
        crate::validate_egress_network_contract(req.network.as_deref(), !req.egress.is_empty())?;
        #[cfg(feature = "linux-net")]
        let resolved_egress = crate::egress::resolve_egress_rules(&req.egress).await?;
        #[cfg(not(feature = "linux-net"))]
        let resolved_egress: Vec<crate::egress::ResolvedEgressRule> = {
            if !req.egress.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "per-VM egress policy requires Linux host networking".into(),
                ));
            }
            Vec::new()
        };
        // Apple VZ supports NAT or no virtual NIC. Reject an unsupported mode
        // before resolving images or allocating anything; never degrade it to NAT.
        #[cfg(not(feature = "linux-net"))]
        if validate_network_mode(req.network.as_deref())? == NetworkMode::Bridged {
            return Err(CoreError::InvalidArgument(
                "bridged networking is only supported on Linux".into(),
            ));
        }
        #[cfg(feature = "linux-net")]
        if self.guest_source_binding
            && validate_network_mode(req.network.as_deref())? == NetworkMode::Bridged
        {
            return Err(CoreError::InvalidArgument(
                "isolated workers refuse bridged networking".into(),
            ));
        }
        if req.macos_image.is_some() {
            crate::macos_guest::validate_macos_request(&req)?;
        }
        info!(name = %req.name, "creating VM");

        let _name_guard = self.vm_name_lock(&req.name).lock_owned().await;
        let _volume_guard = if let Some(volume) = req.volume.as_deref() {
            Some(self.volume_lock(volume).lock_owned().await)
        } else {
            None
        };
        // Before a stopped VM of this name is destroyed to make room.
        self.ensure_accepting_guests(&req.name)?;

        // If a stopped VM with this name exists, replace it automatically when
        // the caller allows it. Running or paused VMs must be explicitly
        // destroyed first.
        if let Ok(existing) = self.state.get_vm_by_name(&req.name) {
            if replace_existing_stopped && existing.state.is_terminal() {
                info!(name = %req.name, "replacing stopped VM");
                self.destroy_vm_locked(&existing).await?;
            } else {
                return Err(CoreError::VmAlreadyExists(req.name));
            }
        }

        if req.cloud_image.is_none() && req.macos_image.is_none() {
            // Fill daemon defaults for any path the client omitted. A remote client
            // sends only the paths the user explicitly specified; the daemon fills the
            // rest from its own configured defaults so the paths are valid on the
            // daemon host, not the client host. Which side supplied a path decides
            // how a missing file is reported: the request's own path is its
            // mistake, a missing default is the daemon host's.
            let kernel_from_default = req.kernel_path.is_none();
            let rootfs_from_default = req.rootfs_path.is_none();
            if prepared_boot.is_none() && kernel_from_default {
                req.kernel_path = self.default_kernel.clone();
            }
            if prepared_boot.is_none() && rootfs_from_default {
                req.rootfs_path = self.default_rootfs.clone();
            }
            // Resolve a catalog image name or an OCI/Docker reference in the rootfs
            // argument to a real host path (auto-importing an OCI ref on first use),
            // so `husker run myimg` / `husker job python:3.12-alpine` work without
            // knowing the on-disk catalog layout.
            if prepared_boot.is_none()
                && let Some(rootfs) = req.rootfs_path.take()
            {
                req.rootfs_path = Some(self.resolve_rootfs_arg(&rootfs).await?);
            }
            let kernel = req
                .kernel_path
                .as_deref()
                .ok_or(CoreError::NoDefaultImage(BootImage::Kernel))?;
            let rootfs = req
                .rootfs_path
                .as_deref()
                .ok_or(CoreError::NoDefaultImage(BootImage::Rootfs))?;
            husker_storage::validate_kernel(kernel).map_err(|error| match error {
                husker_storage::StorageError::KernelNotFound(path) => {
                    boot_image_missing(BootImage::Kernel, path, kernel_from_default)
                }
                other => other.into(),
            })?;
            husker_storage::validate_rootfs(rootfs).map_err(|error| match error {
                husker_storage::StorageError::RootfsNotFound(path) => {
                    boot_image_missing(BootImage::Rootfs, path, rootfs_from_default)
                }
                other => other.into(),
            })?;
        }

        let mut resources = AllocatedResources::default();
        match self
            .try_create_vm(
                req,
                &resolved_egress,
                tags,
                expiration.as_ref(),
                prepared_boot,
                &mut resources,
            )
            .await
        {
            Ok(record) => {
                info!(name = %record.name, id = %record.id, "VM created");
                self.seed_activity(record.id);
                Ok(record)
            }
            Err(e) => {
                warn!(error = %e, "VM creation failed, rolling back");
                if !resources.backend_allocation_entered
                    && let (Some(boot), Some(lease)) =
                        (prepared_boot, resources.host_resource_lease_id)
                {
                    let job = self
                        .state
                        .job_for_vm(boot.vm_id)
                        .map_err(|error| CoreError::Io(error.to_string()))?
                        .ok_or_else(|| {
                            CoreError::Io("prepared creation lost its job owner".into())
                        })?;
                    self.state.record_job_leased_prebackend_abort(job.id, boot.vm_id, lease)
                        .map_err(|error| CoreError::Io(format!(
                            "VM creation failed ({e}); pre-backend abort remains unconfirmed: {error}"
                        )))?;
                }
                if let Err(rollback) = self.rollback_create(resources).await {
                    return Err(CoreError::Io(format!(
                        "VM creation failed ({e}); rollback remains pending: {rollback}"
                    )));
                }
                Err(e)
            }
        }
    }

    /// Inner create logic that tracks allocated resources for rollback.
    #[cfg(feature = "linux-net")]
    async fn try_create_vm(
        &self,
        req: CreateVmRequest,
        resolved_egress: &[crate::egress::ResolvedEgressRule],
        tags: Option<ServiceTag>,
        expiration: Option<&PendingVmExpiration>,
        prepared_boot: Option<&PreparedBoot>,
        resources: &mut AllocatedResources,
    ) -> Result<VmRecord, CoreError> {
        if req.macos_image.is_some() {
            return Err(CoreError::InvalidArgument(
                "macOS guests require the Apple Virtualization.framework backend on an \
                 Apple Silicon Mac"
                    .into(),
            ));
        }
        let image_pinned = req.image_digest.is_some();
        // Validate + default the network mode before touching any host resources.
        let network_mode = validate_network_mode(req.network.as_deref())?;
        // Bridged mode preconditions: must have a cloud image and a configured LAN bridge.
        // These checks run before any resource allocation so tests can verify them in-memory.
        if network_mode == NetworkMode::Bridged {
            if req.cloud_image.is_none() {
                return Err(CoreError::InvalidArgument(
                    "bridged networking requires --cloud-image \
                     (microVM guests have no DHCP client)"
                        .into(),
                ));
            }
            if self.lan_bridge.is_none() {
                return Err(CoreError::InvalidArgument(
                    "bridged networking requires the lan_bridge config option".into(),
                ));
            }
        }

        let requested_vmm_kind = req
            .vmm
            .as_deref()
            .map(str::parse::<husker_vmm::VmmKind>)
            .transpose()
            .map_err(backend_selection_error)?;
        let backend_selection = self
            .vmm
            .select_backend(husker_vmm::BackendRequirements {
                requested: requested_vmm_kind,
                boot: if req.cloud_image.is_some() {
                    husker_vmm::BootKind::Uefi
                } else {
                    husker_vmm::BootKind::DirectKernel
                },
                has_host_shares: !req.mounts.is_empty(),
            })
            .map_err(backend_selection_error)?;

        let idle = crate::idle::resolve_idle_settings(
            &req,
            &self.idle_policy,
            backend_selection.backend(),
        )?;

        // NAT mode: allocate a static IP. Bridged mode: skip allocation; the LAN DHCP
        // server assigns the address. The rollback field stays None so unwind skips it.
        let guest_ip = if network_mode == NetworkMode::Nat {
            let ip = self.ip_allocator.allocate()?;
            resources.guest_ip = Some(ip);
            Some(ip)
        } else {
            None
        };

        let lease = match prepared_boot {
            Some(boot) => boot.lease.clone(),
            None => {
                self.state
                    .begin_limited_vm_lease(&req.name, Uuid::new_v4(), req.admission_limit)?
            }
        };
        let cid = lease.vsock_cid;
        resources.cid = Some(cid);
        resources.host_resource_lease_id = Some(lease.id);
        if let Some(boot) = prepared_boot {
            boot.allocation_entered
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        let tap_name = format!("husker{cid}");
        let mac = husker_net::generate_mac(cid);

        // Computed for the NAT branches below; bridged mode never applies them.
        let gateway = self.ip_allocator.gateway();
        let netmask = husker_net::prefix_len_to_netmask(self.ip_allocator.prefix_len());

        match network_mode {
            NetworkMode::Nat => {
                let ip = guest_ip.expect("NAT mode always has a guest IP");
                debug!(tap = %tap_name, %ip, %gateway, cid, "NAT resources allocated");
            }
            NetworkMode::Bridged => {
                debug!(tap = %tap_name, cid, "bridged resources allocated (no IP)");
            }
            NetworkMode::Isolated => {
                debug!(cid, "isolated VM resources allocated (no TAP or IP)");
            }
        }

        // `none` gets no host network plumbing at all: no TAP, so no interface in
        // the guest, nothing attached to a bridge, and no L2 adjacency to any other
        // guest. Isolation is structural rather than filtered, so it cannot be
        // bypassed by a rule-ordering mistake, link-local IPv6, or ARP tricks.
        // vsock is unaffected, so exec, file transfer and the agent still work.
        let has_host_networking = network_mode != NetworkMode::Isolated;
        self.state.set_host_resource_lease_network(
            lease.id,
            has_host_networking.then_some(tap_name.as_str()),
            guest_ip.as_ref().map(|ip| ip.to_string()).as_deref(),
        )?;
        if has_host_networking {
            resources.tap_name = Some(tap_name.clone());
            self.host_network.create_tap(&tap_name).await?;
            if self.guest_source_binding {
                let ip = guest_ip.ok_or_else(|| {
                    CoreError::InvalidArgument(
                        "isolated worker requires a guest source address".into(),
                    )
                })?;
                self.host_network
                    .bind_guest_source(&tap_name, ip, &mac, gateway)
                    .await?;
            }

            // Attach the TAP to the appropriate bridge: the LAN bridge for bridged mode,
            // or the husker NAT bridge for NAT mode.
            let attach_bridge = if network_mode == NetworkMode::Bridged {
                self.lan_bridge
                    .as_deref()
                    .expect("lan_bridge checked above")
            } else {
                &self.bridge_name
            };
            if !resolved_egress.is_empty() {
                let rules = crate::egress::net_rules(resolved_egress);
                self.host_network
                    .apply_egress_policy(
                        &tap_name,
                        &self.bridge_name,
                        gateway,
                        &self.egress_resolvers(),
                        &rules,
                    )
                    .await?;
            }
            self.host_network
                .attach_to_bridge(&tap_name, attach_bridge)
                .await?;
        }

        let vm_dir = self.storage.vm_dir(&req.name);
        if vm_dir.exists() {
            warn!(name = %req.name, "removing stale VM directory from incomplete cleanup");
            if let Err(e) = tokio::fs::remove_dir_all(&vm_dir).await {
                warn!(dir = %vm_dir.display(), error = %e, "failed to remove stale VM directory");
            }
        }
        // Register the VM directory for rollback before any disk is created, so a
        // partially-prepared disk (e.g. cloud clone succeeds but resize fails) is
        // still cleaned up on failure.
        resources.vm_dir = Some(vm_dir.clone());

        // The outer per-volume guard spans this resolution through the final
        // VM insert, so no competing create or delete can invalidate it while
        // asynchronous disk and VMM preparation runs.
        let volume_attachment = self.resolve_volume_attachment(&req.volume)?;
        let mount_volume = volume_attachment.is_some();

        // Choose the boot disk + mode. A cloud image boots via UEFI/OVMF from a cloned
        // qcow2; the default path boots a host kernel from a raw ext4 rootfs.
        // cloud_source_path: the resolved source image (catalog path or user path) used as
        // rootfs_path provenance in the VmRecord for cloud VMs; None for direct-kernel boot.
        let (disk_path, boot, is_cloud, seed_path, cloud_source_path) = if let Some(image) =
            req.cloud_image.as_ref()
        {
            // Resolve --cloud-image: an existing host path wins; otherwise it
            // names a catalog image of kind "cloud-image".
            let image_path = {
                let as_path = std::path::Path::new(image);
                if as_path.exists() {
                    as_path.to_path_buf()
                } else {
                    let rec = self.state.get_image_by_name(image).map_err(|e| match e {
                        husker_state::StateError::ImageNotFoundByName(_) => {
                            CoreError::InvalidArgument(format!(
                                "cloud image '{image}' is neither an existing file nor a \
                                 catalog image (register one with `husker image import \
                                 --kind cloud-image`)"
                            ))
                        }
                        other => CoreError::State(other),
                    })?;
                    if rec.kind != ImageKind::CloudImage {
                        return Err(CoreError::InvalidArgument(format!(
                            "catalog image '{image}' has kind '{}', not 'cloud-image'",
                            rec.kind
                        )));
                    }
                    PathBuf::from(rec.file_path)
                }
            };
            // The seed delivers the guest agent; fail fast (before cloning) if the
            // daemon was built without one.
            if self.embedded_agent.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "cloud-image support needs the embedded guest agent; build the daemon with \
                     `make build-agent` (or set HUSKER_EMBED_AGENT_BIN) first"
                        .into(),
                ));
            }
            let disk = vm_dir.join("disk.qcow2");
            let boot = prepare_cloud_disk(
                self.storage_driver.as_ref(),
                &image_path,
                req.disk_size,
                &disk,
                &self.ovmf_code_path,
                &self.ovmf_vars_template_path,
            )
            .await?;
            // Build the NoCloud seed. For NAT mode, inject a static network config so
            // cloud-init does not stall waiting for DHCP before the agent comes up.
            // For bridged mode, omit network-config entirely: cloud-init falls back to
            // DHCP on all NICs, and the LAN DHCP server assigns the address.
            let seed_network = if network_mode == NetworkMode::Nat {
                Some(husker_cloudinit::NetworkConfig {
                    ip: guest_ip.expect("NAT mode always has a guest_ip"),
                    prefix_len: self.ip_allocator.prefix_len(),
                    gateway,
                    dns: self.dns_servers.clone(),
                })
            } else {
                None
            };
            let seed = husker_cloudinit::build_seed(&husker_cloudinit::SeedSpec {
                agent: self.embedded_agent,
                hostname: req.name.clone(),
                instance_id: req.name.clone(),
                ssh_authorized_keys: req.ssh_authorized_keys.clone(),
                network: seed_network,
                mount_volume,
            })
            .map_err(seed_error_to_core)?;
            let seed_path = vm_dir.join("seed.img");
            tokio::fs::write(&seed_path, &seed)
                .await
                .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;
            (disk, boot, true, Some(seed_path), Some(image_path))
        } else {
            let rootfs = req.rootfs_path.as_deref().ok_or_else(|| {
                CoreError::InvalidArgument("rootfs_path is required for direct-kernel boot".into())
            })?;
            let vm_rootfs = vm_dir.join("rootfs.ext4");
            let agent_refresh = self
                .storage_driver
                .prepare_root_disk(husker_storage::RootDiskRequest {
                    source: rootfs,
                    destination: &vm_rootfs,
                    size_bytes: req.disk_size,
                    guest_agent: if prepared_boot.is_some() {
                        &[]
                    } else {
                        self.embedded_agent
                    },
                })
                .await
                .map_err(crate::storage_preparation_error)?;
            crate::report_agent_refresh(&req.name, agent_refresh);
            (
                vm_rootfs,
                husker_vmm::BootMode::DirectKernel,
                false,
                None,
                None,
            )
        };

        // Network config injection loop-mounts the ext4 rootfs; skip it for qcow2
        // cloud images, which are not ext4. Hostname egress entries make the
        // guest use the exact addresses admitted by the host firewall, avoiding
        // a second DNS lookup whose rotating answer could be denied.
        let egress_hosts = resolved_egress
            .iter()
            .filter_map(|rule| {
                rule.host
                    .as_ref()
                    .map(|host| (host.clone(), rule.destination))
            })
            .collect::<Vec<_>>();
        if prepared_boot.is_none()
            && !is_cloud
            && (!self.dns_servers.is_empty() || !egress_hosts.is_empty())
        {
            inject_network_config(&disk_path, &self.dns_servers, &egress_hosts).await?;
        }

        // For direct-kernel boot: resolve the kernel now (validation already ran in
        // create_vm_record; try_create_vm may also be called from tests that skip it).
        let (config_kernel_path, record_kernel_path, record_rootfs_path) = if is_cloud {
            // Cloud VMs boot via UEFI; kernel_path is unused in VmConfig for that path.
            // Persist an empty kernel_path and the resolved source image path as rootfs
            // provenance so callers can trace which catalog/host image backed this VM.
            let source = cloud_source_path
                .expect("cloud_source_path is Some when is_cloud")
                .to_string_lossy()
                .into_owned();
            (PathBuf::new(), String::new(), source)
        } else {
            let kernel = req.kernel_path.as_deref().ok_or_else(|| {
                CoreError::InvalidArgument("kernel_path is required for direct-kernel boot".into())
            })?;
            let rootfs = req.rootfs_path.as_deref().ok_or_else(|| {
                CoreError::InvalidArgument("rootfs_path is required for direct-kernel boot".into())
            })?;
            (
                kernel.to_path_buf(),
                kernel.to_string_lossy().into_owned(),
                rootfs.to_string_lossy().into_owned(),
            )
        };

        let volume_path = volume_attachment.as_ref().map(|(_, p)| p.clone());

        // If the booting rootfs is a catalog image with a boot_init (an OCI image
        // imported by `import-oci`), boot it via the agent supervisor. Looked up
        // by the source rootfs path so it works however the image was referenced.
        let boot_init = if prepared_boot.is_some() || is_cloud {
            None
        } else {
            self.state.list_images().ok().and_then(|imgs| {
                imgs.into_iter()
                    .find(|i| i.file_path == record_rootfs_path)
                    .and_then(|i| i.boot_init)
            })
        };

        // Resolve initrd: prefer explicit path, then daemon default (if it exists on
        // the daemon host), then the conventional data-dir location as a last resort.
        // Resolved before kernel_args so the root= flag reflects the actual initrd state.
        let initrd_path = if prepared_boot.is_some() || image_pinned {
            req.initrd_path.clone()
        } else {
            req.initrd_path
                .clone()
                .or_else(|| self.default_initrd.clone().filter(|p| p.exists()))
                .or_else(|| {
                    let conventional = self.storage.data_dir.join("kernels/initramfs-virt.gz");
                    conventional.exists().then_some(conventional)
                })
        };

        let host_shares = resolve_host_shares(&req.mounts)?;

        // NAT direct-kernel VMs pass the static IP as a kernel boot parameter.
        // Cloud VMs (NAT and bridged) use cloud-init for network; kernel_args is None.
        let kernel_args = if is_cloud {
            None
        } else {
            // Direct-kernel boots are NAT or none (bridged requires a cloud image).
            // `none` passes no `ip=`, so the guest configures nothing.
            let base = direct_kernel_base_args(guest_ip, gateway, netmask, initrd_path.is_some());
            let mut args = apply_boot_init(&base, boot_init.as_deref());
            append_guest_exit_arg(&mut args, backend_selection.backend());
            append_host_share_args(&mut args, &host_shares);
            Some(args)
        };

        let vm_config = husker_vmm::VmConfig {
            requested_id: prepared_boot.map(|boot| boot.vm_id),
            name: req.name.clone(),
            vcpu_count: req
                .vcpu_count
                .unwrap_or_else(|| self.default_cpus.unwrap_or(1)),
            mem_size_mib: req
                .mem_size_mib
                .unwrap_or_else(|| self.default_memory.unwrap_or(128)),
            kernel_path: config_kernel_path,
            rootfs_path: disk_path,
            kernel_args,
            initrd_path,
            vsock_cid: cid,
            tap_device: has_host_networking.then(|| tap_name.clone()),
            guest_mac: has_host_networking.then_some(mac),
            vmm: requested_vmm_kind,
            boot,
            seed_path,
            balloon: req.balloon,
            volume_path,
            network_disabled: network_mode == NetworkMode::Isolated,
            factory_recovery: prepared_boot.is_some(),
            reserved_slot: req.reserved_slot,
            host_shares,
        };

        let created = self
            .create_leased_vm(backend_selection, vm_config, resources)
            .await?;
        let backend = created.backend();
        let info = created.info;
        resources.vm_id = Some(info.id);
        if prepared_boot.is_some_and(|boot| boot.vm_id != info.id) {
            return Err(CoreError::InvalidArgument(
                "backend returned a different prepared VM UUID".into(),
            ));
        }
        self.require_idle_vm_can_suspend(&idle, info.id).await?;

        let userdata_status = req.userdata.as_ref().map(|_| UserdataStatus::Pending);
        let now = jiff::Timestamp::now();

        // NAT: persist the allocated IP and gateway; bridged: both stay None (DHCP-assigned).
        let (record_guest_ip, record_host_ip) = if network_mode == NetworkMode::Nat {
            (guest_ip.map(|ip| ip.to_string()), Some(gateway.to_string()))
        } else {
            (None, None)
        };

        let record = VmRecord {
            id: info.id,
            name: req.name,
            state: durable_lifecycle_state(info.state),
            pid: info.pid,
            vcpu_count: info.vcpu_count,
            mem_size_mib: info.mem_size_mib,
            vsock_cid: cid,
            tap_device: has_host_networking.then_some(tap_name),
            host_ip: record_host_ip,
            guest_ip: record_guest_ip,
            kernel_path: record_kernel_path,
            rootfs_path: record_rootfs_path,
            created_at: now,
            updated_at: now,
            userdata: req.userdata,
            userdata_status,
            userdata_env: if req.env.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&req.env).expect("env serializes to JSON"))
            },
            service_id: tags.map(|t| t.service_id),
            service_ordinal: tags.map(|t| t.ordinal),
            vmm: backend,
            boot_mode: if is_cloud {
                BootKind::Uefi
            } else {
                BootKind::DirectKernel
            },
            balloon: req.balloon,
            volume: volume_attachment.map(|(vol_name, _)| vol_name),
            network: network_mode,
            egress_policy: if resolved_egress.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&resolved_egress).expect("egress rules serialize"))
            },
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: idle.idle_timeout_secs,
            suspend_ttl_secs: idle.suspend_ttl_secs,
            auto_resume: idle.auto_resume,
            forked_from: None,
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
            .map_err(map_vm_insert_error)?;

        Ok(record)
    }

    /// Inner create logic without host networking.
    ///
    /// Networking is handled by the VMM backend (e.g. VZ NAT). Supports both
    /// direct-kernel boot and cloud-image (qcow2-to-raw + EFI) boot.
    #[cfg(not(feature = "linux-net"))]
    async fn try_create_vm(
        &self,
        req: CreateVmRequest,
        _resolved_egress: &[crate::egress::ResolvedEgressRule],
        tags: Option<ServiceTag>,
        expiration: Option<&PendingVmExpiration>,
        prepared_boot: Option<&PreparedBoot>,
        resources: &mut AllocatedResources,
    ) -> Result<VmRecord, CoreError> {
        let image_pinned = req.image_digest.is_some();
        // Bridged mode was rejected with the rest of the request validation.
        let network_mode = validate_network_mode(req.network.as_deref())?;

        if !req.mounts.is_empty() && (req.cloud_image.is_some() || req.macos_image.is_some()) {
            return Err(CoreError::InvalidArgument(
                "Apple VZ host mounts (--mount) require a direct-kernel Linux guest".into(),
            ));
        }
        // This build runs a single backend, so the only thing a request for one
        // can do is fail. It still goes to the backend, which decides whether it
        // is the one running; dropping it here would turn `--vmm qemu` into a
        // VM on whatever this daemon happens to run.
        let requested_vmm_kind = req
            .vmm
            .as_deref()
            .map(str::parse::<husker_vmm::VmmKind>)
            .transpose()
            .map_err(backend_selection_error)?;
        let backend_selection = self
            .vmm
            .select_backend(husker_vmm::BackendRequirements {
                requested: requested_vmm_kind,
                boot: if req.macos_image.is_some() {
                    husker_vmm::BootKind::MacOs
                } else if req.cloud_image.is_some() {
                    husker_vmm::BootKind::Efi
                } else {
                    husker_vmm::BootKind::DirectKernel
                },
                has_host_shares: !req.mounts.is_empty(),
            })
            .map_err(backend_selection_error)?;

        let host_shares = resolve_host_shares(&req.mounts)?;
        validate_vz_host_shares(&host_shares)?;

        let idle = crate::idle::resolve_idle_settings(
            &req,
            &self.idle_policy,
            backend_selection.backend(),
        )?;

        let lease = match prepared_boot {
            Some(boot) => boot.lease.clone(),
            None => {
                self.state
                    .begin_limited_vm_lease(&req.name, Uuid::new_v4(), req.admission_limit)?
            }
        };
        let cid = lease.vsock_cid;
        resources.cid = Some(cid);
        resources.host_resource_lease_id = Some(lease.id);
        if let Some(boot) = prepared_boot {
            boot.allocation_entered
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        debug!(cid, "resources allocated");

        let vm_dir = self.storage.vm_dir(&req.name);
        if vm_dir.exists() {
            warn!(name = %req.name, "removing stale VM directory from incomplete cleanup");
            if let Err(e) = tokio::fs::remove_dir_all(&vm_dir).await {
                warn!(dir = %vm_dir.display(), error = %e, "failed to remove stale VM directory");
            }
        }

        if let Some(image) = req.macos_image.as_deref() {
            let bundle = crate::macos_guest::resolve_macos_bundle(&self.storage.data_dir, image)?;
            return self
                .create_macos_vm(
                    req,
                    bundle,
                    backend_selection,
                    network_mode,
                    cid,
                    vm_dir,
                    tags,
                    expiration,
                    resources,
                )
                .await;
        }

        if let Some(image) = req.cloud_image.as_ref() {
            // --volume with --cloud-image is not yet supported on macOS.
            if req.volume.is_some() {
                return Err(CoreError::InvalidArgument(
                    "--volume with --cloud-image is not yet supported on macOS".into(),
                ));
            }

            // Resolve --cloud-image: an existing host path wins; otherwise it
            // names a catalog image of kind "cloud-image".
            let image_path = {
                let as_path = std::path::Path::new(image);
                if as_path.exists() {
                    as_path.to_path_buf()
                } else {
                    let rec = self.state.get_image_by_name(image).map_err(|e| match e {
                        husker_state::StateError::ImageNotFoundByName(_) => {
                            CoreError::InvalidArgument(format!(
                                "cloud image '{image}' is neither an existing file nor a \
                                 catalog image (register one with `husker image import \
                                 --kind cloud-image`)"
                            ))
                        }
                        other => CoreError::State(other),
                    })?;
                    if rec.kind != ImageKind::CloudImage {
                        return Err(CoreError::InvalidArgument(format!(
                            "catalog image '{image}' has kind '{}', not 'cloud-image'",
                            rec.kind
                        )));
                    }
                    PathBuf::from(rec.file_path)
                }
            };

            // Validate the qcow2 magic before any disk I/O.
            husker_storage::validate_cloud_image(&image_path)?;

            // The seed delivers the guest agent; fail fast (before disk conversion)
            // if this build has no embedded agent.
            if self.embedded_agent.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "cloud-image VMs need the embedded guest agent; this build has none \
                     (Apple Silicon builds embed it; rebuild via make install)"
                        .into(),
                ));
            }

            // Register the VM directory for rollback before creating any disk files,
            // so a partial conversion is cleaned up on failure.
            tokio::fs::create_dir_all(&vm_dir)
                .await
                .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;
            resources.vm_dir = Some(vm_dir.clone());

            let disk = vm_dir.join("disk.raw");
            self.storage_driver
                .prepare_cloud_disk(husker_storage::CloudDiskRequest {
                    source: &image_path,
                    destination: &disk,
                    size_bytes: req.disk_size,
                    format: husker_storage::CloudDiskFormat::Raw,
                })
                .await
                .map_err(crate::storage_preparation_error)?;

            // Build the NoCloud seed. VZ NAT assigns addresses via DHCP, so omit
            // network-config and let cloud-init's fallback DHCP client handle it.
            let seed = husker_cloudinit::build_seed(&husker_cloudinit::SeedSpec {
                agent: self.embedded_agent,
                hostname: req.name.clone(),
                instance_id: req.name.clone(),
                ssh_authorized_keys: req.ssh_authorized_keys.clone(),
                network: None,
                mount_volume: false,
            })
            .map_err(seed_error_to_core)?;
            let seed_path = vm_dir.join("seed.img");
            tokio::fs::write(&seed_path, &seed)
                .await
                .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(e)))?;

            let boot = husker_vmm::BootMode::Efi {
                variable_store: vm_dir.join("nvram.bin"),
            };
            let boot_kind = boot.kind();

            // For cloud VMs: kernel_path is unused by EFI boot; record it as empty
            // (mirrors the Linux cloud path). rootfs_path records the source image
            // for provenance (which catalog/host image backed this VM).
            let record_rootfs_path = image_path.to_string_lossy().into_owned();

            let vm_config = husker_vmm::VmConfig {
                requested_id: prepared_boot.map(|boot| boot.vm_id),
                name: req.name.clone(),
                vcpu_count: req
                    .vcpu_count
                    .unwrap_or_else(|| self.default_cpus.unwrap_or(1)),
                mem_size_mib: req
                    .mem_size_mib
                    .unwrap_or_else(|| self.default_memory.unwrap_or(128)),
                kernel_path: PathBuf::new(),
                rootfs_path: disk,
                kernel_args: None,
                initrd_path: None,
                vsock_cid: cid,
                tap_device: None,
                guest_mac: None,
                vmm: requested_vmm_kind,
                boot,
                seed_path: Some(seed_path),
                balloon: req.balloon,
                volume_path: None,
                network_disabled: network_mode == NetworkMode::Isolated,
                factory_recovery: prepared_boot.is_some(),
                reserved_slot: req.reserved_slot,
                host_shares: vec![],
            };

            let created = self
                .create_leased_vm(backend_selection, vm_config, resources)
                .await?;
            let backend = created.backend();
            let info = created.info;
            resources.vm_id = Some(info.id);
            if prepared_boot.is_some_and(|boot| boot.vm_id != info.id) {
                return Err(CoreError::InvalidArgument(
                    "backend returned a different prepared VM UUID".into(),
                ));
            }
            self.require_idle_vm_can_suspend(&idle, info.id).await?;

            let userdata_status = req.userdata.as_ref().map(|_| UserdataStatus::Pending);
            let now = jiff::Timestamp::now();
            let record = VmRecord {
                id: info.id,
                name: req.name,
                state: durable_lifecycle_state(info.state),
                pid: info.pid,
                vcpu_count: info.vcpu_count,
                mem_size_mib: info.mem_size_mib,
                vsock_cid: cid,
                tap_device: None,
                host_ip: None,
                guest_ip: None,
                kernel_path: String::new(),
                rootfs_path: record_rootfs_path,
                created_at: now,
                updated_at: now,
                userdata: req.userdata,
                userdata_status,
                userdata_env: if req.env.is_empty() {
                    None
                } else {
                    Some(serde_json::to_string(&req.env).expect("env serializes to JSON"))
                },
                service_id: tags.map(|t| t.service_id),
                service_ordinal: tags.map(|t| t.ordinal),
                vmm: backend,
                boot_mode: boot_kind,
                balloon: req.balloon,
                volume: None,
                network: network_mode,
                egress_policy: None,
                last_activity_at: now,
                suspended_at: None,
                idle_timeout_secs: idle.idle_timeout_secs,
                suspend_ttl_secs: idle.suspend_ttl_secs,
                auto_resume: idle.auto_resume,
                forked_from: None,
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
                .map_err(map_vm_insert_error)?;

            return Ok(record);
        }

        // ── Direct-kernel boot ───────────────────────────────────────────────

        let kernel = req.kernel_path.as_deref().ok_or_else(|| {
            CoreError::InvalidArgument("kernel_path is required for direct-kernel boot".into())
        })?;
        let rootfs = req.rootfs_path.as_deref().ok_or_else(|| {
            CoreError::InvalidArgument("rootfs_path is required for direct-kernel boot".into())
        })?;
        let vm_rootfs = vm_dir.join("rootfs.ext4");
        // Register ownership before disk preparation so outer rollback also
        // removes any surrounding VM artifacts if preparation fails.
        resources.vm_dir = Some(vm_dir);
        let agent_refresh = self
            .storage_driver
            .prepare_root_disk(husker_storage::RootDiskRequest {
                source: rootfs,
                destination: &vm_rootfs,
                size_bytes: req.disk_size,
                guest_agent: if prepared_boot.is_some() {
                    &[]
                } else {
                    self.embedded_agent
                },
            })
            .await
            .map_err(crate::storage_preparation_error)?;
        crate::report_agent_refresh(&req.name, agent_refresh);

        // The outer per-volume guard spans this resolution through the final
        // VM insert, including all asynchronous preparation below.
        let volume_attachment = self.resolve_volume_attachment(&req.volume)?;

        // Resolve initrd: prefer explicit path, then daemon default (if it exists on
        // the daemon host), then the conventional data-dir location as a last resort.
        let initrd_path = if prepared_boot.is_some() || image_pinned {
            req.initrd_path.clone()
        } else {
            req.initrd_path
                .clone()
                .or_else(|| self.default_initrd.clone().filter(|p| p.exists()))
                .or_else(|| {
                    let conventional = self.storage.data_dir.join("kernels/initramfs-virt.gz");
                    conventional.exists().then_some(conventional)
                })
        };

        let kernel_str = kernel.to_string_lossy().into_owned();
        let rootfs_str = rootfs.to_string_lossy().into_owned();
        let mut kernel_args = String::from(husker_vmm::VZ_DIRECT_KERNEL_ARGS);
        append_guest_exit_arg(&mut kernel_args, backend_selection.backend());
        append_host_share_args(&mut kernel_args, &host_shares);
        let volume_path = volume_attachment.as_ref().map(|(_, p)| p.clone());
        let vm_config = husker_vmm::VmConfig {
            requested_id: prepared_boot.map(|boot| boot.vm_id),
            name: req.name.clone(),
            vcpu_count: req
                .vcpu_count
                .unwrap_or_else(|| self.default_cpus.unwrap_or(1)),
            mem_size_mib: req
                .mem_size_mib
                .unwrap_or_else(|| self.default_memory.unwrap_or(128)),
            kernel_path: kernel.to_path_buf(),
            rootfs_path: vm_rootfs,
            kernel_args: Some(kernel_args),
            initrd_path,
            vsock_cid: cid,
            tap_device: None,
            guest_mac: None,
            vmm: requested_vmm_kind,
            boot: husker_vmm::BootMode::DirectKernel,
            seed_path: None,
            balloon: req.balloon,
            volume_path,
            network_disabled: network_mode == NetworkMode::Isolated,
            factory_recovery: prepared_boot.is_some(),
            reserved_slot: req.reserved_slot,
            host_shares,
        };

        let created = self
            .create_leased_vm(backend_selection, vm_config, resources)
            .await?;
        let backend = created.backend();
        let info = created.info;
        resources.vm_id = Some(info.id);
        if prepared_boot.is_some_and(|boot| boot.vm_id != info.id) {
            return Err(CoreError::InvalidArgument(
                "backend returned a different prepared VM UUID".into(),
            ));
        }
        self.require_idle_vm_can_suspend(&idle, info.id).await?;

        let userdata_status = req.userdata.as_ref().map(|_| UserdataStatus::Pending);
        let now = jiff::Timestamp::now();
        let record = VmRecord {
            id: info.id,
            name: req.name,
            state: durable_lifecycle_state(info.state),
            pid: info.pid,
            vcpu_count: info.vcpu_count,
            mem_size_mib: info.mem_size_mib,
            vsock_cid: cid,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: kernel_str,
            rootfs_path: rootfs_str,
            created_at: now,
            updated_at: now,
            userdata: req.userdata,
            userdata_status,
            userdata_env: if req.env.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&req.env).expect("env serializes to JSON"))
            },
            service_id: tags.map(|t| t.service_id),
            service_ordinal: tags.map(|t| t.ordinal),
            vmm: backend,
            boot_mode: BootKind::DirectKernel,
            balloon: req.balloon,
            volume: volume_attachment.map(|(vol_name, _)| vol_name),
            network: network_mode,
            egress_policy: None,
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: idle.idle_timeout_secs,
            suspend_ttl_secs: idle.suspend_ttl_secs,
            auto_resume: idle.auto_resume,
            forked_from: None,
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
            .map_err(map_vm_insert_error)?;

        Ok(record)
    }

    /// Roll back partially allocated resources in reverse order. Never remove
    /// backing files or release an identity while a VMM may still own them.
    /// The VMM must prove the attempt it ran in this process holds nothing
    /// (`abort_create`); without that proof, everything stays allocated and
    /// rollback remains pending. Factory allocations keep their stricter
    /// journal-backed destruction protocol.
    pub(crate) async fn rollback_create(
        &self,
        resources: AllocatedResources,
    ) -> Result<(), CoreError> {
        if resources.backend_allocation_entered && resources.vm_id.is_none() {
            return Err(CoreError::Io(
                "backend allocation returned without a VM identity; destruction is unconfirmed"
                    .into(),
            ));
        }
        if let Some(vm_id) = resources.vm_id {
            debug!(%vm_id, "rolling back: destroying VM");
            let factory_job = self
                .state
                .job_for_vm(vm_id)
                .map_err(|error| CoreError::Io(error.to_string()))?;
            if let Some(job) = factory_job {
                let lease = resources.host_resource_lease_id.ok_or_else(|| {
                    CoreError::Io("factory rollback has no creation lease".into())
                })?;
                self.destroy_factory_allocation(
                    job.id,
                    vm_id,
                    Some(lease),
                    crate::job_boot::FactoryTeardown::AbortAttempt,
                )
                .await?;
            } else {
                self.vmm.abort_create(vm_id).await?;
                if let Some(lease) = resources.host_resource_lease_id {
                    // The backend has forgotten the aborted VM, so keep the
                    // proof before the fallible receipt write: recovery can
                    // then release the lease without asking the backend.
                    self.destroyed_creation_leases.lock().insert(lease, vm_id);
                    self.state
                        .record_host_resource_lease_destruction(lease, vm_id)?;
                    self.destroyed_creation_leases.lock().remove(&lease);
                }
            }
        }
        if let Some(ref dir) = resources.vm_dir {
            debug!(dir = %dir.display(), "rolling back: removing VM directory");
            if let Err(error) = tokio::fs::remove_dir_all(dir).await
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(CoreError::Io(format!(
                    "rollback: remove VM directory {}: {error}",
                    dir.display()
                )));
            }
        }
        #[cfg(feature = "linux-net")]
        if let Some(ref tap) = resources.tap_name {
            debug!(tap, "rolling back: removing TAP");
            self.remove_tap_host_resources(tap).await?;
        }
        #[cfg(not(feature = "linux-net"))]
        if resources.host_resource_lease_id.is_none()
            && let Some(cid) = resources.cid
        {
            debug!(cid, "rolling back: releasing CID");
            self.state.release_cid(cid)?;
        }
        let release_lease = || match resources.host_resource_lease_id {
            Some(lease_id) => self.state.release_host_resource_lease(lease_id),
            None => Ok(()),
        };
        #[cfg(feature = "linux-net")]
        self.retire_address_owner(resources.guest_ip, release_lease)?;
        #[cfg(not(feature = "linux-net"))]
        release_lease()?;
        Ok(())
    }

    /// Stop a running or paused VM.
    ///
    /// Idempotent: stopping an already stopped VM is a no-op.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]): once the guest
    /// is asked to shut down, or a stuck save or restore is interrupted, the
    /// record has to follow even when the request is gone.
    pub async fn stop_vm(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("stop", name, async move {
            core.stop_vm_inner(&owned_name).await
        })
        .await
    }

    async fn stop_vm_inner(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        info!(%name, "stopping VM");
        // Stop competes with suspend/resume/destroy and port-forward mutation
        // on every platform, so resolve the generation only after holding the
        // same per-name mutation lock used by those operations.
        // A save or restore the backend never completed holds the name lock
        // indefinitely; interrupt it so this stop does not queue behind it.
        let stuck = self.lookup_vm(name).ok().and_then(|vm| {
            self.take_over_stuck_operation(vm.id)
                .map(|kind| (vm.id, kind))
        });
        let _stop_guard = self.vm_name_lock(name).lock_owned().await;
        let mut record = self.lookup_vm(name)?;
        let pending = stuck
            .filter(|(id, _)| *id == record.id)
            .map(|(_, kind)| kind)
            .or_else(|| self.wedged_operation(record.id));
        if let Some(kind) = pending {
            let cleaned = self.finish_taken_over(&record, kind).await?;
            if cleaned && kind == crate::long_ops::OperationKind::Restore {
                // The abandoned restore is gone and the VM is back to what it
                // was before it: suspended, with its checkpoint intact for a
                // retry. Stopping it would discard that checkpoint.
                return Ok(());
            }
            record = self.lookup_vm(name)?;
        }
        self.require_reconciled_fork_source(&record)?;
        self.ensure_vm_is_not_pool_template(&record)?;
        match record.state {
            VmLifecycleState::Running | VmLifecycleState::Paused => {}
            VmLifecycleState::Stopped => {
                // Usually a no-op. A save that was just taken over, or an earlier
                // stop that failed halfway, still has its forwards to release.
                debug!(%name, "VM already stopped");
                return self.release_forwards_of_ended_vm(record.id);
            }
            VmLifecycleState::Suspended => {
                // The process is already gone. Record the stop before discarding
                // the slot: if the write fails the VM is still suspended, and
                // the slot is the only copy of its memory.
                self.cancel_userdata_job(record.id).await;
                self.state.mark_vm_stopped(record.id)?;
                let _ = tokio::fs::remove_dir_all(self.suspend_slot_dir(record.id)).await;
                self.guest_protocol_versions.lock().remove(&record.id);
                self.finish_userdata_interruption(record.id);
                return self.release_forwards_of_ended_vm(record.id);
            }
            _ => {
                return Err(CoreError::InvalidState {
                    name: name.into(),
                    actual: record.state.to_string(),
                    expected: "running or paused".into(),
                });
            }
        }
        let interrupted = self.cancel_userdata_job(record.id).await;
        self.shut_down_guest(&record).await;
        if let Err(error) = self.vmm.stop_vm(record.id).await {
            self.recover_userdata_after_lifecycle_failure_locked(&record, interrupted)
                .await;
            return Err(error.into());
        }
        if let Err(error) = self.state.mark_vm_stopped(record.id) {
            self.finish_userdata_interruption(record.id);
            return Err(error.into());
        }
        self.guest_protocol_versions.lock().remove(&record.id);
        self.finish_userdata_interruption(record.id);
        self.release_forwards_of_ended_vm(record.id)
    }

    /// Pause a running VM.
    ///
    /// Idempotent: pausing an already paused VM is a no-op.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]), so the record
    /// always follows the guest.
    pub async fn pause_vm(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("pause", name, async move {
            core.pause_vm_inner(&owned_name).await
        })
        .await
    }

    async fn pause_vm_inner(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        info!(%name, "pausing VM");
        let _pause_guard = self.vm_name_lock(name).lock_owned().await;
        let record = self.lookup_vm(name)?;
        self.ensure_vm_is_not_pool_template(&record)?;
        match record.state {
            VmLifecycleState::Running => {}
            VmLifecycleState::Paused => {
                debug!(%name, "VM already paused; pause is a no-op");
                return Ok(());
            }
            _ => {
                return Err(CoreError::InvalidState {
                    name: name.into(),
                    actual: record.state.to_string(),
                    expected: "running".into(),
                });
            }
        }
        let interrupted = self.cancel_userdata_job(record.id).await;
        if let Err(error) = self.vmm.pause_vm(record.id).await {
            self.recover_userdata_after_lifecycle_failure_locked(&record, interrupted)
                .await;
            return Err(error.into());
        }
        if let Err(error) = self
            .state
            .update_vm_state(record.id, VmLifecycleState::Paused)
        {
            // The durable transition failed after the backend paused. Restore
            // the original live guest before deciding whether userdata can run.
            let _ = self.vmm.resume_vm(record.id).await;
            self.recover_userdata_after_lifecycle_failure_locked(&record, interrupted)
                .await;
            return Err(error.into());
        }
        self.finish_userdata_interruption(record.id);
        Ok(())
    }

    /// Destroy a VM and clean up all associated resources.
    ///
    /// If the VM is already stopped or the VMM backend no longer tracks it
    /// (e.g. after a daemon restart), the VMM destroy step is skipped and
    /// only state/storage cleanup is performed.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]): a teardown that
    /// has begun retires the record even when the request is gone.
    pub async fn destroy_vm(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("destroy", name, async move {
            core.destroy_vm_inner(&owned_name).await
        })
        .await
    }

    async fn destroy_vm_inner(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let record = self.lookup_vm(name)?;
        // See `stop_vm`: do not queue behind a save or restore that the
        // backend never completed.
        let stuck = self.take_over_stuck_operation(record.id);
        let _name_guard = self.vm_name_lock(name).lock_owned().await;
        let record = match stuck.or_else(|| self.wedged_operation(record.id)) {
            Some(kind) => {
                self.finish_taken_over(&record, kind).await?;
                self.state.get_vm(record.id)?
            }
            None => record,
        };
        self.destroy_vm_recoverable_locked(&record).await
    }

    /// Destroy the VM called `name` only if it is still the generation `id`.
    ///
    /// The comparison runs under the name lock, so a replacement created
    /// under the same name after the caller looked is never touched: the
    /// result is `VmNotFound`, the same as for a name that no longer exists.
    pub async fn destroy_vm_generation(
        self: &Arc<Self>,
        name: &str,
        id: uuid::Uuid,
    ) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("destroy", name, async move {
            let _name_guard = core.vm_name_lock(&owned_name).lock_owned().await;
            let record = core.lookup_vm(&owned_name)?;
            if record.id != id {
                return Err(CoreError::VmNotFound(owned_name));
            }
            core.destroy_vm_recoverable_locked(&record).await
        })
        .await
    }

    /// Destroy a VM without acquiring the name lock.
    ///
    /// Callers MUST already hold the per-VM-name lock. Used internally by
    /// `create_vm_record` when replacing a stopped VM atomically within the
    /// same critical section, and by the idle-policy reap path (see
    /// `idle_policy_tick`), which holds the lock across its own re-check.
    ///
    /// The supplied record identifies one generation of a reusable VM name.
    /// If that generation was retired while the caller waited for the name
    /// lock, its destroy is already complete and must not touch the replacement.
    pub(crate) async fn destroy_vm_locked(&self, record: &VmRecord) -> Result<(), CoreError> {
        let mut interrupted = false;
        self.destroy_vm_generation_locked(record, None, &mut interrupted)
            .await
    }

    /// Destroy a live generation while preserving an interrupted userdata job
    /// if cleanup fails before the guest is actually retired.
    pub(crate) async fn destroy_vm_recoverable_locked(
        self: &Arc<Self>,
        record: &VmRecord,
    ) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let mut interrupted = false;
        let result = self
            .destroy_vm_generation_locked(record, None, &mut interrupted)
            .await;
        if result.is_err() {
            self.recover_userdata_after_lifecycle_failure_locked(record, interrupted)
                .await;
        }
        result
    }

    /// Destroy the exact template generation owned by `pool` and retire both
    /// state records atomically after external cleanup succeeds.
    pub(crate) async fn destroy_pool_template_locked(
        &self,
        record: &VmRecord,
        pool: &PoolRecord,
    ) -> Result<(), CoreError> {
        let mut interrupted = false;
        self.destroy_vm_generation_locked(record, Some(pool), &mut interrupted)
            .await
    }

    async fn destroy_vm_generation_locked(
        &self,
        record: &VmRecord,
        owning_pool: Option<&PoolRecord>,
        interrupted: &mut bool,
    ) -> Result<(), CoreError> {
        let name = record.name.as_str();

        // Act on the record as it is under the name lock. The caller may have
        // read its copy before waiting for the lock, and by now the VM can have
        // given up resources that belong to someone else.
        let record = &match self.state.get_vm_by_name(name) {
            Ok(current) if current.id == record.id => current,
            Ok(current) => {
                if let Some(pool) = owning_pool {
                    return Err(CoreError::PoolTemplateUnavailable {
                        pool: pool.name.clone(),
                        template: pool.template_vm_id,
                    });
                }
                info!(
                    %name,
                    requested_id = %record.id,
                    current_id = %current.id,
                    "VM generation was replaced while destroy waited; leaving replacement intact"
                );
                return Ok(());
            }
            Err(husker_state::StateError::VmNotFoundByName(_)) => {
                if let Some(pool) = owning_pool {
                    return match self.state.get_pool_by_name(&pool.name) {
                        Ok(_) => Err(CoreError::PoolTemplateUnavailable {
                            pool: pool.name.clone(),
                            template: pool.template_vm_id,
                        }),
                        Err(husker_state::StateError::PoolNotFoundByName(_)) => {
                            Err(CoreError::PoolNotFound(pool.name.clone()))
                        }
                        Err(error) => Err(CoreError::State(error)),
                    };
                }
                debug!(
                    %name,
                    requested_id = %record.id,
                    "VM generation was already retired; destroy is a no-op"
                );
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };

        self.require_reconciled_fork_source(record)?;
        match self.state.get_pool_by_template_vm_id(record.id)? {
            Some(pool)
                if owning_pool.is_some_and(|owner| {
                    owner.id == pool.id && owner.template_vm_id == record.id
                }) => {}
            Some(pool) => {
                return Err(CoreError::PoolTemplateOwned {
                    vm: record.name.clone(),
                    pool: pool.name,
                });
            }
            None => {
                if let Some(pool) = owning_pool {
                    return Err(CoreError::PoolNotFound(pool.name.clone()));
                }
            }
        }

        info!(%name, "destroying VM");

        // Userdata owns an agent session and may still be writing its log or
        // terminal status. Cancel and join it before the VMM, files, or state
        // record disappear. The interruption flag lets recoverable callers
        // restart the job if destruction fails while the guest remains live.
        *interrupted = self.cancel_userdata_job(record.id).await;

        // A live guest gets to flush and end itself before its process is
        // killed; a stopped, failed or suspended one has no process to ask.
        if record.state.is_live() {
            self.shut_down_guest(record).await;
        }

        let factory_job = self
            .state
            .job_for_vm(record.id)
            .map_err(|error| CoreError::InvalidArgument(error.to_string()))?;
        let destruction = if let Some(job) = &factory_job {
            if job.vm_destroyed {
                Ok(())
            } else {
                let leases: Vec<_> = self
                    .state
                    .list_host_resource_leases()?
                    .into_iter()
                    .filter(|lease| lease.vm_id == Some(record.id) || lease.vm_name == name)
                    .collect();
                if leases.len() > 1 {
                    return Err(CoreError::InvalidArgument(
                        "factory destruction has conflicting creation lease owners".into(),
                    ));
                }
                self.destroy_factory_allocation(
                    job.id,
                    record.id,
                    leases.first().map(|lease| lease.id),
                    crate::job_boot::FactoryTeardown::Destroy,
                )
                .await
            }
        } else {
            self.vmm
                .destroy_vm(record.id)
                .await
                .map_err(CoreError::from)
        };
        match destruction {
            Ok(()) => {
                self.state
                    .record_job_vm_destruction(record.id)
                    .map_err(|error| CoreError::InvalidArgument(error.to_string()))?;
            }
            Err(CoreError::Vmm(husker_vmm::VmmError::VmNotFound(_))) => {
                if self
                    .state
                    .job_for_vm(record.id)
                    .map_err(|error| CoreError::InvalidArgument(error.to_string()))?
                    .is_some_and(|job| !job.vm_destroyed)
                {
                    return Err(CoreError::InvalidArgument(
                        "factory VMM absence has no confirmed destruction receipt".into(),
                    ));
                }
                debug!(%name, "VM not in VMM backend, cleaning up state only");
            }
            Err(e) => return Err(e),
        }

        // A failure here retains the record for retry. Every step up to the
        // record's retirement can be repeated.
        let vm_dir = self.storage.vm_dir(&record.name);
        if let Err(e) = tokio::fs::remove_dir_all(&vm_dir).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(CoreError::InvalidArgument(format!(
                "remove VM directory during destruction: {e}"
            )));
        }

        // Clean up network resources. Port forwards live in two places:
        // 1. nftables rules in the kernel (removed by remove_all_port_forwards)
        // 2. SQLite records in the state store (removed by delete_port_forwards_for_vm)
        // Both must be cleaned up. Deleting the TAP automatically detaches it
        // from the bridge.
        #[cfg(feature = "linux-net")]
        {
            // Read before the DB rows disappear below: needed to build each
            // forward's `husker-pf:<tap>:<host_port>` comment key so the idle
            // policy's counter baselines do not outlive the VM they belong to.
            let forwards = self
                .state
                .list_port_forwards_for_vm(record.id)
                .unwrap_or_default();

            let host_cleanup = self.release_vm_host_network(record).await;
            if let Some(ref tap) = record.tap_device
                && host_cleanup.is_ok()
            {
                let mut nc = self.network_counters.lock();
                for pf in &forwards {
                    nc.remove(&format!("husker-pf:{tap}:{}", pf.host_port));
                }
            }

            // A reaped *suspended* VM may still have a bound resume-listener
            // `PortProxy` (installed by `suspend_vm_locked`). Drop it here so
            // the host port it holds is freed instead of staying bound, which
            // would otherwise surface as EADDRINUSE the next time the port is
            // reused.
            self.close_resume_listeners(record.id, &[]);

            if let Err(error) = host_cleanup {
                if owning_pool.is_none() {
                    self.state.mark_vm_stopped(record.id)?;
                }
                warn!(%name, %error, "host cleanup failed; retained VM ownership for retry");
                return Err(error);
            }
        }

        // Abort any macOS userspace port-forward listeners before dropping the
        // rows. (`destroy_vm` already holds the per-VM name lock.)
        #[cfg(not(feature = "linux-net"))]
        self.port_proxy.stop_all(record.id);

        let serial_log = self.runtime_dir.join(self.vmm.serial_log_file(record.id));
        for path in [
            husker_vmm::serial_log::compaction_staging_path(&serial_log),
            serial_log,
        ] {
            if let Err(e) = remove_file_best_effort(&path).await {
                warn!(%name, path = %path.display(), error = %e, "failed to remove serial log during destroy");
            }
        }

        // The userdata log is optional (only VMs with userdata have one), so
        // its absence is not worth a warning.
        let userdata_log = self.runtime_dir.join(format!("{}.userdata.log", record.id));
        let _ = remove_file_best_effort(&userdata_log).await;

        let boot_log = self.runtime_dir.join(format!("{}.boot.log", record.id));
        if let Err(e) = remove_file_best_effort(&boot_log).await {
            warn!(%name, path = %boot_log.display(), error = %e, "failed to remove boot log during destroy");
        }

        let suspend_slot = self.suspend_slot_dir(record.id);
        if let Err(e) = tokio::fs::remove_dir_all(&suspend_slot).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!(%name, dir = %suspend_slot.display(), error = %e, "failed to remove suspend slot during destroy");
        }

        // Drop this VM's idle-policy bookkeeping. Without this every destroyed
        // VM leaks a map entry forever (a slow but unbounded memory leak in a
        // long-running daemon that creates/destroys VMs continuously).
        self.control_plane_last_active.lock().remove(&record.id);
        self.network_last_active.lock().remove(&record.id);
        self.active_sessions.lock().remove(&record.id);
        self.guest_protocol_versions.lock().remove(&record.id);

        let retire = || match owning_pool {
            Some(pool) => self.state.retire_pool_template(pool.id, record.id),
            None => self.state.retire_vm(record.id),
        };
        #[cfg(feature = "linux-net")]
        self.retire_address_owner(crate::host_resources::guest_address(record), retire)?;
        #[cfg(not(feature = "linux-net"))]
        retire()?;
        info!(%name, "VM destroyed");
        Ok(())
    }

    /// List all VMs.
    pub fn list_vms(&self) -> Result<Vec<VmRecord>, CoreError> {
        Ok(self.state.list_vms()?)
    }

    /// Count the VMs and the running ones without loading their records.
    pub fn vm_counts(&self) -> Result<husker_state::VmCounts, CoreError> {
        Ok(self.state.count_vms()?)
    }

    /// Aggregate VM state and per-service counts directly in SQL.
    pub fn vm_fleet_stats(&self) -> Result<husker_state::VmFleetStats, CoreError> {
        Ok(self.state.vm_fleet_stats()?)
    }

    /// Return the durable hard-lifetime policy for a VM generation.
    pub fn get_vm_expiration(&self, vm_id: Uuid) -> Result<Option<VmExpirationRecord>, CoreError> {
        Ok(self.state.get_vm_expiration(vm_id)?)
    }

    /// Fetch hard-lifetime policies for a specific set of VM IDs.
    pub fn get_vm_expirations_for_ids(
        &self,
        vm_ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, VmExpirationRecord>, CoreError> {
        Ok(self.state.get_vm_expirations_for_ids(vm_ids)?)
    }

    /// List all configured hard-lifetime policies.
    pub fn list_vm_expirations(&self) -> Result<Vec<VmExpirationRecord>, CoreError> {
        Ok(self.state.list_vm_expirations()?)
    }

    /// Reap every VM generation whose durable hard lifetime has elapsed.
    ///
    /// Each candidate is re-read under its name lock before destruction. A
    /// failed cleanup retains both the VM and expiration records so the next
    /// daemon tick retries it. Each destruction runs on its own task (see
    /// [`Self::run_to_completion`]), so shutdown does not cut it short.
    pub async fn expiration_tick(self: &Arc<Self>)
    where
        B: 'static,
    {
        let expired = match self.state.list_expired_vm_ids(jiff::Timestamp::now()) {
            Ok(ids) => ids,
            Err(error) => {
                warn!(%error, "expiration tick: list expired VMs failed");
                return;
            }
        };
        for id in expired {
            let core = Arc::clone(self);
            let reaped = self
                .run_to_completion("expiration", &id.to_string(), async move {
                    core.reap_expired_vm(id).await
                })
                .await;
            if let Err(error) = reaped {
                warn!(%id, %error, "expiration tick: reap failed");
            }
        }
    }

    async fn reap_expired_vm(self: &Arc<Self>, id: Uuid) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let record = match self.state.get_vm(id) {
            Err(husker_state::StateError::VmNotFound(_)) => return Ok(()),
            other => other?,
        };
        let _guard = self.vm_name_lock(&record.name).lock_owned().await;
        let fresh = match self.state.get_vm(id) {
            Err(husker_state::StateError::VmNotFound(_)) => return Ok(()),
            other => other?,
        };
        let expired = self
            .state
            .get_vm_expiration(id)?
            .is_some_and(|policy| policy.expires_at <= jiff::Timestamp::now());
        if expired {
            self.destroy_vm_recoverable_locked(&fresh).await?;
            info!(vm = %fresh.name, %id, "expired VM reaped");
        }
        Ok(())
    }

    /// The capability-defining backend kind of this daemon's VMM backend
    /// (e.g. `"firecracker"`, `"apple_vz"`). Used to advertise daemon
    /// capabilities over the API.
    pub fn backend_kind(&self) -> &'static str {
        self.vmm.backend_kind()
    }

    /// What this daemon's backend can actually do, for advertising over the API.
    pub fn backend_capabilities(&self) -> husker_vmm::Capabilities {
        self.vmm.capabilities()
    }

    /// List one page of VMs, in creation order, with the state of each
    /// returned VM refreshed against the backend.
    ///
    /// The refresh detects guest-initiated shutdowns (process exited without
    /// the daemon observing it). Prefer this for user-facing reads; use
    /// `list_vms` for internal callers that do not need a liveness check
    /// (e.g. the health endpoint, which is called on a tight monitoring loop
    /// and can tolerate VM counts lagging one reconcile interval).
    ///
    /// The page is cut before the refresh, so a consumer walking a large
    /// fleet pays the liveness probes only for the VMs it receives. `total`
    /// is the size of the whole fleet at the time of the read; an offset past
    /// the end yields an empty page, and `limit: None` returns every VM from
    /// `offset` on.
    ///
    /// Guest-IP discovery costs up to two 1-second timeouts per running EFI
    /// VM without an IP whose agent is slow or unresponsive. Probes run at
    /// most 16 at a time, so a page of N such VMs takes roughly N / 16 x 2
    /// seconds in the worst case.
    pub async fn list_vms_page(
        &self,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<VmPage, CoreError> {
        use futures_util::stream::StreamExt;
        let (page, total) = self.state.list_vms_page(offset, limit)?;
        // Each VM's refresh does a backend liveness probe and (for EFI VMs) a vsock
        // round-trip that can each block up to ~1s. Running them sequentially makes
        // `list` O(N x 2s) worst-case; overlap the I/O waits with bounded, in-order
        // concurrency instead. `buffered` preserves input order and never runs more
        // than the cap at once, so a large fleet cannot fan out unbounded connects.
        const MAX_CONCURRENT_REFRESHES: usize = 16;
        let items = futures_util::stream::iter(page)
            .map(|vm| async move {
                let mut refreshed = self.refresh_vm_liveness(&vm).await;
                self.discover_guest_ip(&mut refreshed).await;
                refreshed
            })
            .buffered(MAX_CONCURRENT_REFRESHES)
            .collect::<Vec<VmRecord>>()
            .await;
        Ok(VmPage { items, total })
    }

    /// Get info about a specific VM.
    pub fn get_vm(&self, name: &str) -> Result<VmRecord, CoreError> {
        self.lookup_vm(name)
    }

    /// Get a VM by name with its state refreshed against the backend.
    ///
    /// Detects guest-initiated shutdowns. Prefer this for user-facing reads.
    pub async fn get_vm_refreshed(&self, name: &str) -> Result<VmRecord, CoreError> {
        let record = self.get_vm(name)?;
        let mut refreshed = self.refresh_vm_liveness(&record).await;
        self.discover_guest_ip(&mut refreshed).await;
        Ok(refreshed)
    }

    pub(crate) fn lookup_vm(&self, name: &str) -> Result<VmRecord, CoreError> {
        self.state.get_vm_by_name(name).map_err(|e| match e {
            husker_state::StateError::VmNotFoundByName(_) => CoreError::VmNotFound(name.into()),
            other => CoreError::State(other),
        })
    }
}

pub(crate) fn map_vm_insert_error(error: husker_state::StateError) -> CoreError {
    match error {
        husker_state::StateError::VmAlreadyExists(name) => CoreError::VmAlreadyExists(name),
        husker_state::StateError::VolumeAttached { volume, vm } => {
            CoreError::VolumeAttached { volume, vm }
        }
        husker_state::StateError::VolumeNotFoundByName(name) => CoreError::VolumeNotFound(name),
        other => CoreError::State(other),
    }
}

fn backend_selection_error(error: husker_vmm::VmmError) -> CoreError {
    match error {
        husker_vmm::VmmError::InvalidConfig(message) => CoreError::InvalidArgument(message),
        other => CoreError::Vmm(other),
    }
}

/// The error for a boot image path that does not exist on the daemon host. A
/// path the request named is the request's mistake; a path the daemon filled
/// from its default is a gap on the daemon host and is reported as such, with
/// the path so the operator knows what to provide.
fn boot_image_missing(image: BootImage, path: PathBuf, from_default: bool) -> CoreError {
    if from_default {
        CoreError::DefaultImageMissing { image, path }
    } else {
        CoreError::InvalidArgument(format!("{image} not found: {}", path.display()))
    }
}

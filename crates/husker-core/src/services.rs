use super::*;

impl<B: VmmBackend> HuskerCore<B> {
    fn reconcile_lock(&self, id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        self.reconcile_locks.get(&id)
    }

    /// Create a host group.
    pub fn create_host_group(
        &self,
        req: CreateHostGroupRequest,
    ) -> Result<HostGroupRecord, CoreError> {
        validate_resource_name("host group", &req.name)?;
        let record = HostGroupRecord {
            id: Uuid::new_v4(),
            name: req.name,
            description: req.description,
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
        };
        self.state.insert_host_group(&record).map_err(|e| match e {
            husker_state::StateError::HostGroupAlreadyExists(name) => {
                CoreError::HostGroupAlreadyExists(name)
            }
            other => CoreError::State(other),
        })?;
        Ok(record)
    }

    /// List all host groups.
    pub fn list_host_groups(&self) -> Result<Vec<HostGroupRecord>, CoreError> {
        Ok(self.state.list_host_groups()?)
    }

    /// Get a host group by name.
    pub fn get_host_group(&self, name: &str) -> Result<HostGroupRecord, CoreError> {
        self.state
            .get_host_group_by_name(name)
            .map_err(|e| match e {
                husker_state::StateError::HostGroupNotFoundByName(_) => {
                    CoreError::HostGroupNotFound(name.into())
                }
                other => CoreError::State(other),
            })
    }

    /// Delete a host group by name.
    pub fn delete_host_group(&self, name: &str) -> Result<(), CoreError> {
        let record = self.get_host_group(name)?;
        self.state
            .delete_host_group(record.id)
            .map_err(|e| match e {
                husker_state::StateError::HostGroupNotFound(_) => {
                    CoreError::HostGroupNotFound(name.into())
                }
                other => CoreError::State(other),
            })
    }

    /// Create a service and reconcile it to its desired instance count.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn create_service(
        self: &Arc<Self>,
        req: CreateServiceRequest,
    ) -> Result<(ServiceRecord, ReconcileOutcome), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let name = req.name.clone();
        self.run_to_completion("create service", &name, async move {
            core.create_service_inner(req).await
        })
        .await
    }

    async fn create_service_inner(
        self: &Arc<Self>,
        req: CreateServiceRequest,
    ) -> Result<(ServiceRecord, ReconcileOutcome), CoreError>
    where
        B: 'static,
    {
        validate_resource_name("service", &req.name)?;
        let desired_instances = req.desired_instances.unwrap_or(1);
        validate_service_instance_names(&req.name, desired_instances)?;
        if let Some(ref volume) = req.volume
            && desired_instances > 1
        {
            return Err(CoreError::InvalidArgument(format!(
                "service '{}' requests {desired_instances} instances with volume '{volume}': \
                 volumes are exclusive-attach, so a volume-backed service is limited to 1 instance",
                req.name,
            )));
        }

        // cloud-image services are not yet supported on macOS; reject before
        // persisting the ServiceRecord so the error surfaces immediately.
        #[cfg(not(feature = "linux-net"))]
        if req.cloud_image.is_some() {
            return Err(CoreError::InvalidArgument(
                "cloud-image services are not yet supported on macOS".into(),
            ));
        }

        let (rootfs, kernel) = if req.cloud_image.is_some() {
            (
                req.rootfs_path.unwrap_or_default(),
                req.kernel_path.unwrap_or_default(),
            )
        } else {
            // Fall back to the daemon's configured defaults when the client omits
            // them, mirroring create_vm_record. The client omits unspecified paths
            // (so a remote client does not send its own local paths), so the daemon
            // must resolve them here too or service create would reject valid input.
            (
                req.rootfs_path
                    .or_else(|| self.default_rootfs.clone())
                    .ok_or_else(|| {
                        CoreError::InvalidArgument(
                            "service requires a rootfs (--image or --rootfs) or --cloud-image, \
                             and the daemon has no default rootfs"
                                .into(),
                        )
                    })?,
                req.kernel_path
                    .or_else(|| self.default_kernel.clone())
                    .ok_or_else(|| {
                        CoreError::InvalidArgument(
                            "service requires a kernel, and the daemon has no default kernel"
                                .into(),
                        )
                    })?,
            )
        };

        let host_group_id = match req.host_group.as_deref() {
            Some(group_name) => Some(
                self.state
                    .get_host_group_by_name(group_name)
                    .map_err(|e| match e {
                        husker_state::StateError::HostGroupNotFoundByName(_) => {
                            CoreError::HostGroupNotFound(group_name.into())
                        }
                        other => CoreError::State(other),
                    })?
                    .id,
            ),
            None => None,
        };

        // Validate the volume name now so a typo'd volume fails service creation
        // immediately rather than at instance spawn time.
        self.resolve_volume_attachment(&req.volume)?;

        let now = jiff::Timestamp::now();
        let record = ServiceRecord {
            id: Uuid::new_v4(),
            name: req.name,
            host_group_id,
            desired_instances,
            image: req.image,
            kernel_path: kernel.to_string_lossy().into_owned(),
            rootfs_path: rootfs.to_string_lossy().into_owned(),
            initrd_path: req.initrd_path.map(|p| p.to_string_lossy().into_owned()),
            vcpu_count: req.vcpu_count,
            mem_size_mib: req.mem_size_mib,
            userdata: req.userdata,
            userdata_env: if req.env.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&req.env).expect("env serializes to JSON"))
            },
            created_at: now,
            updated_at: now,
            cloud_image: req.cloud_image,
            disk_size: req.disk_size,
            balloon: req.balloon,
            volume: req.volume,
        };
        // Held from before the row is visible, so the outcome reports the
        // instances created here rather than losing them to a periodic pass.
        let _guard = self.reconcile_lock(record.id).lock_owned().await;
        self.state.insert_service(&record).map_err(|e| match e {
            husker_state::StateError::ServiceAlreadyExists(name) => {
                CoreError::ServiceAlreadyExists(name)
            }
            other => CoreError::State(other),
        })?;

        let outcome = self.reconcile_service_locked(&record).await;
        Ok((record, outcome))
    }

    /// List all services.
    pub fn list_services(&self) -> Result<Vec<ServiceRecord>, CoreError> {
        Ok(self.state.list_services()?)
    }

    /// Get a service by name.
    pub fn get_service(&self, name: &str) -> Result<ServiceRecord, CoreError> {
        self.state.get_service_by_name(name).map_err(|e| match e {
            husker_state::StateError::ServiceNotFoundByName(_) => {
                CoreError::ServiceNotFound(name.into())
            }
            other => CoreError::State(other),
        })
    }

    /// Scale a service to the desired instance count and reconcile.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn scale_service(
        self: &Arc<Self>,
        name: &str,
        desired_instances: u32,
    ) -> Result<(ServiceRecord, ReconcileOutcome), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("scale service", name, async move {
            core.scale_service_inner(&owned_name, desired_instances)
                .await
        })
        .await
    }

    async fn scale_service_inner(
        self: &Arc<Self>,
        name: &str,
        desired_instances: u32,
    ) -> Result<(ServiceRecord, ReconcileOutcome), CoreError>
    where
        B: 'static,
    {
        let record = self.get_service(name)?;
        validate_service_instance_names(name, desired_instances)?;
        if let Some(ref volume) = record.volume
            && desired_instances > 1
        {
            return Err(CoreError::InvalidArgument(format!(
                "cannot scale service '{name}' to {desired_instances} instances with volume \
                 '{volume}': volumes are exclusive-attach, so a volume-backed service is \
                 limited to 1 instance",
            )));
        }
        let _guard = self.reconcile_lock(record.id).lock_owned().await;
        let record = self.set_desired_instances_locked(&record, desired_instances)?;
        let outcome = self.reconcile_service_locked(&record).await;
        Ok((record, outcome))
    }

    /// Persist a new desired count and return the updated row. The service may
    /// have been deleted while the caller waited for the reconcile lock.
    fn set_desired_instances_locked(
        &self,
        record: &ServiceRecord,
        desired_instances: u32,
    ) -> Result<ServiceRecord, CoreError> {
        self.state
            .update_service_desired_instances(record.id, desired_instances)
            .and_then(|()| self.state.get_service(record.id))
            .map_err(|e| match e {
                husker_state::StateError::ServiceNotFound(_) => {
                    CoreError::ServiceNotFound(record.name.clone())
                }
                other => CoreError::State(other),
            })
    }

    /// Destroy all instances, then delete the service row.
    ///
    /// The row is scaled to zero first. If any instance fails to destroy, the
    /// row is retained at zero instances and the error returned, so nothing
    /// recreates the instances already gone and the delete can be repeated.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn delete_service(self: &Arc<Self>, name: &str) -> Result<ReconcileOutcome, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("delete service", name, async move {
            core.delete_service_inner(&owned_name).await
        })
        .await
    }

    async fn delete_service_inner(
        self: &Arc<Self>,
        name: &str,
    ) -> Result<ReconcileOutcome, CoreError>
    where
        B: 'static,
    {
        let record = self.get_service(name)?;
        // Held until the row is gone, so no other pass can recreate an instance
        // between the teardown and the row's deletion.
        let _guard = self.reconcile_lock(record.id).lock_owned().await;
        let record = self.set_desired_instances_locked(&record, 0)?;
        let outcome = self.reconcile_service_locked(&record).await;
        if !outcome.failed.is_empty() {
            let (inst, err) = &outcome.failed[0];
            return Err(CoreError::ServiceOperationFailed(format!(
                "cannot delete service '{name}': instance {inst} cleanup failed: {err}"
            )));
        }
        self.state.delete_service(record.id).map_err(|e| match e {
            husker_state::StateError::ServiceNotFound(_) => CoreError::ServiceNotFound(name.into()),
            other => CoreError::State(other),
        })?;
        Ok(outcome)
    }

    /// List VMs owned by a service (core wrapper over state).
    pub fn list_vms_for_service(&self, service_id: Uuid) -> Result<Vec<VmRecord>, CoreError> {
        Ok(self.state.list_vms_for_service(service_id)?)
    }

    /// Create the partial unique index for service ordinals (core wrapper over state).
    pub fn create_service_ordinal_index(&self) -> Result<(), CoreError> {
        Ok(self.state.create_service_ordinal_index()?)
    }

    /// Converge a service's running instances to `desired_instances`.
    /// Target: ordinals 0..desired-1 each backed by exactly one `running` VM.
    ///
    /// The row is read under the reconcile lock, so a service that was scaled
    /// or deleted since the caller listed it is not reconciled to its old
    /// count. A service that no longer exists needs nothing done.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]), which owns the
    /// lock: an instance creation outlives an abandoned caller, and a delete
    /// that got the lock before it finished would leave the instance behind.
    pub async fn reconcile_service(self: &Arc<Self>, service_id: Uuid) -> ReconcileOutcome
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let subject = service_id.to_string();
        self.run_to_completion("reconcile service", &subject, async move {
            let _guard = core.reconcile_lock(service_id).lock_owned().await;
            match core.state.get_service(service_id) {
                Ok(svc) => Ok(core.reconcile_service_locked(&svc).await),
                Err(husker_state::StateError::ServiceNotFound(_)) => {
                    Ok(ReconcileOutcome::default())
                }
                Err(error) => Err(error.into()),
            }
        })
        .await
        .unwrap_or_else(|error| ReconcileOutcome {
            failed: vec![(subject, error.to_string())],
            ..ReconcileOutcome::default()
        })
    }

    /// Converge to `svc`, the current row. The caller holds its reconcile lock.
    async fn reconcile_service_locked(self: &Arc<Self>, svc: &ServiceRecord) -> ReconcileOutcome
    where
        B: 'static,
    {
        let mut outcome = ReconcileOutcome::default();

        // Only creating an instance needs a template, so a service without one
        // can still be scaled to zero and deleted.
        if svc.desired_instances > 0 && svc.rootfs_path.is_empty() && svc.cloud_image.is_none() {
            outcome
                .failed
                .push((svc.name.clone(), "service has no rootfs template".into()));
            return outcome;
        }

        let instances = match self.state.list_vms_for_service(svc.id) {
            Ok(v) => v,
            Err(e) => {
                outcome.failed.push((svc.name.clone(), e.to_string()));
                return outcome;
            }
        };

        // Dedupe: one survivor per ordinal (BTreeMap = deterministic ascending order),
        // destroy the rest + any NULL-ordinal orphans.
        let mut by_ordinal: std::collections::BTreeMap<u32, VmRecord> =
            std::collections::BTreeMap::new();
        for vm in instances {
            let vm = self.refresh_vm_liveness(&vm).await;
            let Some(ord) = vm.service_ordinal else {
                let _ = self.destroy_instance(&vm, &mut outcome).await; // orphan
                continue;
            };
            match by_ordinal.get(&ord) {
                None => {
                    by_ordinal.insert(ord, vm);
                }
                Some(existing) => {
                    if better_survivor(&vm, existing) {
                        let loser = by_ordinal.insert(ord, vm).expect("ordinal present");
                        let _ = self.destroy_instance(&loser, &mut outcome).await;
                    } else {
                        let _ = self.destroy_instance(&vm, &mut outcome).await;
                    }
                }
            }
        }

        // Ordinals 0..desired-1: ensure each is a single running instance.
        for ordinal in 0..svc.desired_instances {
            // Shutdown stops every VM next; the following start continues here.
            if self.operations.is_closed() {
                outcome
                    .failed
                    .push((svc.name.clone(), "the daemon is shutting down".into()));
                break;
            }
            match by_ordinal.get(&ordinal) {
                Some(vm) if vm.state == VmLifecycleState::Running => {}
                Some(vm) => {
                    let vm = vm.clone();
                    if self.destroy_instance(&vm, &mut outcome).await {
                        self.create_instance(svc, ordinal, &mut outcome).await;
                    }
                }
                None => self.create_instance(svc, ordinal, &mut outcome).await,
            }
        }

        // Scale-down: destroy survivors with ordinal >= desired (ascending, deterministic).
        let excess: Vec<VmRecord> = by_ordinal
            .into_iter()
            .filter(|(ord, _)| *ord >= svc.desired_instances)
            .map(|(_, vm)| vm)
            .collect();
        for vm in excess {
            let _ = self.destroy_instance(&vm, &mut outcome).await;
        }

        outcome
    }

    async fn create_instance(
        self: &Arc<Self>,
        svc: &ServiceRecord,
        ordinal: u32,
        outcome: &mut ReconcileOutcome,
    ) where
        B: 'static,
    {
        let name = instance_name(&svc.name, ordinal);

        // Ownership preflight: never clobber a VM not owned by this service.
        if let Ok(existing) = self.state.get_vm_by_name(&name)
            && existing.service_id != Some(svc.id)
        {
            outcome
                .failed
                .push((name, "name owned by a non-service VM".into()));
            return;
        }

        let req = instance_request(svc, &name);
        match self
            .create_vm_record(
                req,
                Some(ServiceTag {
                    service_id: svc.id,
                    ordinal,
                }),
                false,
            )
            .await
        {
            Ok(record) => {
                self.spawn_userdata(&record).await;
                outcome.created.push(name);
            }
            Err(e) => outcome.failed.push((name, e.to_string())),
        }
    }

    async fn destroy_instance(
        self: &Arc<Self>,
        vm: &VmRecord,
        outcome: &mut ReconcileOutcome,
    ) -> bool
    where
        B: 'static,
    {
        let _name_guard = self.vm_name_lock(&vm.name).lock_owned().await;
        match self.destroy_vm_recoverable_locked(vm).await {
            Ok(()) => {
                outcome.destroyed.push(vm.name.clone());
                true
            }
            Err(e) => {
                outcome.failed.push((vm.name.clone(), e.to_string()));
                false
            }
        }
    }
}

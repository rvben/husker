use super::*;

pub(super) enum ReadinessPhase {
    Template,
    #[cfg(feature = "linux-net")]
    Checkout,
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Create a hot pool: boot a template VM from the base image, wait for its
    /// guest agent and optional workload check, then suspend it to disk.
    /// Pool checkouts fork this template into fresh, isolated VMs.
    ///
    /// The template is a normal (suspended) VM named after the pool. Firecracker
    /// only (suspend needs full-state snapshot support). On any failure after the
    /// template is created it is destroyed, so the pool name is free again.
    pub async fn create_pool(
        self: &Arc<Self>,
        req: CreatePoolRequest,
    ) -> Result<PoolRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let name = req.name.clone();
        self.run_to_completion("create pool", &name, async move {
            core.create_pool_inner(req).await
        })
        .await
    }

    async fn create_pool_inner(
        self: &Arc<Self>,
        req: CreatePoolRequest,
    ) -> Result<PoolRecord, CoreError>
    where
        B: 'static,
    {
        validate_resource_name("pool", &req.name)?;
        if let Some(check) = &req.readiness {
            check
                .validate()
                .map_err(|e| CoreError::InvalidArgument(e.into()))?;
        }
        match self.get_pool(&req.name) {
            Ok(_) => return Err(CoreError::PoolAlreadyExists(req.name)),
            Err(CoreError::PoolNotFound(_)) => {}
            Err(error) => return Err(error),
        }

        // The pool owns its suspended template. Each checkout gets its own deadline.
        let template = self
            .create_vm_record(
                CreateVmRequest {
                    name: req.name.clone(),
                    kernel_path: req.kernel_path.clone(),
                    rootfs_path: req.rootfs_path.clone(),
                    vcpu_count: req.vcpu_count,
                    mem_size_mib: req.mem_size_mib,
                    initrd_path: req.initrd_path.clone(),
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
                },
                None,
                true,
            )
            .await
            .map_err(|e| match e {
                CoreError::VmAlreadyExists(_) => CoreError::PoolAlreadyExists(req.name.clone()),
                other => other,
            })?;

        // Warm to agent-ready, then suspend = the pool template. Roll back the
        // half-built template on any failure so the pool name stays reusable.
        let _template_guard = self.vm_name_lock(&req.name).lock_owned().await;
        let warm_and_suspend = async {
            let current = self.lookup_vm(&req.name)?;
            if current.id != template.id {
                return Err(CoreError::PoolTemplateUnavailable {
                    pool: req.name.clone(),
                    template: template.id,
                });
            }
            if current.state != VmLifecycleState::Running {
                return Err(CoreError::InvalidState {
                    name: req.name.clone(),
                    actual: current.state.to_string(),
                    expected: "running".into(),
                });
            }
            // The VM is an ordinary one until its pool exists, so a forward can
            // have been added to it. No connection may wake a template.
            if !self
                .state
                .list_port_forwards_for_vm(template.id)?
                .is_empty()
            {
                return Err(CoreError::InvalidState {
                    name: req.name.clone(),
                    actual: "running with a port forward".into(),
                    expected: "running without port forwards".into(),
                });
            }
            self.agent_connect_ready(&req.name, default_ready_timeout(BootKind::DirectKernel))
                .await?;
            if let Some(check) = &req.readiness {
                self.wait_pool_workload(template.id, check, ReadinessPhase::Template)
                    .await?;
            }
            self.suspend_vm_locked(&current).await
        };
        if let Err(mut e) = warm_and_suspend.await {
            if let Err(cleanup) = self.destroy_vm_recoverable_locked(&template).await {
                return Err(CoreError::Io(format!(
                    "pool creation failed ({e}), cleanup pending: {cleanup}"
                )));
            }
            // The template's log went with it.
            if let CoreError::Agent(AgentError::NotReady { next_step, .. }) = &mut e {
                *next_step = Some(
                    "the template VM was removed with the failed pool; start a VM from \
                     the same rootfs with `husker run` to inspect its boot"
                        .into(),
                );
            }
            return Err(e);
        }

        let now = jiff::Timestamp::now();
        let record = PoolRecord {
            id: Uuid::new_v4(),
            name: req.name.clone(),
            template_vm_id: template.id,
            readiness: req.readiness,
            rootfs_path: template.rootfs_path.clone(),
            kernel_path: template.kernel_path.clone(),
            initrd_path: req
                .initrd_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            vcpu_count: req.vcpu_count,
            mem_size_mib: req.mem_size_mib,
            created_at: now,
            updated_at: now,
        };
        if let Err(e) = self.state.insert_pool(&record) {
            if let Err(cleanup) = self.destroy_vm_recoverable_locked(&template).await {
                return Err(CoreError::Io(format!(
                    "pool creation failed ({e}), cleanup pending: {cleanup}"
                )));
            }
            return Err(match e {
                husker_state::StateError::PoolAlreadyExists(_) => {
                    CoreError::PoolAlreadyExists(req.name.clone())
                }
                husker_state::StateError::PoolTemplateOwned { pool, .. } => {
                    CoreError::PoolTemplateOwned {
                        vm: template.name.clone(),
                        pool,
                    }
                }
                husker_state::StateError::PoolTemplateUnavailable { template, .. } => {
                    CoreError::PoolTemplateUnavailable {
                        pool: req.name.clone(),
                        template,
                    }
                }
                other => CoreError::State(other),
            });
        }
        info!(pool = %req.name, "hot pool created");
        Ok(record)
    }

    pub(super) async fn wait_pool_workload(
        &self,
        vm: Uuid,
        check: &PoolReadiness,
        phase: ReadinessPhase,
    ) -> Result<(), CoreError> {
        use tokio::time::{Duration, Instant, sleep, timeout_at};
        check
            .validate()
            .map_err(|e| CoreError::InvalidArgument(e.into()))?;
        let deadline = Instant::now() + Duration::from_secs(check.timeout_secs.into());
        let args: Vec<_> = check.argv[1..].iter().map(String::as_str).collect();
        let mut last_failure = None;
        let poll = async {
            let mut conn: Option<agent_client::AgentConnection<B::VsockStream>> = None;
            let mut backoff = Duration::from_millis(25);
            loop {
                let attempt = async {
                    if conn.is_none() {
                        let stream = self
                            .vmm
                            .vsock_connect(vm, husker_agent_proto::AGENT_VSOCK_PORT)
                            .await?;
                        conn = Some(
                            agent_client::AgentConnection::new(stream)
                                .with_protocol_cache(Arc::clone(&self.guest_protocol_versions), vm),
                        );
                    }
                    let remaining = deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .max(1);
                    // A template can finish startup work once before capture.
                    // Retries share the deadline. Forks only prove readiness.
                    let seconds = remaining.to_string();
                    let env: &[(&str, &str)] = match phase {
                        ReadinessPhase::Template => &[("HUSKER_POOL_TEMPLATE_SECS", &seconds)],
                        #[cfg(feature = "linux-net")]
                        ReadinessPhase::Checkout => &[],
                    };
                    let result = conn
                        .as_mut()
                        .expect("connection established above")
                        .exec_with_timeout(&check.argv[0], &args, None, env, Some(remaining))
                        .await;
                    match result {
                        Ok(res) => Ok::<i32, CoreError>(res.exit_code),
                        Err(err) => {
                            conn = None;
                            Err(err.into())
                        }
                    }
                };
                last_failure = Some(match attempt.await {
                    Ok(0) => return Ok(()),
                    Ok(code) => CoreError::PoolNotReady(format!(
                        "deadline of {}s elapsed, last guest exit {code}",
                        check.timeout_secs
                    )),
                    Err(
                        error @ (CoreError::Vmm(_)
                        | CoreError::Agent(
                            AgentError::Protocol(husker_agent_proto::ProtocolError::Io(_))
                            | AgentError::UnexpectedResponse,
                        )),
                    ) => {
                        conn = None;
                        error
                    }
                    Err(error) => return Err(error),
                });
                sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_millis(250));
            }
        };
        match timeout_at(deadline, poll).await {
            Ok(result) => result,
            Err(_) => Err(match last_failure {
                Some(error @ CoreError::PoolNotReady(_)) => error,
                Some(error) => CoreError::PoolNotReady(format!(
                    "deadline of {}s elapsed, last error: {error}",
                    check.timeout_secs
                )),
                None => CoreError::PoolNotReady(format!(
                    "deadline of {}s elapsed waiting for a guest response",
                    check.timeout_secs
                )),
            }),
        }
    }

    /// List all hot pools.
    pub fn list_pools(&self) -> Result<Vec<PoolRecord>, CoreError> {
        Ok(self.state.list_pools()?)
    }

    /// Get a hot pool by name.
    pub fn get_pool(&self, name: &str) -> Result<PoolRecord, CoreError> {
        self.state.get_pool_by_name(name).map_err(|e| match e {
            husker_state::StateError::PoolNotFoundByName(_) => CoreError::PoolNotFound(name.into()),
            other => CoreError::State(other),
        })
    }

    /// Check a fresh VM out of a pool: fork the suspended template into a new,
    /// isolated VM with its own CoW rootfs, IP, CID and MAC. Its configured
    /// workload check must pass before checkout returns. Firecracker only.
    /// Like any fork, the checkout finishes or rolls back even when the caller
    /// stops waiting for it.
    pub async fn checkout_pool(
        self: &Arc<Self>,
        pool_name: &str,
        vm_name: Option<&str>,
        options: ForkOptions,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        // Resolve the source by the durable identity stored in the pool. Pool
        // and template names may legitimately diverge across legacy state or a
        // future rename; the UUID is the aggregate ownership key.
        self.checkout_pool_record(self.get_pool(pool_name)?, vm_name, options)
            .await
    }

    /// Check out the exact pool generation whose readiness command the caller authorized.
    pub async fn checkout_pool_record(
        self: &Arc<Self>,
        pool: PoolRecord,
        vm_name: Option<&str>,
        options: ForkOptions,
    ) -> Result<VmRecord, CoreError>
    where
        B: 'static,
    {
        let template = self.pool_template(&pool)?;
        let pool_name = &pool.name;
        // Default the member name to "<pool>-<short id>" when unspecified.
        let generated;
        let name = match vm_name {
            Some(n) => n,
            None => {
                let suffix = Uuid::new_v4().simple().to_string();
                generated = format!("{pool_name}-{}", &suffix[..8]);
                &generated
            }
        };
        #[cfg(feature = "linux-net")]
        {
            let core = Arc::clone(self);
            let member = name.to_owned();
            self.run_to_completion("pool checkout", name, async move {
                core.fork_vm_inner(&template.name, &member, Some(&pool), &options)
                    .await
            })
            .await
        }
        #[cfg(not(feature = "linux-net"))]
        {
            let _ = pool;
            self.fork_vm_with(&template.name, name, options).await
        }
    }

    /// Delete a hot pool: destroy its template VM, then remove the record.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn delete_pool(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("delete pool", name, async move {
            core.delete_pool_inner(&owned_name).await
        })
        .await
    }

    async fn delete_pool_inner(&self, name: &str) -> Result<(), CoreError> {
        let pool = self.get_pool(name)?;
        let template = self.pool_template(&pool)?;
        let _template_guard = self.vm_name_lock(&template.name).lock_owned().await;
        self.destroy_pool_template_locked(&template, &pool).await?;
        info!(pool = %name, "hot pool deleted");
        Ok(())
    }

    pub(crate) fn ensure_vm_is_not_pool_template(
        &self,
        record: &VmRecord,
    ) -> Result<(), CoreError> {
        if let Some(pool) = self.state.get_pool_by_template_vm_id(record.id)? {
            return Err(CoreError::PoolTemplateOwned {
                vm: record.name.clone(),
                pool: pool.name,
            });
        }
        Ok(())
    }

    fn pool_template(&self, pool: &PoolRecord) -> Result<VmRecord, CoreError> {
        self.state
            .get_vm(pool.template_vm_id)
            .map_err(|error| match error {
                husker_state::StateError::VmNotFound(_) => CoreError::PoolTemplateUnavailable {
                    pool: pool.name.clone(),
                    template: pool.template_vm_id,
                },
                other => CoreError::State(other),
            })
    }
}

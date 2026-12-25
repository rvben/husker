//! QEMU/KVM backend logic (cross-platform parts).
//!
//! The lifecycle methods are public API; the VmmBackend impl (Linux-only) delegates to them.
//! The `VmmBackend` trait impl and vsock connect (Linux-only, needs vhost-vsock)
//! live in a separate, Linux-gated block. The struct, argument builder, and lifecycle
//! methods here are platform-independent and unit-tested.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;
use uuid::Uuid;

use crate::guest_stop::{GUEST_SHUTDOWN_GRACE, GuestExit, wait_for_process_exit_or_kill};
#[cfg(target_os = "linux")]
use crate::{BackendKind, CreatedVm};
use crate::{MACOS_GUEST_UNSUPPORTED, VmConfig, VmInfo, VmState, VmmError};

/// A running QEMU VM tracked by the backend.
pub(crate) struct QemuInstance {
    pub(crate) info: VmInfo,
    pub(crate) qmp_path: PathBuf,
    pub(crate) pidfile_path: PathBuf,
    pub(crate) serial_log_path: PathBuf,
    /// Finished once the process is confirmed exited, keeping its final output.
    pub(crate) serial_capture: Option<crate::serial_capture::SerialCapture>,
    pub(crate) boot_log_path: PathBuf,
    /// Absent while starting filesystem helpers or after a failed main spawn.
    pub(crate) process: Option<tokio::process::Child>,
    /// Whether the balloon device was installed at boot.
    pub(crate) balloon: bool,
    /// One virtiofsd child per host share (parallel to `virtiofsd_socks`).
    /// Each child is registered before its socket wait and explicitly reaped on
    /// destroy. `kill_on_drop` is only a fallback when the backend itself drops.
    pub(crate) virtiofsds: Vec<tokio::process::Child>,
    /// Unix socket paths created by each virtiofsd; removed on destroy.
    pub(crate) virtiofsd_socks: Vec<PathBuf>,
    /// Per-VM cgroup resource limits (no-op when the supervisor is disabled).
    pub(crate) cgroup: crate::cgroup::VmCgroup,
}

/// Record that `inst`'s QEMU process has exited: the VM is stopped, has no pid,
/// and its cgroup is released.
async fn settle_stopped(inst: &mut QemuInstance) {
    inst.info.state = VmState::Stopped;
    inst.info.pid = None;
    inst.cgroup.remove().await;
    crate::serial_capture::finish_child_capture(&mut inst.serial_capture).await;
}

/// Wait for a guest-triggered QEMU exit and force termination when the guest
/// does not power down within the bound.
async fn wait_for_exit_or_kill(
    instances: &Mutex<HashMap<Uuid, QemuInstance>>,
    id: Uuid,
    grace: std::time::Duration,
) -> Result<GuestExit, VmmError> {
    wait_for_process_exit_or_kill(instances, id, grace, "qemu", |inst| inst.process.as_mut()).await
}

/// Locate the virtiofsd binary: try `virtiofsd` on PATH, then well-known fallbacks.
fn virtiofsd_bin() -> &'static str {
    const FALLBACKS: &[&str] = &["/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd"];
    for path in FALLBACKS {
        if std::path::Path::new(path).exists() {
            return path;
        }
    }
    "virtiofsd"
}

/// Poll for a Unix socket path to appear, using fast exponential backoff
/// capped at 25ms (bounded to 5 seconds total).
async fn wait_for_socket(path: &std::path::Path) -> Result<(), VmmError> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut backoff = std::time::Duration::from_millis(2);
    loop {
        if path.exists() {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(backoff.min(deadline - now)).await;
        backoff = (backoff * 2).min(std::time::Duration::from_millis(25));
    }
    Err(VmmError::ProcessError(format!(
        "virtiofsd socket did not appear within 5s: {}",
        path.display()
    )))
}

/// QEMU/KVM VMM backend. One `qemu-system` child process per VM.
pub struct QemuKvmBackend {
    pub(crate) binary: PathBuf,
    pub(crate) runtime_dir: PathBuf,
    creation_locks: crate::creation::CreationLocks,
    pub(crate) instances: Arc<Mutex<HashMap<Uuid, QemuInstance>>>,
    cgroup: std::sync::Arc<crate::cgroup::CgroupSupervisor>,
    virtiofsd_binary: PathBuf,
}

impl QemuKvmBackend {
    pub fn new(
        binary: impl Into<PathBuf>,
        runtime_dir: impl Into<PathBuf>,
        cgroup: std::sync::Arc<crate::cgroup::CgroupSupervisor>,
    ) -> Self {
        Self {
            binary: binary.into(),
            virtiofsd_binary: virtiofsd_bin().into(),
            runtime_dir: runtime_dir.into(),
            instances: Arc::new(Mutex::new(HashMap::new())),
            creation_locks: crate::creation::CreationLocks::default(),
            cgroup,
        }
    }

    fn qmp_socket(&self, id: Uuid) -> PathBuf {
        self.runtime_dir.join(format!("{id}.qmp"))
    }
    fn pidfile(&self, id: Uuid) -> PathBuf {
        self.runtime_dir.join(format!("{id}.pid"))
    }
    fn serial_log(&self, id: Uuid) -> PathBuf {
        self.runtime_dir.join(format!("{id}.serial.log"))
    }
    fn boot_log(&self, id: Uuid) -> PathBuf {
        self.runtime_dir.join(format!("{id}.boot.log"))
    }
    fn virtiofs_sock(&self, id: Uuid, n: usize) -> PathBuf {
        self.runtime_dir.join(format!("{id}-fs{n}.sock"))
    }

    /// Per-VM writable OVMF variable store (a copy of the firmware VARS template).
    pub(crate) fn ovmf_vars_copy(&self, id: Uuid) -> PathBuf {
        self.runtime_dir.join(format!("{id}.OVMF_VARS.fd"))
    }

    /// Build the full `qemu-system-*` argument vector. Pure function of
    /// (id, config, runtime paths) so it is unit-testable without spawning QEMU.
    pub fn build_args(&self, id: Uuid, config: &VmConfig) -> Result<Vec<String>, VmmError> {
        if config.network_disabled && config.tap_device.is_some() {
            return Err(VmmError::InvalidConfig(
                "offline VM cannot attach a host TAP".into(),
            ));
        }
        #[cfg(target_arch = "aarch64")]
        let machine = "virt";
        #[cfg(not(target_arch = "aarch64"))]
        let machine = "q35";

        // When host shares are present, guest RAM must be a shareable memfd object
        // (required for virtiofs). q35 and virt both accept memory-backend= on the
        // -machine arg, so attach it there instead of using a separate -numa node.
        let machine_arg = if config.host_shares.is_empty() {
            machine.to_string()
        } else {
            format!("{machine},memory-backend=mem0")
        };

        let mut args: Vec<String> = vec![
            "-machine".into(),
            machine_arg,
            "-smp".into(),
            config.vcpu_count.to_string(),
            "-nographic".into(),
            "-nodefaults".into(),
            "-name".into(),
            config.name.clone(),
            "-qmp".into(),
            format!("unix:{},server,nowait", self.qmp_socket(id).display()),
            // Guest serial console (ttyS0) -> stdout, drained by a bounded
            // capture into the file `husker logs` reads.
            "-serial".into(),
            "stdio".into(),
            "-pidfile".into(),
            self.pidfile(id).to_string_lossy().into_owned(),
            "-device".into(),
            "virtio-rng-pci".into(),
            "-cpu".into(),
            "host".into(),
            "-enable-kvm".into(),
            // Guest agent transport: host<->guest vsock. cid allocated by core.
            "-device".into(),
            format!("vhost-vsock-pci,guest-cid={}", config.vsock_cid),
        ];

        // Plain -m for VMs without host shares; shared memfd when shares are present.
        if config.host_shares.is_empty() {
            args.push("-m".into());
            args.push(config.mem_size_mib.to_string());
        } else {
            args.push("-object".into());
            args.push(format!(
                "memory-backend-memfd,id=mem0,size={}M,share=on",
                config.mem_size_mib
            ));
        }

        // Memory balloon device (machine-level, independent of boot mode).
        if config.balloon {
            args.push("-device".into());
            args.push("virtio-balloon-pci".into());
        }

        match &config.boot {
            crate::BootMode::DirectKernel => {
                // Root disk: husker clones a RAW ext4 rootfs (not qcow2). Guest sees /dev/vda.
                args.push("-drive".into());
                args.push(format!(
                    "file={},format=raw,if=virtio,cache=writeback",
                    config.rootfs_path.display()
                ));

                // Volume disk (persistent data, /dev/vdb). Placed immediately after
                // the root disk so the guest device order is stable: vda=rootfs, vdb=volume.
                if let Some(ref vol) = config.volume_path {
                    args.push("-drive".into());
                    args.push(format!(
                        "file={},format=raw,if=virtio,cache=writeback",
                        vol.display()
                    ));
                }

                #[cfg(target_arch = "aarch64")]
                let default_console = "console=ttyAMA0";
                #[cfg(not(target_arch = "aarch64"))]
                let default_console = "console=ttyS0";
                let base_args = config
                    .kernel_args
                    .clone()
                    .unwrap_or_else(|| default_console.to_string());
                // Strip Firecracker's microVM `pci=off`; QEMU q35 needs PCIe enumeration.
                let base_args = base_args
                    .split_whitespace()
                    .filter(|tok| *tok != "pci=off")
                    .map(|tok| {
                        if cfg!(target_arch = "aarch64")
                            && let Some(suffix) = tok.strip_prefix("console=ttyS0")
                            && (suffix.is_empty() || suffix.starts_with(','))
                        {
                            format!("console=ttyAMA0{suffix}")
                        } else {
                            tok.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                // Static guest networking names eth0 in the kernel ip= argument.
                #[cfg(target_arch = "aarch64")]
                let base_args = if base_args
                    .split_whitespace()
                    .any(|arg| arg.starts_with("net.ifnames="))
                {
                    base_args
                } else {
                    format!("{base_args} net.ifnames=0")
                };
                args.push("-kernel".into());
                args.push(config.kernel_path.display().to_string());
                if let Some(initrd) = &config.initrd_path {
                    args.push("-initrd".into());
                    args.push(initrd.display().to_string());
                }
                args.push("-append".into());
                args.push(format!("{base_args} root=/dev/vda rw"));
            }
            crate::BootMode::Uefi {
                ovmf_code,
                ovmf_vars_template: _,
            } => {
                // OVMF firmware: read-only CODE + a per-VM writable VARS copy (made in `create`).
                args.push("-drive".into());
                args.push(format!(
                    "if=pflash,format=raw,unit=0,readonly=on,file={}",
                    ovmf_code.display()
                ));
                args.push("-drive".into());
                args.push(format!(
                    "if=pflash,format=raw,unit=1,file={}",
                    self.ovmf_vars_copy(id).display()
                ));
                // Boot disk: the cloned + resized qcow2 cloud image. The image's own
                // bootloader runs under UEFI, so there is no -kernel/-initrd/-append.
                // Guest sees /dev/vda.
                args.push("-drive".into());
                args.push(format!(
                    "file={},format=qcow2,if=virtio,cache=writeback",
                    config.rootfs_path.display()
                ));
                // Volume disk (persistent data, /dev/vdb). Placed immediately after
                // the boot disk and before the seed so the guest device order is
                // stable: vda=boot-disk, vdb=volume, vdc=seed (NoCloud finds seed by
                // filesystem label so its position is free).
                if let Some(ref vol) = config.volume_path {
                    args.push("-drive".into());
                    args.push(format!(
                        "file={},format=raw,if=virtio,cache=writeback",
                        vol.display()
                    ));
                }
                if let Some(seed) = &config.seed_path {
                    args.push("-drive".into());
                    args.push(format!("file={},format=raw,if=virtio", seed.display()));
                }
            }
            crate::BootMode::Efi { .. } => {
                return Err(VmmError::InvalidConfig(
                    "BootMode::Efi is not supported by the QEMU backend; use BootMode::Uefi with OVMF paths".into(),
                ));
            }
            crate::BootMode::MacOs { .. } => {
                return Err(VmmError::InvalidConfig(MACOS_GUEST_UNSUPPORTED.into()));
            }
        }

        // Networking: husker-core already created/attached `config.tap_device`.
        // script=no/downscript=no => QEMU must not manage the TAP lifecycle.
        if let Some(tap) = &config.tap_device {
            let mac = config
                .guest_mac
                .clone()
                .unwrap_or_else(|| "52:54:00:00:00:01".into());
            args.push("-netdev".into());
            args.push(format!("tap,id=net0,ifname={tap},script=no,downscript=no"));
            args.push("-device".into());
            args.push(format!("virtio-net-pci,netdev=net0,mac={mac}"));
        }

        // virtiofs: one chardev socket + vhost-user-fs-pci device per host share.
        // The matching virtiofsd processes are spawned in `create()` before QEMU.
        for (n, share) in config.host_shares.iter().enumerate() {
            let sock = self.virtiofs_sock(id, n);
            args.push("-chardev".into());
            args.push(format!("socket,id=fs{n},path={}", sock.display()));
            args.push("-device".into());
            args.push(format!("vhost-user-fs-pci,chardev=fs{n},tag={}", share.tag));
        }

        Ok(args)
    }

    /// Spawn a QEMU process and track it. (`VmmBackend::create_vm` delegates here.)
    pub async fn create(&self, config: VmConfig) -> Result<VmInfo, VmmError> {
        if matches!(config.boot, crate::BootMode::Efi { .. }) {
            return Err(VmmError::InvalidConfig(
                "BootMode::Efi is not supported by the QEMU backend; use BootMode::Uefi with OVMF paths".into(),
            ));
        }
        if matches!(config.boot, crate::BootMode::MacOs { .. }) {
            return Err(VmmError::InvalidConfig(MACOS_GUEST_UNSUPPORTED.into()));
        }
        {
            let instances = self.instances.lock().await;
            if instances.values().any(|i| i.info.name == config.name) {
                return Err(VmmError::VmAlreadyExists(config.name));
            }
        }
        tokio::fs::create_dir_all(&self.runtime_dir).await?;

        let id = crate::creation_id(&config)?;
        let _creation = self.creation_locks.lock(id).await;
        if self.instances.lock().await.contains_key(&id) {
            return Err(VmmError::InvalidConfig(
                "requested VM UUID is already allocated".into(),
            ));
        }
        let args = self.build_args(id, &config)?;
        let cgroup = self
            .cgroup
            .create_vm_cgroup(id, config.vcpu_count, config.mem_size_mib)?;

        // Register before any per-VM file or child is created. A cancelled boot
        // and every post-registration error leave a retryable resource owner.
        let mut instances = self.instances.lock().await;
        instances.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: config.name.clone(),
                    state: VmState::Creating,
                    pid: None,
                    vcpu_count: config.vcpu_count,
                    mem_size_mib: config.mem_size_mib,
                    vsock_cid: config.vsock_cid,
                },
                qmp_path: self.qmp_socket(id),
                pidfile_path: self.pidfile(id),
                serial_log_path: self.serial_log(id),
                serial_capture: None,
                boot_log_path: self.boot_log(id),
                process: None,
                balloon: config.balloon,
                virtiofsds: Vec::new(),
                virtiofsd_socks: Vec::new(),
                cgroup,
            },
        );
        drop(instances);
        match self.boot_tracked(id, &config, &args).await {
            Ok(info) => Ok(info),
            Err(error) => {
                if let Some(instance) = self.instances.lock().await.get_mut(&id) {
                    instance.info.state = VmState::Failed;
                }
                Err(error)
            }
        }
    }

    async fn boot_tracked(
        &self,
        id: Uuid,
        config: &VmConfig,
        args: &[String],
    ) -> Result<VmInfo, VmmError> {
        if let crate::BootMode::Uefi {
            ovmf_vars_template, ..
        } = &config.boot
        {
            let vars_copy = self.ovmf_vars_copy(id);
            std::fs::copy(ovmf_vars_template, &vars_copy).map_err(|e| {
                VmmError::ProcessError(format!(
                    "copy OVMF VARS template {} -> {}: {e}",
                    ovmf_vars_template.display(),
                    vars_copy.display()
                ))
            })?;
        }
        let boot_log_path = self.boot_log(id);
        let log_err = std::fs::File::create(&boot_log_path)
            .map_err(|e| VmmError::ProcessError(format!("create qemu log: {e}")))?;

        for (n, share) in config.host_shares.iter().enumerate() {
            let sock = self.virtiofs_sock(id, n);
            let mut cmd = tokio::process::Command::new(&self.virtiofsd_binary);
            cmd.arg(format!("--socket-path={}", sock.display()))
                .arg(format!("--shared-dir={}", share.host.display()))
                .arg("--sandbox=none")
                .kill_on_drop(true);
            if share.read_only {
                cmd.arg("--readonly");
            }
            let mut instances = self.instances.lock().await;
            let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
            instance.virtiofsd_socks.push(sock.clone());
            // Spawn and publish synchronously before waiting for its socket.
            let child = cmd
                .spawn()
                .map_err(|e| VmmError::ProcessError(format!("spawn virtiofsd: {e}")))?;
            let pid = child.id();
            instance.virtiofsds.push(child);
            if let Some(pid) = pid {
                instance.cgroup.place(pid).map_err(|e| {
                    VmmError::ProcessError(format!("place virtiofsd in cgroup: {e}"))
                })?;
            }
            drop(instances);
            wait_for_socket(&sock).await?;
        }

        let mut instances = self.instances.lock().await;
        let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
        let (serial_output, serial_capture) =
            crate::serial_capture::SerialCapture::for_child(&instance.serial_log_path)?;
        instance.serial_capture = Some(serial_capture);
        let process = tokio::process::Command::new(&self.binary)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(serial_output)
            .stderr(log_err)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| VmmError::ProcessError(format!("spawn qemu: {e}")))?;
        let pid = process.id();
        instance.process = Some(process);
        instance.info.pid = pid;
        if let Some(pid) = pid {
            instance
                .cgroup
                .place(pid)
                .map_err(|e| VmmError::ProcessError(format!("place vmm in cgroup: {e}")))?;
        }
        drop(instances);

        let qmp_path = self.qmp_socket(id);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut backoff = std::time::Duration::from_millis(2);
        let mut appeared = false;
        loop {
            if qmp_path.exists() {
                appeared = true;
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(backoff.min(deadline - now)).await;
            backoff = (backoff * 2).min(std::time::Duration::from_millis(25));
        }
        if !appeared {
            let serial_tail = crate::tail_lines(&self.serial_log(id), 20);
            let boot_tail = crate::tail_lines(&boot_log_path, 20);
            let mut msg = String::from("QMP socket did not appear within 5s");
            crate::append_log_tails(&mut msg, serial_tail, boot_tail, "qemu boot log");
            return Err(VmmError::ProcessError(msg));
        }
        let mut instances = self.instances.lock().await;
        let instance = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
        instance.info.state = VmState::Running;
        Ok(instance.info.clone())
    }

    /// Stop the VM: ask the guest to power down over QMP, wait up to the shared
    /// grace period for the QEMU process to exit, and kill it otherwise. On
    /// return the process is gone, so the caller may release the rootfs, TAP
    /// device and cgroup at once. A guest that already ended itself (the agent
    /// powered it off on the host's request) settles without a request.
    pub async fn stop(&self, id: Uuid) -> Result<(), VmmError> {
        self.stop_within(id, GUEST_SHUTDOWN_GRACE).await
    }

    async fn stop_within(&self, id: Uuid, grace: std::time::Duration) -> Result<(), VmmError> {
        let qmp_path = {
            let mut instances = self.instances.lock().await;
            let inst = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
            let process = inst.process.as_mut().ok_or_else(|| {
                VmmError::ProcessError("QEMU instance has no child handle".into())
            })?;
            if matches!(process.try_wait(), Ok(Some(_))) {
                settle_stopped(inst).await;
                return Ok(());
            }
            inst.qmp_path.clone()
        };

        // A guest that cannot be asked gets no grace: the process is killed at
        // once rather than left holding its resources for the full period.
        let grace = match Self::request_powerdown(&qmp_path).await {
            Ok(()) => grace,
            Err(error) => {
                tracing::warn!(%id, %error, "guest shutdown request failed; force-stopping qemu");
                std::time::Duration::ZERO
            }
        };
        match wait_for_exit_or_kill(&self.instances, id, grace).await? {
            GuestExit::Clean => {}
            GuestExit::Forced => {
                tracing::warn!(%id, "guest did not exit cleanly; force-killed qemu");
            }
            GuestExit::Gone => return Ok(()),
        }

        let mut instances = self.instances.lock().await;
        if let Some(inst) = instances.get_mut(&id) {
            settle_stopped(inst).await;
        }
        Ok(())
    }

    /// Send the guest an ACPI power-button event through the QMP socket.
    async fn request_powerdown(qmp_path: &std::path::Path) -> Result<(), VmmError> {
        let mut qmp = crate::qmp::QmpClient::connect(qmp_path).await?;
        qmp.system_powerdown().await
    }

    pub async fn destroy(&self, id: Uuid) -> Result<(), VmmError> {
        let _creation = self.creation_locks.lock(id).await;
        let mut instances = self.instances.lock().await;
        let inst = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
        tracing::debug!(%id, "destroying qemu VM");
        if let Some(process) = &mut inst.process {
            crate::termination::terminate_child(process, "qemu").await?;
        }
        crate::serial_capture::finish_child_capture(&mut inst.serial_capture).await;
        for vfd in &mut inst.virtiofsds {
            crate::termination::terminate_child(vfd, "virtiofsd").await?;
        }
        let ovmf_vars_copy = self.ovmf_vars_copy(id);
        for path in [
            inst.qmp_path.as_path(),
            inst.pidfile_path.as_path(),
            inst.boot_log_path.as_path(),
            ovmf_vars_copy.as_path(),
        ] {
            crate::termination::remove_runtime_file(path).await?;
        }
        crate::serial_capture::remove_serial_log(&inst.serial_log_path).await?;
        for sock in &inst.virtiofsd_socks {
            crate::termination::remove_runtime_file(sock).await?;
        }
        inst.cgroup.remove_confirmed().await.map_err(|error| {
            VmmError::ProcessError(format!("confirm VMM cgroup cleanup: {error}"))
        })?;
        instances.remove(&id);
        Ok(())
    }

    pub async fn info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        let mut instances = self.instances.lock().await;
        let inst = instances.get_mut(&id).ok_or(VmmError::VmNotFound(id))?;
        if inst.info.state == VmState::Running || inst.info.state == VmState::Paused {
            let process = inst.process.as_mut().ok_or_else(|| {
                VmmError::ProcessError("running QEMU instance has no child handle".into())
            })?;
            match process.try_wait() {
                Ok(Some(_)) => settle_stopped(inst).await,
                Ok(None) => {}
                Err(_) => {
                    // try_wait() failed: the process state is ambiguous (it may
                    // still be alive), so do NOT reap the cgroup here. remove()
                    // SIGKILLs any pids in the cgroup, which could kill a live
                    // VMM. destroy_vm and the startup orphan sweep reclaim it.
                    // The answer is not stored, so the next call asks again.
                    let mut unsure = inst.info.clone();
                    unsure.state = VmState::Failed;
                    unsure.pid = None;
                    return Ok(unsure);
                }
            }
        }
        Ok(inst.info.clone())
    }

    pub async fn pause(&self, id: Uuid) -> Result<(), VmmError> {
        let qmp_path = {
            let instances = self.instances.lock().await;
            instances
                .get(&id)
                .ok_or(VmmError::VmNotFound(id))?
                .qmp_path
                .clone()
        };
        let mut qmp = crate::qmp::QmpClient::connect(&qmp_path).await?;
        qmp.pause().await?;
        let mut instances = self.instances.lock().await;
        if let Some(inst) = instances.get_mut(&id) {
            inst.info.state = VmState::Paused;
        }
        Ok(())
    }

    pub async fn resume(&self, id: Uuid) -> Result<(), VmmError> {
        let qmp_path = {
            let instances = self.instances.lock().await;
            instances
                .get(&id)
                .ok_or(VmmError::VmNotFound(id))?
                .qmp_path
                .clone()
        };
        let mut qmp = crate::qmp::QmpClient::connect(&qmp_path).await?;
        qmp.resume().await?;
        let mut instances = self.instances.lock().await;
        if let Some(inst) = instances.get_mut(&id) {
            inst.info.state = VmState::Running;
        }
        Ok(())
    }

    /// Convert husker's `amount_mib` (MiB reclaimed FROM the guest) to the QMP
    /// `balloon` value (target guest physical memory in bytes).
    ///
    /// QMP `balloon` takes the desired GUEST size; husker's interface uses the
    /// amount to reclaim. The conversion is: guest_target = mem_size - amount.
    /// Returns `InvalidConfig` when `amount_mib >= mem_size_mib` because the
    /// resulting guest size would be zero or negative.
    pub(crate) fn balloon_qmp_bytes(mem_size_mib: u32, amount_mib: u32) -> Result<u64, VmmError> {
        if amount_mib >= mem_size_mib {
            return Err(VmmError::InvalidConfig(format!(
                "balloon amount {amount_mib} MiB must be less than VM memory {mem_size_mib} MiB"
            )));
        }
        Ok(u64::from(mem_size_mib - amount_mib) * 1024 * 1024)
    }

    pub async fn set_balloon_impl(&self, id: Uuid, amount_mib: u32) -> Result<(), VmmError> {
        let (qmp_path, balloon, mem_size_mib) = {
            let instances = self.instances.lock().await;
            let inst = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
            (inst.qmp_path.clone(), inst.balloon, inst.info.mem_size_mib)
        };
        if !balloon {
            return Err(VmmError::InvalidConfig(
                "VM was created without a balloon device; rebuild with VmConfig.balloon = true"
                    .into(),
            ));
        }
        let value = Self::balloon_qmp_bytes(mem_size_mib, amount_mib)?;
        let mut qmp = crate::qmp::QmpClient::connect(&qmp_path).await?;
        qmp.execute("balloon", Some(serde_json::json!({ "value": value })))
            .await?;
        Ok(())
    }
}

/// `VmmBackend` impl is Linux-only: it needs `tokio-vsock` (host AF_VSOCK) to
/// reach the guest agent, and QEMU's `vhost-vsock-pci` device requires
/// `/dev/vhost-vsock`. The lifecycle methods delegate to the cross-platform
/// inherent methods above.
#[cfg(target_os = "linux")]
impl crate::VmmBackend for QemuKvmBackend {
    type VsockStream = tokio_vsock::VsockStream;

    fn backend_kind(&self) -> &'static str {
        "qemu"
    }

    async fn create_vm(
        &self,
        selection: crate::BackendSelection,
        config: VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        selection.validate_for_backend(&config, BackendKind::Qemu)?;
        if !std::path::Path::new("/dev/kvm").exists() {
            return Err(VmmError::InvalidConfig(
                "/dev/kvm missing (KVM not available on this host)".into(),
            ));
        }
        if !std::path::Path::new("/dev/vhost-vsock").exists() {
            return Err(VmmError::InvalidConfig(
                "/dev/vhost-vsock missing (load the vhost_vsock kernel module)".into(),
            ));
        }
        self.create(config)
            .await
            .map(|info| CreatedVm::new(info, selection))
    }

    async fn stop_vm(&self, id: Uuid) -> Result<(), VmmError> {
        self.stop(id).await
    }

    async fn abort_create(&self, id: Uuid) -> Result<(), VmmError> {
        crate::abort_registered_create(self.destroy_vm(id).await)
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        self.destroy(id).await
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        self.info(id).await
    }

    async fn pause_vm(&self, id: Uuid) -> Result<(), VmmError> {
        self.pause(id).await
    }

    async fn resume_vm(&self, id: Uuid) -> Result<(), VmmError> {
        self.resume(id).await
    }

    // snapshot_vm / restore_vm use the VmmBackend trait's default `Unsupported`
    // bodies; the QEMU backend has no snapshot support.

    async fn vsock_connect(&self, id: Uuid, port: u32) -> Result<Self::VsockStream, VmmError> {
        let cid = {
            let instances = self.instances.lock().await;
            instances
                .get(&id)
                .ok_or(VmmError::VmNotFound(id))?
                .info
                .vsock_cid
        };
        tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(cid, port))
            .await
            .map_err(|e| {
                VmmError::ProcessError(format!("vsock connect cid={cid} port={port}: {e}"))
            })
    }

    async fn set_balloon(&self, id: Uuid, amount_mib: u32) -> Result<(), VmmError> {
        self.set_balloon_impl(id, amount_mib).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noop_cgroup() -> crate::cgroup::VmCgroup {
        crate::cgroup::CgroupSupervisor::disabled()
            .create_vm_cgroup(uuid::Uuid::nil(), 1, 128)
            .unwrap()
    }

    fn test_backend(
        bin: impl Into<std::path::PathBuf>,
        dir: impl Into<std::path::PathBuf>,
    ) -> QemuKvmBackend {
        QemuKvmBackend::new(
            bin,
            dir,
            std::sync::Arc::new(crate::cgroup::CgroupSupervisor::disabled()),
        )
    }

    fn sample_config() -> VmConfig {
        VmConfig {
            requested_id: None,
            name: "qvm".into(),
            vcpu_count: 2,
            mem_size_mib: 1024,
            kernel_path: "/var/lib/husker/kernels/vmlinux".into(),
            rootfs_path: "/var/lib/husker/vms/qvm/rootfs.ext4".into(),
            kernel_args: Some(
                "console=ttyS0 ip=192.0.2.2::192.0.2.1:255.255.255.252::eth0:off".into(),
            ),
            initrd_path: None,
            vsock_cid: 7,
            tap_device: Some("husker7".into()),
            guest_mac: Some("52:54:00:00:00:07".into()),
            vmm: None,
            boot: crate::BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            host_shares: Vec::new(),
        }
    }

    #[tokio::test]
    async fn failed_main_spawn_retains_owned_files_until_confirmed_destroy() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend(dir.path().join("missing-qemu"), dir.path().join("run"));
        let id = Uuid::new_v4();
        let mut cfg = sample_config();
        cfg.requested_id = Some(id);
        let error = be.create(cfg).await.unwrap_err();
        assert!(error.to_string().contains("spawn qemu"));
        assert_eq!(be.info(id).await.unwrap().state, VmState::Failed);
        assert!(be.boot_log(id).exists());
        assert!(
            be.instances
                .lock()
                .await
                .get(&id)
                .unwrap()
                .process
                .is_none()
        );
        be.destroy(id).await.unwrap();
        assert!(matches!(be.info(id).await, Err(VmmError::VmNotFound(_))));
        assert!(std::fs::read_dir(&be.runtime_dir).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn control_socket_timeout_retains_main_child_and_diagnostic_files() {
        let dir = tempfile::tempdir().unwrap();
        // This harmless process exits without producing a QMP socket.
        let be = test_backend("/usr/bin/true", dir.path());
        let id = Uuid::new_v4();
        let mut cfg = sample_config();
        cfg.requested_id = Some(id);
        let error = be.create(cfg).await.unwrap_err();
        assert!(error.to_string().contains("QMP socket did not appear"));
        assert_eq!(be.info(id).await.unwrap().state, VmState::Failed);
        assert!(be.boot_log(id).exists());
        {
            let mut instances = be.instances.lock().await;
            assert!(
                instances
                    .get_mut(&id)
                    .unwrap()
                    .process
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .unwrap()
                    .is_some()
            );
        }
        be.destroy(id).await.unwrap();
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn cancelled_helper_startup_retains_every_child_and_retries_failed_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let wrapper = dir.path().join("helper.sh");
        // The first helper produces a readiness placeholder. The second never
        // becomes ready. Both exec their sleeper to avoid unowned shell children.
        std::fs::write(&wrapper, "#!/bin/sh\nfor arg in \"$@\"; do\n case \"$arg\" in --socket-path=*) sock=${arg#--socket-path=};; esac\ndone\ncase \"$sock\" in *-fs0.sock) touch \"$sock\";; esac\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut be = test_backend("/usr/bin/true", dir.path().join("run"));
        be.virtiofsd_binary = wrapper;
        let be = Arc::new(be);
        let id = Uuid::new_v4();
        let mut cfg = sample_config();
        cfg.requested_id = Some(id);
        cfg.host_shares = (0..2)
            .map(|index| crate::HostShare {
                host: dir.path().to_path_buf(),
                guest: format!("/share{index}"),
                tag: format!("share{index}"),
                read_only: true,
            })
            .collect();
        let worker_backend = be.clone();
        let worker = tokio::spawn(async move { worker_backend.create(cfg).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if be
                    .instances
                    .lock()
                    .await
                    .get(&id)
                    .is_some_and(|instance| instance.virtiofsds.len() == 2)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert_eq!(be.info(id).await.unwrap().state, VmState::Creating);
        assert!(
            be.instances
                .lock()
                .await
                .get(&id)
                .unwrap()
                .process
                .is_none()
        );
        let obstruction = be.qmp_socket(id);
        std::fs::create_dir(&obstruction).unwrap();
        assert!(be.destroy(id).await.is_err());
        {
            let mut instances = be.instances.lock().await;
            let owned = instances.get_mut(&id).unwrap();
            assert_eq!(owned.virtiofsds.len(), 2);
            for child in &mut owned.virtiofsds {
                assert!(child.try_wait().unwrap().is_some());
            }
        }
        assert!(be.boot_log(id).exists());
        std::fs::remove_dir(&obstruction).unwrap();
        be.destroy(id).await.unwrap();
        assert!(std::fs::read_dir(&be.runtime_dir).unwrap().next().is_none());
    }

    #[test]
    fn build_args_has_core_flags() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let args = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        for flag in [
            "-machine",
            "-nographic",
            "-nodefaults",
            "-enable-kvm",
            "-kernel",
            "-append",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag} in {args:?}");
        }
        let m = args.iter().position(|a| a == "-m").unwrap();
        assert_eq!(args[m + 1], "1024");
        let smp = args.iter().position(|a| a == "-smp").unwrap();
        assert_eq!(args[smp + 1], "2");
    }

    #[test]
    fn build_args_wires_vsock_cid() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let args = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            args.iter().any(|a| a == "vhost-vsock-pci,guest-cid=7"),
            "vsock device missing or wrong cid: {args:?}"
        );
    }

    #[test]
    fn build_args_attaches_raw_rootfs_and_root_device() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let args = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            args.iter()
                .any(|a| a.contains("format=raw") && a.contains("if=virtio")),
            "rootfs not attached raw/virtio: {args:?}"
        );
        let append = args
            .iter()
            .find(|a| a.contains("root=/dev/vda"))
            .expect("append root= missing");
        assert!(
            append.contains(if cfg!(target_arch = "aarch64") {
                "console=ttyAMA0"
            } else {
                "console=ttyS0"
            }),
            "append dropped kernel_args: {append}"
        );
    }

    #[test]
    fn build_args_preserves_console_baud_and_explicit_interface_naming() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.kernel_args = Some("console=ttyS0,115200 net.ifnames=0".into());
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        let append = args
            .iter()
            .find(|arg| arg.contains("root=/dev/vda"))
            .unwrap();
        let console = if cfg!(target_arch = "aarch64") {
            "console=ttyAMA0,115200"
        } else {
            "console=ttyS0,115200"
        };
        assert!(append.contains(console));
        assert_eq!(append.matches("net.ifnames=").count(), 1);
    }

    #[test]
    fn build_args_includes_tap_when_present() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let args = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            args.iter().any(|a| a.contains("ifname=husker7")),
            "tap netdev missing: {args:?}"
        );
        assert!(
            args.iter().any(|a| a.contains("mac=52:54:00:00:00:07")),
            "mac missing: {args:?}"
        );
    }

    #[tokio::test]
    async fn duplicate_name_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let id = Uuid::new_v4();
        be.instances.lock().await.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: "dup".into(),
                    state: VmState::Running,
                    pid: Some(1),
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
                qmp_path: dir.path().join("x.qmp"),
                pidfile_path: dir.path().join("x.pid"),
                serial_log_path: dir.path().join("x.serial.log"),
                serial_capture: None,
                boot_log_path: dir.path().join("x.boot.log"),
                process: Some(tokio::process::Command::new("true").spawn().unwrap()),
                balloon: false,
                virtiofsds: vec![],
                virtiofsd_socks: vec![],
                cgroup: noop_cgroup(),
            },
        );
        let mut cfg = sample_config();
        cfg.name = "dup".into();
        let err = be.create(cfg).await.unwrap_err();
        assert!(matches!(err, VmmError::VmAlreadyExists(ref n) if n == "dup"));
    }

    #[tokio::test]
    async fn destroy_removes_runtime_files() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let id = Uuid::new_v4();
        let qmp = dir.path().join("a.qmp");
        let pid = dir.path().join("a.pid");
        let serial = dir.path().join("a.serial.log");
        // Left by a compaction a crash interrupted.
        let serial_staging = crate::serial_log::compaction_staging_path(&serial);
        for p in [&qmp, &pid, &serial, &serial_staging] {
            tokio::fs::write(p, b"").await.unwrap();
        }
        be.instances.lock().await.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: "x".into(),
                    state: VmState::Running,
                    pid: Some(1),
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
                qmp_path: qmp.clone(),
                pidfile_path: pid.clone(),
                serial_log_path: serial.clone(),
                serial_capture: None,
                boot_log_path: dir.path().join("a.boot.log"),
                process: Some(tokio::process::Command::new("true").spawn().unwrap()),
                balloon: false,
                virtiofsds: vec![],
                virtiofsd_socks: vec![],
                cgroup: noop_cgroup(),
            },
        );
        tokio::fs::remove_file(&qmp).await.unwrap();
        tokio::fs::create_dir(&qmp).await.unwrap();
        assert!(be.destroy(id).await.is_err());
        {
            let mut instances = be.instances.lock().await;
            let owned = instances
                .get_mut(&id)
                .expect("failed cleanup must retain instance");
            assert!(
                owned
                    .process
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .unwrap()
                    .is_some()
            );
        }
        tokio::fs::remove_dir(&qmp).await.unwrap();
        be.destroy(id).await.unwrap();
        assert!(!be.instances.lock().await.contains_key(&id));
        assert!(!qmp.exists() && !pid.exists() && !serial.exists());
        assert!(!serial_staging.exists());
    }

    #[tokio::test]
    async fn info_detects_dead_process() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let id = Uuid::new_v4();
        let process = tokio::process::Command::new("true").spawn().unwrap();
        be.instances.lock().await.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: "d".into(),
                    state: VmState::Running,
                    pid: process.id(),
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
                qmp_path: dir.path().join("d.qmp"),
                pidfile_path: dir.path().join("d.pid"),
                serial_log_path: dir.path().join("d.serial.log"),
                serial_capture: None,
                boot_log_path: dir.path().join("d.boot.log"),
                process: Some(process),
                balloon: false,
                virtiofsds: vec![],
                virtiofsd_socks: vec![],
                cgroup: noop_cgroup(),
            },
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let info = be.info(id).await.unwrap();
        assert_eq!(info.state, VmState::Stopped);
        assert!(info.pid.is_none());
    }

    /// Track `process` as a running VM whose QMP socket is `qmp_path`.
    async fn register_running_process(
        be: &QemuKvmBackend,
        dir: &std::path::Path,
        process: tokio::process::Child,
        qmp_path: PathBuf,
    ) -> Uuid {
        let id = Uuid::new_v4();
        be.instances.lock().await.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: "stop".into(),
                    state: VmState::Running,
                    pid: process.id(),
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
                qmp_path,
                pidfile_path: dir.join("stop.pid"),
                serial_log_path: dir.join("stop.serial.log"),
                serial_capture: None,
                boot_log_path: dir.join("stop.boot.log"),
                process: Some(process),
                balloon: false,
                virtiofsds: vec![],
                virtiofsd_socks: vec![],
                cgroup: noop_cgroup(),
            },
        );
        id
    }

    /// A child whose exit status another reader took, so asking for it fails.
    fn exited_and_reaped_elsewhere() -> tokio::process::Child {
        let process = tokio::process::Command::new("true").spawn().unwrap();
        let pid = process.id().unwrap() as libc::pid_t;
        // SAFETY: `pid` is a child of this process that nothing has reaped, and
        // a null status pointer asks for no status.
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
        process
    }

    /// A failed look at the process is reported but not remembered: the next
    /// call may well get an answer.
    #[tokio::test]
    async fn a_process_that_cannot_be_checked_is_not_remembered_as_failed() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let process = exited_and_reaped_elsewhere();
        let qmp = dir.path().join("lost.qmp");
        let id = register_running_process(&be, dir.path(), process, qmp).await;

        assert_eq!(be.info(id).await.unwrap().state, VmState::Failed);
        assert_eq!(be.instances.lock().await[&id].info.state, VmState::Running);
    }

    async fn process_has_exited(be: &QemuKvmBackend, id: Uuid) -> bool {
        be.instances
            .lock()
            .await
            .get_mut(&id)
            .expect("the instance stays tracked after a stop")
            .process
            .as_mut()
            .expect("the stopped instance keeps its child handle")
            .try_wait()
            .unwrap()
            .is_some()
    }

    /// Serve a QMP session on `path` that completes the handshake and accepts
    /// every command, counting `system_powerdown` requests. The "guest" behind
    /// it never acts on them.
    fn serve_fake_qmp(path: &std::path::Path) -> Arc<std::sync::atomic::AtomicUsize> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let powerdowns = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&powerdowns);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            writer
                .write_all(b"{\"QMP\":{\"version\":{}}}\n")
                .await
                .unwrap();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("system_powerdown") {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                if writer.write_all(b"{\"return\":{}}\n").await.is_err() {
                    break;
                }
            }
        });
        powerdowns
    }

    /// A guest that already ended itself gets no powerdown request: the QMP
    /// socket sees no connection, and the stop settles the instance at once.
    #[tokio::test]
    async fn stop_of_an_exited_guest_sends_no_shutdown_request() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let mut process = tokio::process::Command::new("true").spawn().unwrap();
        process.wait().await.unwrap();
        let qmp_path = dir.path().join("exited.qmp");
        let qmp_socket = tokio::net::UnixListener::bind(&qmp_path).unwrap();
        let id = register_running_process(&be, dir.path(), process, qmp_path).await;

        tokio::time::timeout(std::time::Duration::from_secs(1), be.stop(id))
            .await
            .expect("an exited guest needs no grace period")
            .unwrap();

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), qmp_socket.accept())
                .await
                .is_err(),
            "stop connected to the QMP socket of an exited guest"
        );
        let info = be.info(id).await.unwrap();
        assert_eq!(info.state, VmState::Stopped);
        assert!(info.pid.is_none());
    }

    /// The regression guard for a stop that returned while QEMU still ran: a
    /// guest that accepts the powerdown request but never acts on it is killed
    /// once the grace period elapses, and only then is the VM recorded stopped.
    #[tokio::test]
    async fn stop_kills_a_guest_that_ignores_the_powerdown_request() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let qmp_path = dir.path().join("ignores.qmp");
        let powerdowns = serve_fake_qmp(&qmp_path);
        let process = tokio::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = register_running_process(&be, dir.path(), process, qmp_path).await;

        let grace = std::time::Duration::from_millis(200);
        let started = std::time::Instant::now();
        be.stop_within(id, grace).await.unwrap();

        assert!(
            started.elapsed() >= grace,
            "the kill must not precede the grace period"
        );
        assert_eq!(
            powerdowns.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the guest is asked to power down before it is forced"
        );
        assert!(
            process_has_exited(&be, id).await,
            "stop returned while the qemu process was still running"
        );
        let info = be.info(id).await.unwrap();
        assert_eq!(info.state, VmState::Stopped);
        assert!(info.pid.is_none());
    }

    /// Without a reachable QMP socket the guest cannot be asked, so the process
    /// is killed at once instead of holding its resources for the full grace.
    #[tokio::test]
    async fn stop_without_a_reachable_qmp_socket_kills_the_process_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let process = tokio::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = register_running_process(&be, dir.path(), process, dir.path().join("missing.qmp"))
            .await;

        let started = std::time::Instant::now();
        be.stop(id).await.unwrap();

        assert!(
            started.elapsed() < GUEST_SHUTDOWN_GRACE,
            "an unreachable guest must not be granted the grace period"
        );
        assert!(process_has_exited(&be, id).await);
        assert_eq!(be.info(id).await.unwrap().state, VmState::Stopped);
    }

    #[tokio::test]
    async fn not_found_errors() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let id = Uuid::new_v4();
        assert!(matches!(be.info(id).await, Err(VmmError::VmNotFound(_))));
        assert!(matches!(be.destroy(id).await, Err(VmmError::VmNotFound(_))));
        assert!(matches!(be.stop(id).await, Err(VmmError::VmNotFound(_))));
        assert!(matches!(be.pause(id).await, Err(VmmError::VmNotFound(_))));
        assert!(matches!(be.resume(id).await, Err(VmmError::VmNotFound(_))));
    }

    #[test]
    fn build_args_strips_pci_off_for_qemu() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.kernel_args = Some("console=ttyS0 reboot=k panic=1 pci=off ip=192.0.2.2::192.0.2.1:255.255.255.252::eth0:off".into());
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        let append = args
            .iter()
            .find(|a| a.contains("root=/dev/vda"))
            .expect("append present");
        assert!(
            !append.contains("pci=off"),
            "pci=off must be stripped for QEMU: {append}"
        );
        assert!(
            append.contains(if cfg!(target_arch = "aarch64") {
                "console=ttyAMA0"
            } else {
                "console=ttyS0"
            }),
            "other args preserved: {append}"
        );
        assert!(append.contains("panic=1"), "other args preserved: {append}");
        assert!(append.contains("ip=192.0.2.2::192.0.2.1:255.255.255.252::eth0:off"));
        if cfg!(target_arch = "aarch64") {
            assert!(append.contains("net.ifnames=0"));
            assert!(!append.contains("console=ttyS0"));
        }
    }

    fn uefi_config() -> VmConfig {
        let mut cfg = sample_config();
        cfg.rootfs_path = "/var/lib/husker/vms/qvm/disk.qcow2".into();
        cfg.boot = crate::BootMode::Uefi {
            ovmf_code: "/usr/share/OVMF/OVMF_CODE_4M.fd".into(),
            ovmf_vars_template: "/usr/share/OVMF/OVMF_VARS_4M.fd".into(),
        };
        cfg
    }

    #[test]
    fn build_args_uefi_uses_pflash_and_qcow2_no_kernel() {
        let be = test_backend("qemu-system-x86_64", "/run/husker");
        let id = Uuid::nil();
        let args = be.build_args(id, &uefi_config()).unwrap();

        for flag in ["-kernel", "-initrd", "-append"] {
            assert!(
                !args.iter().any(|a| a == flag),
                "UEFI must not emit {flag}: {args:?}"
            );
        }
        assert!(
            args.iter().any(|a| a.contains("if=pflash")
                && a.contains("unit=0")
                && a.contains("readonly=on")
                && a.contains("OVMF_CODE_4M.fd")),
            "missing read-only CODE pflash: {args:?}"
        );
        let vars_copy = be.ovmf_vars_copy(id);
        assert!(
            args.iter().any(|a| a.contains("if=pflash")
                && a.contains("unit=1")
                && a.contains(&vars_copy.display().to_string())),
            "missing per-VM VARS pflash: {args:?}"
        );
        assert!(
            args.iter().any(|a| a.contains("disk.qcow2")
                && a.contains("format=qcow2")
                && a.contains("if=virtio")),
            "missing qcow2 virtio disk: {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "vhost-vsock-pci,guest-cid=7"),
            "vsock missing: {args:?}"
        );
    }

    #[test]
    fn build_args_direct_kernel_still_has_kernel_and_raw_rootfs() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let args = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            args.iter().any(|a| a == "-kernel"),
            "direct boot must keep -kernel"
        );
        assert!(
            args.iter()
                .any(|a| a.contains("format=raw") && a.contains("if=virtio"))
        );
        assert!(
            !args.iter().any(|a| a.contains("if=pflash")),
            "direct boot must not emit pflash"
        );
    }

    #[test]
    fn build_args_uefi_attaches_seed_when_present() {
        let be = test_backend("qemu-system-x86_64", "/run/husker");
        let mut cfg = uefi_config();
        cfg.seed_path = Some("/var/lib/husker/vms/qvm/seed.img".into());
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        assert!(
            args.iter().any(|a| a.contains("seed.img")
                && a.contains("format=raw")
                && a.contains("if=virtio")),
            "seed disk not attached: {args:?}"
        );
    }

    #[test]
    fn build_args_uefi_omits_seed_when_absent() {
        let be = test_backend("qemu-system-x86_64", "/run/husker");
        let args = be.build_args(Uuid::nil(), &uefi_config()).unwrap(); // seed_path None
        assert!(
            !args.iter().any(|a| a.contains("seed.img")),
            "unexpected seed: {args:?}"
        );
    }

    #[tokio::test]
    async fn destroy_removes_ovmf_vars_copy() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let id = Uuid::new_v4();
        // Simulate a booted UEFI VM: a VARS copy exists in the runtime dir.
        let vars = be.ovmf_vars_copy(id);
        tokio::fs::write(&vars, b"VARS").await.unwrap();
        be.instances.lock().await.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: "u".into(),
                    state: VmState::Running,
                    pid: Some(1),
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
                qmp_path: dir.path().join("u.qmp"),
                pidfile_path: dir.path().join("u.pid"),
                serial_log_path: dir.path().join("u.serial.log"),
                serial_capture: None,
                boot_log_path: dir.path().join("u.boot.log"),
                process: Some(tokio::process::Command::new("true").spawn().unwrap()),
                balloon: false,
                virtiofsds: vec![],
                virtiofsd_socks: vec![],
                cgroup: noop_cgroup(),
            },
        );
        be.destroy(id).await.unwrap();
        assert!(
            !vars.exists(),
            "destroy must remove the per-VM OVMF VARS copy"
        );
    }

    // ── balloon_qmp_bytes math ────────────────────────────────────────────

    #[test]
    fn balloon_qmp_bytes_normal_case() {
        // 64 MiB reclaimed from a 512 MiB VM -> guest target = 448 MiB in bytes.
        let bytes = QemuKvmBackend::balloon_qmp_bytes(512, 64).unwrap();
        assert_eq!(bytes, 448 * 1024 * 1024);
    }

    #[test]
    fn balloon_qmp_bytes_zero_reclaim_returns_full_memory() {
        // Reclaiming 0 MiB leaves all memory to the guest.
        let bytes = QemuKvmBackend::balloon_qmp_bytes(256, 0).unwrap();
        assert_eq!(bytes, 256 * 1024 * 1024);
    }

    #[test]
    fn balloon_qmp_bytes_equal_to_mem_is_rejected() {
        // amount == mem_size is invalid (would leave guest with 0 bytes).
        let err = QemuKvmBackend::balloon_qmp_bytes(512, 512).unwrap_err();
        assert!(
            matches!(err, VmmError::InvalidConfig(ref msg) if msg.contains("512")),
            "expected InvalidConfig with size info, got: {err}"
        );
    }

    #[test]
    fn balloon_qmp_bytes_exceeding_mem_is_rejected() {
        let err = QemuKvmBackend::balloon_qmp_bytes(512, 600).unwrap_err();
        assert!(
            matches!(err, VmmError::InvalidConfig(_)),
            "expected InvalidConfig, got: {err}"
        );
    }

    // ── build_args balloon flag ───────────────────────────────────────────

    #[test]
    fn build_args_includes_balloon_device_when_enabled() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.balloon = true;
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        assert!(
            args.iter().any(|a| a == "virtio-balloon-pci"),
            "balloon device missing: {args:?}"
        );
    }

    #[test]
    fn build_args_omits_balloon_device_by_default() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let args = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            !args.iter().any(|a| a == "virtio-balloon-pci"),
            "balloon device present when not requested: {args:?}"
        );
    }

    #[test]
    fn build_args_uefi_includes_balloon_device_when_enabled() {
        let be = test_backend("qemu-system-x86_64", "/run/husker");
        let mut cfg = uefi_config();
        cfg.balloon = true;
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        assert!(
            args.iter().any(|a| a == "virtio-balloon-pci"),
            "balloon device missing in UEFI boot: {args:?}"
        );
    }

    // ── set_balloon_impl early error ──────────────────────────────────────

    #[tokio::test]
    async fn set_balloon_without_device_is_invalid_config() {
        let dir = tempfile::tempdir().unwrap();
        let be = test_backend("qemu-system-x86_64", dir.path());
        let id = Uuid::new_v4();
        be.instances.lock().await.insert(
            id,
            QemuInstance {
                info: VmInfo {
                    id,
                    name: "nb".into(),
                    state: VmState::Running,
                    pid: Some(1),
                    vcpu_count: 1,
                    mem_size_mib: 512,
                    vsock_cid: 3,
                },
                qmp_path: dir.path().join("nb.qmp"),
                pidfile_path: dir.path().join("nb.pid"),
                serial_log_path: dir.path().join("nb.serial.log"),
                serial_capture: None,
                boot_log_path: dir.path().join("nb.boot.log"),
                process: Some(tokio::process::Command::new("true").spawn().unwrap()),
                balloon: false,
                virtiofsds: vec![],
                virtiofsd_socks: vec![],
                cgroup: noop_cgroup(),
            },
        );
        let err = be.set_balloon_impl(id, 64).await.unwrap_err();
        assert!(
            matches!(err, VmmError::InvalidConfig(ref msg) if msg.contains("balloon")),
            "expected InvalidConfig mentioning balloon, got: {err}"
        );
    }

    // ── volume drive ordering ─────────────────────────────────────────────

    /// In UEFI/cloud-image mode with a volume and a seed: the boot-disk -drive
    /// must come first, then the volume -drive, then the seed -drive.
    /// This pins the guest device assignment: vda=boot-disk, vdb=volume,
    /// vdc=seed (NoCloud reads the seed by filesystem label so position is free).
    #[test]
    fn build_args_uefi_volume_ordering_disk_then_volume_then_seed() {
        let be = test_backend("qemu-system-x86_64", "/run/husker");
        let mut cfg = uefi_config();
        cfg.volume_path = Some("/var/lib/husker/volumes/data.img".into());
        cfg.seed_path = Some("/var/lib/husker/vms/qvm/seed.img".into());
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();

        // Collect the values that follow each `-drive` flag.
        let drives: Vec<&str> = args
            .windows(2)
            .filter_map(|w| (w[0] == "-drive").then_some(w[1].as_str()))
            .collect();

        // Skip pflash entries (firmware drives); only virtio/virtio drives count.
        let virtio: Vec<&str> = drives
            .iter()
            .copied()
            .filter(|d| d.contains("if=virtio"))
            .collect();

        assert!(
            virtio.len() >= 3,
            "expected at least 3 virtio drives (disk, volume, seed), got: {virtio:?}"
        );
        let disk_idx = virtio
            .iter()
            .position(|d| d.contains("disk.qcow2"))
            .expect("boot disk drive missing");
        let volume_idx = virtio
            .iter()
            .position(|d| d.contains("data.img"))
            .expect("volume drive missing");
        let seed_idx = virtio
            .iter()
            .position(|d| d.contains("seed.img"))
            .expect("seed drive missing");
        assert!(
            disk_idx < volume_idx,
            "boot disk must precede volume: disk={disk_idx} volume={volume_idx} in {virtio:?}"
        );
        assert!(
            volume_idx < seed_idx,
            "volume must precede seed: volume={volume_idx} seed={seed_idx} in {virtio:?}"
        );
    }

    /// In direct-kernel mode with a volume: the rootfs -drive must come before
    /// the volume -drive so the guest sees vda=rootfs, vdb=volume.
    #[test]
    fn build_args_direct_volume_ordering_rootfs_then_volume() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.volume_path = Some("/var/lib/husker/volumes/data.img".into());
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();

        let drives: Vec<&str> = args
            .windows(2)
            .filter_map(|w| (w[0] == "-drive").then_some(w[1].as_str()))
            .collect();
        let virtio: Vec<&str> = drives
            .iter()
            .copied()
            .filter(|d| d.contains("if=virtio"))
            .collect();

        assert!(
            virtio.len() >= 2,
            "expected at least 2 virtio drives (rootfs, volume), got: {virtio:?}"
        );
        let rootfs_idx = virtio
            .iter()
            .position(|d| d.contains("rootfs.ext4"))
            .expect("rootfs drive missing");
        let volume_idx = virtio
            .iter()
            .position(|d| d.contains("data.img"))
            .expect("volume drive missing");
        assert!(
            rootfs_idx < volume_idx,
            "rootfs must precede volume: rootfs={rootfs_idx} volume={volume_idx} in {virtio:?}"
        );
    }

    /// When no volume is set, the volume -drive is absent in both boot modes.
    #[test]
    fn build_args_no_volume_drive_when_absent() {
        let be = test_backend("qemu-system-x86_64", "/run/husker");
        // Direct-kernel, no volume
        let args_direct = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            !args_direct.iter().any(|a| a.contains("data.img")),
            "unexpected volume drive in direct-kernel args: {args_direct:?}"
        );
        // UEFI, no volume
        let args_uefi = be.build_args(Uuid::nil(), &uefi_config()).unwrap();
        assert!(
            !args_uefi.iter().any(|a| a.contains("data.img")),
            "unexpected volume drive in uefi args: {args_uefi:?}"
        );
    }

    #[test]
    fn build_args_efi_returns_invalid_config_error() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.boot = crate::BootMode::Efi {
            variable_store: "/tmp/nvram.bin".into(),
        };
        let err = be.build_args(Uuid::nil(), &cfg).unwrap_err();
        assert!(
            matches!(err, VmmError::InvalidConfig(ref msg) if msg.contains("Efi") && msg.contains("QEMU")),
            "expected InvalidConfig mentioning Efi and QEMU, got: {err}"
        );
    }

    // ── shared memory backend (virtiofs prerequisite) ─────────────────────

    #[test]
    fn qemu_uses_shared_memory_backend_when_shares_present() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.mem_size_mib = 2048;
        cfg.host_shares = vec![crate::HostShare {
            host: "/srv/work".into(),
            guest: "/work".into(),
            read_only: false,
            tag: "fs0".into(),
        }];
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        let joined = args.join(" ");
        assert!(
            joined.contains("memory-backend-memfd,id=mem0,size=2048M,share=on"),
            "{joined}"
        );
        assert!(
            !args.iter().any(|a| a == "-m"),
            "plain -m must be absent with shares: {joined}"
        );
        assert!(
            joined.contains("q35,memory-backend=mem0")
                || joined.contains("virt,memory-backend=mem0"),
            "machine must have memory-backend attached: {joined}"
        );
    }

    #[test]
    fn qemu_uses_plain_memory_without_shares() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.mem_size_mib = 512;
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        let i = args.iter().position(|a| a == "-m").expect("-m present");
        assert_eq!(args[i + 1], "512");
        assert!(!args.join(" ").contains("memory-backend-memfd"));
    }

    // ── virtiofs device args ──────────────────────────────────────────────

    #[test]
    fn qemu_emits_vhost_user_fs_device_per_share() {
        let be = test_backend("qemu-system-x86_64", "/tmp");
        let mut cfg = sample_config();
        cfg.host_shares = vec![
            crate::HostShare {
                host: "/srv/a".into(),
                guest: "/a".into(),
                read_only: false,
                tag: "fs0".into(),
            },
            crate::HostShare {
                host: "/srv/b".into(),
                guest: "/b".into(),
                read_only: true,
                tag: "fs1".into(),
            },
        ];
        let args = be.build_args(Uuid::nil(), &cfg).unwrap();
        let j = args.join(" ");
        assert!(
            j.contains("vhost-user-fs-pci,chardev=fs0,tag=fs0"),
            "missing fs0 device: {j}"
        );
        assert!(
            j.contains("vhost-user-fs-pci,chardev=fs1,tag=fs1"),
            "missing fs1 device: {j}"
        );
        assert!(j.contains("socket,id=fs0"), "missing fs0 chardev: {j}");
        assert!(j.contains("socket,id=fs1"), "missing fs1 chardev: {j}");
        // No shares -> no vhost-user-fs args (regression guard).
        let args_no_shares = be.build_args(Uuid::nil(), &sample_config()).unwrap();
        assert!(
            !args_no_shares.iter().any(|a| a.contains("vhost-user-fs")),
            "vhost-user-fs must be absent without shares: {args_no_shares:?}"
        );
    }
}

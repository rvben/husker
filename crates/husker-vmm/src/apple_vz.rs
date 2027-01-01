//! Apple Virtualization.framework backend for macOS.
//!
//! Each VM runs on a dedicated serial dispatch queue to satisfy
//! VZVirtualMachine's queue-affinity requirement.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchRetained};
use libc;
use objc2::AnyThread;
use objc2::rc::Retained;
use objc2_foundation::{NSArray, NSData, NSError, NSFileHandle, NSObjectProtocol, NSString, NSURL};
use objc2_virtualization::{
    VZDirectorySharingDeviceConfiguration, VZDiskImageStorageDeviceAttachment, VZEFIBootLoader,
    VZEFIVariableStore, VZEFIVariableStoreInitializationOptions, VZErrorCode,
    VZFileHandleSerialPortAttachment, VZGenericMachineIdentifier, VZGenericPlatformConfiguration,
    VZLinuxBootLoader, VZMACAddress, VZNATNetworkDeviceAttachment, VZNetworkDeviceConfiguration,
    VZSharedDirectory, VZSingleDirectoryShare, VZVirtioBlockDeviceConfiguration,
    VZVirtioConsoleDeviceSerialPortConfiguration, VZVirtioFileSystemDeviceConfiguration,
    VZVirtioNetworkDeviceConfiguration, VZVirtioSocketConnection, VZVirtioSocketDevice,
    VZVirtioSocketDeviceConfiguration, VZVirtioTraditionalMemoryBalloonDevice,
    VZVirtioTraditionalMemoryBalloonDeviceConfiguration, VZVirtualMachine,
    VZVirtualMachineConfiguration, VZVirtualMachineState,
};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::apple_vz_suspend::{SavedVz, VzIdentity, restrict_to_owner, shape_blocker};
use crate::fd_stream::FdStream;
use crate::guest_stop::{GUEST_SHUTDOWN_GRACE, GuestExit, wait_for_guest_exit};
use crate::{BackendKind, CreatedVm, VmConfig, VmInfo, VmState, VmmBackend, VmmError};

/// Each Linux mount tag names one directory. VZ enforces write access on the host.
fn directory_devices(
    shares: &[crate::HostShare],
) -> Result<Vec<Retained<VZDirectorySharingDeviceConfiguration>>, VmmError> {
    shares
        .iter()
        .map(|share| {
            let path = share
                .host
                .to_str()
                .ok_or_else(|| VmmError::InvalidConfig("mount source path is not UTF-8".into()))?;
            let url = NSURL::fileURLWithPath(&NSString::from_str(path));
            // SAFETY: the VM configuration owns the devices, and each device retains its share.
            let device = unsafe {
                let directory = VZSharedDirectory::initWithURL_readOnly(
                    VZSharedDirectory::alloc(),
                    &url,
                    share.read_only,
                );
                let share_config = VZSingleDirectoryShare::initWithDirectory(
                    VZSingleDirectoryShare::alloc(),
                    &directory,
                );
                let device = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                    VZVirtioFileSystemDeviceConfiguration::alloc(),
                    &NSString::from_str(&share.tag),
                );
                device.setShare(Some(&share_config));
                device
            };
            Ok(device.into_super())
        })
        .collect()
}

fn network_devices(
    disabled: bool,
    identity: &VzIdentity,
) -> Result<Vec<Retained<VZNetworkDeviceConfiguration>>, VmmError> {
    if disabled {
        return Ok(Vec::new());
    }
    let mac = unsafe {
        VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(&identity.mac))
    }
    .ok_or_else(|| VmmError::InvalidConfig(format!("invalid MAC address {}", identity.mac)))?;
    let nat = unsafe { VZNATNetworkDeviceAttachment::new() };
    let device = unsafe { VZVirtioNetworkDeviceConfiguration::new() };
    unsafe {
        device.setAttachment(Some(&*nat));
        device.setMACAddress(&mac);
    }
    Ok(vec![device.into_super()])
}

/// A new random MAC and machine identifier. Both are fixed for the VM's
/// lifetime because a saved state only restores onto the same values.
fn fresh_identity() -> VzIdentity {
    let mac = unsafe { VZMACAddress::randomLocallyAdministeredAddress() };
    let machine_id = unsafe { VZGenericMachineIdentifier::new() };
    let data = unsafe { machine_id.dataRepresentation() };
    VzIdentity::from_parts(unsafe { mac.string() }.to_string(), &data.to_vec())
}

fn generic_machine_identifier(
    identity: &VzIdentity,
) -> Result<Retained<VZGenericMachineIdentifier>, VmmError> {
    let bytes = identity.machine_id_bytes()?;
    let data = NSData::with_bytes(&bytes);
    unsafe {
        VZGenericMachineIdentifier::initWithDataRepresentation(
            VZGenericMachineIdentifier::alloc(),
            &data,
        )
    }
    .ok_or_else(|| VmmError::InvalidConfig("saved machine identifier is not accepted".into()))
}

// ── Send/Sync wrappers ──────────────────────────────────────────────────

/// Wrapper that marks an ObjC type as Send + Sync.
///
/// # Invariants
///
/// The wrapped value must only be accessed from a single serial dispatch queue.
/// `VZVirtualMachine` requires that all method calls happen on the queue it was
/// created on. By confining access to that queue (via `dispatch_sync_result` and
/// `dispatch_vz_op`), the `Send + Sync` impl is sound: the value is moved
/// between threads only inside closures dispatched to the correct queue.
pub(crate) struct QueueConfined<T>(pub(crate) T);

// Safety: Values are only accessed from their associated serial dispatch queue,
// satisfying VZVirtualMachine's queue-affinity requirement. Cross-thread moves
// happen only via dispatch queue submission, not direct access.
unsafe impl<T> Send for QueueConfined<T> {}
unsafe impl<T> Sync for QueueConfined<T> {}

/// Vsock stream type alias for Apple VZ.
///
/// The completion callback creates an independent fd via `dup(2)` and hands it
/// off as an `OwnedFd`, which closes it if the waiting caller has gone away.
/// The dup'd fd survives `VZVirtioSocketConnection` deallocation because
/// `dup()` creates a separate file description reference — the kernel keeps
/// the underlying socket alive as long as any fd references it. This is the
/// same pattern used by the Go VZ bindings (`Code-Hex/vz`), which extract
/// the fd via `net.FileConn` (which calls `dup`) and let the ObjC connection
/// object be deallocated.
pub type VzVsockStream = FdStream;

// ── Instance tracking ───────────────────────────────────────────────────

/// Instance tracking for a running VZ virtual machine.
struct VzInstance {
    info: VmInfo,
    /// Serial dispatch queue — all VZ operations for this VM go through here.
    queue: DispatchRetained<DispatchQueue>,
    /// The VZ virtual machine object. Only accessed from `queue`.
    vm: Option<QueueConfined<Retained<VZVirtualMachine>>>,
    configuration_inflight: bool,
    serial_log_path: PathBuf,
    /// Kept alive so the bounded capture socket remains valid for the attachment.
    _serial_file: Arc<std::fs::File>,
    serial_capture: Option<crate::serial_capture::SerialCapture>,
    /// Whether a virtio memory balloon device was attached at create time.
    balloon: bool,
    /// Guest memory size in bytes, used to compute the absolute balloon target.
    mem_size_bytes: u64,
    /// The configuration the VM was built from; a suspend slot stores it so a
    /// restore can rebuild the identical machine.
    config: VmConfig,
    /// MAC and machine identifier the guest hardware presents.
    identity: VzIdentity,
    /// Why this VM can never be suspended, from its shape or from the
    /// framework's `validateSaveRestoreSupport`. `None` means it can.
    suspend_blocker: Option<String>,
}

impl VzInstance {
    fn machine(&self) -> Result<QueueConfined<Retained<VZVirtualMachine>>, VmmError> {
        self.vm
            .as_ref()
            .map(|vm| QueueConfined(vm.0.clone()))
            .ok_or_else(|| {
                VmmError::ProcessError("VZ configuration has no machine handle yet".into())
            })
    }
}

type VzOwner = Arc<Mutex<VzInstance>>;

struct RegisteredVzInstance {
    name: String,
    owner: VzOwner,
}

/// VZ operations that use completion handlers.
#[derive(Debug)]
enum VzOp {
    Start,
    Stop,
    Pause,
    /// Unpause a paused machine. Bounded like the other plain transitions.
    Resume,
    /// Start the vCPUs of a machine that was just restored. Part of the
    /// restore, so core's abortable restore wait covers it and the framework
    /// is given as long as it needs.
    ResumeRestored,
    /// Write the paused machine's state to this file.
    Save(PathBuf),
    /// Load a saved state into this stopped machine, leaving it paused.
    Restore(PathBuf),
}

impl VzOp {
    /// Whether the operation is awaited without a deadline. Only the
    /// operations core registers as abortable long operations are: a deadline
    /// would abandon them mid-flight, and nothing else could then move the
    /// machine. Every other wait holds the VM's name lock and must end.
    fn runs_without_deadline(&self) -> bool {
        matches!(
            self,
            VzOp::ResumeRestored | VzOp::Save(_) | VzOp::Restore(_)
        )
    }
}

/// Apple Virtualization.framework VMM backend.
pub struct AppleVzBackend {
    runtime_dir: PathBuf,
    creation_locks: crate::creation::CreationLocks,
    instances: Arc<Mutex<HashMap<Uuid, RegisteredVzInstance>>>,
}

impl AppleVzBackend {
    pub fn new(runtime_dir: impl Into<PathBuf>) -> Self {
        Self {
            runtime_dir: runtime_dir.into(),
            instances: Arc::new(Mutex::new(HashMap::new())),
            creation_locks: crate::creation::CreationLocks::default(),
        }
    }

    async fn instance(&self, id: Uuid) -> Result<VzOwner, VmmError> {
        self.instances
            .lock()
            .await
            .get(&id)
            .map(|registered| registered.owner.clone())
            .ok_or(VmmError::VmNotFound(id))
    }

    /// Whether the machine is saving or restoring state, the two states in
    /// which the framework accepts no stop.
    async fn in_transfer(&self, instance: &VzInstance) -> Result<bool, VmmError> {
        let vm = instance.machine()?;
        let state = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            live_vz_state(&instance.queue, &vm),
        )
        .await
        .map_err(|_| VmmError::ProcessError("VZ state query timed out".into()))??;
        Ok(matches!(
            state,
            VZVirtualMachineState::Saving | VZVirtualMachineState::Restoring
        ))
    }

    async fn forget_stopped_instance(&self, id: Uuid, owner: &VzOwner) -> Result<(), VmmError> {
        let mut instances = self.instances.lock().await;
        let registered = instances.get(&id).ok_or(VmmError::VmNotFound(id))?;
        if !Arc::ptr_eq(&registered.owner, owner) {
            return Err(VmmError::ProcessError(
                "VZ generation changed; replacement ownership retained".into(),
            ));
        }
        instances.remove(&id);
        Ok(())
    }

    /// Configure and publish an unstarted VM on its queue. The queued closure
    /// retains the serial file and publishes directly to its instance generation,
    /// even if its async observer is cancelled or times out.
    async fn configure_vm(
        id: Uuid,
        config: VmConfig,
        identity: VzIdentity,
        queue: DispatchRetained<DispatchQueue>,
        serial_file: Arc<std::fs::File>,
        owner: VzOwner,
    ) -> Result<(), VmmError> {
        let mem_size_bytes = u64::from(config.mem_size_mib) * 1024 * 1024;
        dispatch_sync_fallible(queue.clone(), {
            let config = config.clone();
            let queue_for_vm = queue.clone();
            // Safety: All VZ API calls in this closure execute on the VM's dedicated
            // serial dispatch queue via `dispatch_sync_fallible`. The objc2 bindings
            // are `unsafe` because they call into Objective-C; the VZ framework
            // guarantees thread-safety when called from the correct queue.
            move || -> Result<(), VmmError> {
                use std::os::fd::AsRawFd;
                let serial_write_fd = serial_file.as_raw_fd();
                let result = (|| -> Result<ConfiguredVm, VmmError> {
                // Boot loader — varies by boot mode.
                let boot_loader: objc2::rc::Retained<objc2_virtualization::VZBootLoader> =
                    match &config.boot {
                        crate::BootMode::DirectKernel => {
                            let kernel_path = config.kernel_path.to_str().ok_or_else(|| {
                                VmmError::InvalidConfig("kernel path not valid UTF-8".into())
                            })?;
                            let kernel_url =
                                NSURL::fileURLWithPath(&NSString::from_str(kernel_path));
                            let loader = unsafe {
                                VZLinuxBootLoader::initWithKernelURL(
                                    VZLinuxBootLoader::alloc(),
                                    &kernel_url,
                                )
                            };
                            if let Some(ref args) = config.kernel_args {
                                unsafe { loader.setCommandLine(&NSString::from_str(args)) };
                            }
                            if let Some(ref initrd) = config.initrd_path {
                                let initrd_str = initrd.to_str().ok_or_else(|| {
                                    VmmError::InvalidConfig("initrd path not valid UTF-8".into())
                                })?;
                                let initrd_url =
                                    NSURL::fileURLWithPath(&NSString::from_str(initrd_str));
                                unsafe { loader.setInitialRamdiskURL(Some(&initrd_url)) };
                            }
                            objc2::rc::Retained::into_super(loader)
                        }
                        crate::BootMode::Efi { variable_store } => {
                            let vs_str = variable_store.to_str().ok_or_else(|| {
                                VmmError::InvalidConfig(
                                    "EFI variable store path not valid UTF-8".into(),
                                )
                            })?;
                            let vs_url = NSURL::fileURLWithPath(&NSString::from_str(vs_str));
                            let store = if variable_store.exists() {
                                unsafe {
                                    VZEFIVariableStore::initWithURL(
                                        VZEFIVariableStore::alloc(),
                                        &vs_url,
                                    )
                                }
                            } else {
                                unsafe {
                                    VZEFIVariableStore::initCreatingVariableStoreAtURL_options_error(
                                        VZEFIVariableStore::alloc(),
                                        &vs_url,
                                        VZEFIVariableStoreInitializationOptions::empty(),
                                    )
                                    .map_err(|e| {
                                        VmmError::InvalidConfig(format!(
                                            "EFI variable store creation failed: {e}"
                                        ))
                                    })?
                                }
                            };
                            let efi_loader = unsafe { VZEFIBootLoader::new() };
                            unsafe { efi_loader.setVariableStore(Some(&store)) };
                            objc2::rc::Retained::into_super(efi_loader)
                        }
                        crate::BootMode::MacOs { .. } => {
                            crate::apple_vz_macos::macos_boot_loader()?
                        }
                        crate::BootMode::Uefi { .. } => {
                            // Filtered out before entering the dispatch closure; this
                            // arm is unreachable but required for exhaustive matching.
                            return Err(VmmError::InvalidConfig(
                                "OVMF boot is a Linux/QEMU mode; macOS uses EFI boot".into(),
                            ));
                        }
                    };

                let vz_config = unsafe { VZVirtualMachineConfiguration::new() };
                unsafe {
                    vz_config.setCPUCount(config.vcpu_count as usize);
                    vz_config.setMemorySize(mem_size_bytes);
                    vz_config.setBootLoader(Some(&*boot_loader));
                }

                if !config.host_shares.is_empty() {
                    let devices = directory_devices(&config.host_shares)?;
                    unsafe { vz_config.setDirectorySharingDevices(&NSArray::from_retained_slice(&devices)) };
                }

                // Block storage devices. The rootfs is always first (/dev/vda);
                // the optional volume is second (/dev/vdb) — same order the QEMU
                // backend enforces, keeping the guest device assignment stable.
                let rootfs_path = config
                    .rootfs_path
                    .to_str()
                    .ok_or_else(|| {
                        VmmError::InvalidConfig("rootfs path not valid UTF-8".into())
                    })?;
                let rootfs_url = NSURL::fileURLWithPath(&NSString::from_str(rootfs_path));
                // Explicit cached + fsync modes: the default attachment modes
                // corrupt re-reads of sparse raw images on APFS (pages read
                // back as zeros once evicted), progressively breaking the
                // guest. Cached I/O goes through the host's unified buffer
                // cache and stays coherent.
                let disk_attachment = unsafe {
                    VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
                        VZDiskImageStorageDeviceAttachment::alloc(),
                        &rootfs_url,
                        false,
                        objc2_virtualization::VZDiskImageCachingMode::Cached,
                        objc2_virtualization::VZDiskImageSynchronizationMode::Fsync,
                    )
                    .map_err(|e| VmmError::InvalidConfig(format!("disk attachment: {e}")))?
                };
                let rootfs_block = unsafe {
                    VZVirtioBlockDeviceConfiguration::initWithAttachment(
                        VZVirtioBlockDeviceConfiguration::alloc(),
                        &disk_attachment,
                    )
                };
                // Block storage device order matches QEMU: vda=boot disk, vdb=volume, vdc=seed.
                // husker-cloudinit automounts /dev/vdb as /data, so the volume must come
                // before the seed when both are present.
                let mut storage_devices = vec![rootfs_block.into_super()];

                if let Some(ref vol_path) = config.volume_path {
                    let vol_str = vol_path.to_str().ok_or_else(|| {
                        VmmError::InvalidConfig("volume path not valid UTF-8".into())
                    })?;
                    let vol_url = NSURL::fileURLWithPath(&NSString::from_str(vol_str));
                    let vol_attachment = unsafe {
                        VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
                            VZDiskImageStorageDeviceAttachment::alloc(),
                            &vol_url,
                            false,
                            objc2_virtualization::VZDiskImageCachingMode::Cached,
                            objc2_virtualization::VZDiskImageSynchronizationMode::Fsync,
                        )
                        .map_err(|e| VmmError::InvalidConfig(format!("volume attachment: {e}")))?
                    };
                    let vol_block = unsafe {
                        VZVirtioBlockDeviceConfiguration::initWithAttachment(
                            VZVirtioBlockDeviceConfiguration::alloc(),
                            &vol_attachment,
                        )
                    };
                    storage_devices.push(vol_block.into_super());
                }

                if let Some(ref seed) = config.seed_path {
                    let seed_str = seed.to_str().ok_or_else(|| {
                        VmmError::InvalidConfig("seed path not valid UTF-8".into())
                    })?;
                    let seed_url = NSURL::fileURLWithPath(&NSString::from_str(seed_str));
                    let seed_attachment = unsafe {
                        VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
                            VZDiskImageStorageDeviceAttachment::alloc(),
                            &seed_url,
                            true,
                            objc2_virtualization::VZDiskImageCachingMode::Cached,
                            objc2_virtualization::VZDiskImageSynchronizationMode::Fsync,
                        )
                        .map_err(|e| VmmError::InvalidConfig(format!("seed attachment: {e}")))?
                    };
                    let seed_block = unsafe {
                        VZVirtioBlockDeviceConfiguration::initWithAttachment(
                            VZVirtioBlockDeviceConfiguration::alloc(),
                            &seed_attachment,
                        )
                    };
                    storage_devices.push(seed_block.into_super());
                }

                unsafe {
                    vz_config
                        .setStorageDevices(&NSArray::from_retained_slice(&storage_devices));
                }

                // Offline enforcement is device omission at the VMM boundary,
                // independent of guest firewall, DNS, IPv4 or IPv6 settings.
                let networks = network_devices(config.network_disabled, &identity)?;
                unsafe {
                    vz_config.setNetworkDevices(&NSArray::from_retained_slice(&networks));
                }

                // Vsock
                let socket_device = unsafe { VZVirtioSocketDeviceConfiguration::new() };
                let socket_config = socket_device.into_super();
                unsafe {
                    vz_config
                        .setSocketDevices(&NSArray::from_retained_slice(&[socket_config]));
                }

                // Memory balloon (opt-in via VmConfig.balloon)
                if config.balloon {
                    let balloon_cfg =
                        unsafe { VZVirtioTraditionalMemoryBalloonDeviceConfiguration::new() };
                    let balloon_cfg = balloon_cfg.into_super();
                    unsafe {
                        vz_config.setMemoryBalloonDevices(&NSArray::from_retained_slice(&[
                            balloon_cfg,
                        ]));
                    }
                }

                // Platform: a macOS guest needs the Mac platform it was
                // installed for plus the Mac input/graphics devices; Linux on
                // ARM64 uses the generic platform.
                if let crate::BootMode::MacOs {
                    auxiliary_storage,
                    hardware_model,
                    machine_identifier,
                } = &config.boot
                {
                    let platform = crate::apple_vz_macos::mac_platform(
                        hardware_model,
                        machine_identifier,
                        auxiliary_storage,
                    )?;
                    unsafe {
                        vz_config.setPlatform(&platform);
                        crate::apple_vz_macos::add_macos_devices(&vz_config);
                    }
                } else {
                    let platform = unsafe { VZGenericPlatformConfiguration::new() };
                    let machine_id = generic_machine_identifier(&identity)?;
                    unsafe {
                        platform.setMachineIdentifier(&machine_id);
                        vz_config.setPlatform(&platform);
                    }
                }

                // Serial console (hvc0 — virtio console)
                // Attach output to the bounded diagnostic drain. No input needed.
                let write_handle = NSFileHandle::initWithFileDescriptor(
                    NSFileHandle::alloc(),
                    serial_write_fd,
                );
                let attachment = unsafe {
                    VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                        VZFileHandleSerialPortAttachment::alloc(),
                        None,
                        Some(&*write_handle),
                    )
                };
                let serial_port =
                    unsafe { VZVirtioConsoleDeviceSerialPortConfiguration::new() };
                unsafe { serial_port.setAttachment(Some(&*attachment)) };
                let serial_config = serial_port.into_super();
                unsafe {
                    vz_config
                        .setSerialPorts(&NSArray::from_retained_slice(&[serial_config]));
                }

                // Validate
                unsafe {
                    vz_config
                        .validateWithError()
                        .map_err(|e| VmmError::InvalidConfig(format!("validation: {e}")))?;
                }

                // The framework's own verdict on save/restore for this exact
                // configuration; a refusal makes the VM non-suspendable with
                // its reason.
                // The selector exists only on macOS 14+ on Apple Silicon;
                // calling it elsewhere raises an Objective-C exception, which
                // must never affect an ordinary boot.
                let save_restore_refusal = save_restore_refusal(
                    vz_config.respondsToSelector(objc2::sel!(validateSaveRestoreSupportWithError:)),
                    || {
                        unsafe { vz_config.validateSaveRestoreSupportWithError() }
                            .map_err(|e| e.localizedDescription().to_string())
                    },
                );

                // Create VM bound to its serial dispatch queue
                let vm = unsafe {
                    VZVirtualMachine::initWithConfiguration_queue(
                        VZVirtualMachine::alloc(),
                        &vz_config,
                        &queue_for_vm,
                    )
                };
                Ok(ConfiguredVm {
                    vm: QueueConfined(vm),
                    save_restore_refusal,
                })
                })();
                publish_configuration(&owner, id, result)
            }
        }).await
    }
}

/// Why the framework cannot save this configuration, if so. A framework that
/// lacks the check (before macOS 14) cannot save at all, so suspend is reported
/// unavailable instead of the check being called.
fn save_restore_refusal(
    framework_has_check: bool,
    check: impl FnOnce() -> Result<(), String>,
) -> Option<String> {
    if !framework_has_check {
        return Some("this macOS version cannot save machine state (needs macOS 14 or later on Apple Silicon)".into());
    }
    check().err()
}

/// How a configured machine is brought up.
enum Launch {
    /// Cold boot.
    Boot,
    /// Load the saved state file, then resume the vCPUs.
    Restore(PathBuf),
}

impl AppleVzBackend {
    /// Read a suspend slot's saved description and bind it to the VM the
    /// caller wants back. The id comes from the caller; the topology must be
    /// the saved one because the framework restores only onto it.
    fn load_saved(
        &self,
        src: &crate::SnapshotPaths,
        target: crate::RestoreTarget,
    ) -> Result<(SavedVz, Uuid), VmmError> {
        let crate::RestoreTarget::Resume {
            id,
            vcpu_count,
            mem_size_mib,
            ..
        } = target
        else {
            return Err(VmmError::Unsupported(
                "Apple VZ cannot fork a suspended VM".into(),
            ));
        };
        let mut saved = SavedVz::read(&src.config)?;
        if saved.config.vcpu_count != vcpu_count || saved.config.mem_size_mib != mem_size_mib {
            return Err(VmmError::InvalidConfig(format!(
                "suspend slot holds a {} vCPU / {} MiB machine, the VM record says {vcpu_count} / {mem_size_mib}",
                saved.config.vcpu_count, saved.config.mem_size_mib
            )));
        }
        saved.config.requested_id = Some(id);
        Ok((saved, id))
    }

    /// Register, configure and bring up one VM. A failure leaves the instance
    /// registered in the `Failed` state so the caller's `abort_create` owns the
    /// teardown, exactly as for a failed create.
    async fn launch(
        &self,
        config: VmConfig,
        identity: VzIdentity,
        how: Launch,
    ) -> Result<VmInfo, VmmError> {
        if !config.host_shares.is_empty() && !matches!(config.boot, crate::BootMode::DirectKernel) {
            return Err(VmmError::Unsupported(
                "Apple VZ host mounts (--mount) require a direct-kernel Linux guest".into(),
            ));
        }
        let id = crate::creation_id(&config)?;
        let _creation = self.creation_locks.lock(id).await;
        let mut instances = self.instances.lock().await;
        // Check name and UUID in the same registry critical section as insertion.
        // Different UUID creation locks do not serialize a shared VM name.
        if instances.contains_key(&id) {
            return Err(VmmError::InvalidConfig(
                "requested VM UUID is already allocated".into(),
            ));
        }
        if instances
            .values()
            .any(|registered| registered.name == config.name)
        {
            return Err(VmmError::VmAlreadyExists(config.name));
        }
        let queue = DispatchQueue::new(&format!("com.husker.vm.{id}"), None);
        let serial_log_path = self.runtime_dir.join(self.serial_log_file(id));
        // The registry check above proves no instance of this process owns the
        // log, so one on disk is a leftover of an earlier run (a daemon crash
        // before teardown). Capture creates the file exclusively and would
        // refuse every restore and cold boot of this VM.
        crate::serial_capture::remove_serial_log(&serial_log_path).await?;
        let (serial_file, serial_capture) = crate::serial_capture::SerialCapture::new(
            &serial_log_path,
            crate::serial_capture::SERIAL_LOG_BYTES,
        )
        .map_err(|e| VmmError::ProcessError(format!("create serial capture: {e}")))?;
        let info = VmInfo {
            id,
            name: config.name.clone(),
            state: VmState::Creating,
            pid: None,
            vcpu_count: config.vcpu_count,
            mem_size_mib: config.mem_size_mib,
            vsock_cid: config.vsock_cid,
        };
        let owner = Arc::new(Mutex::new(VzInstance {
            info,
            queue: queue.clone(),
            vm: None,
            configuration_inflight: true,
            serial_log_path,
            _serial_file: serial_file.clone(),
            serial_capture: Some(serial_capture),
            balloon: config.balloon,
            mem_size_bytes: u64::from(config.mem_size_mib) * 1024 * 1024,
            suspend_blocker: shape_blocker(&config),
            config: config.clone(),
            identity: identity.clone(),
        }));
        instances.insert(
            id,
            RegisteredVzInstance {
                name: config.name.clone(),
                owner: owner.clone(),
            },
        );
        drop(instances);
        let configured = await_vz_operation(
            Self::configure_vm(
                id,
                config,
                identity,
                queue.clone(),
                serial_file,
                owner.clone(),
            ),
            "configuration",
        )
        .await;
        let result = match configured {
            Ok(()) => {
                let vm = owner.lock().await.machine()?;
                match how {
                    Launch::Boot => dispatch_vz_op(queue, vm, VzOp::Start).await,
                    Launch::Restore(state) => {
                        async {
                            dispatch_vz_op(
                                queue.clone(),
                                QueueConfined(vm.0.clone()),
                                VzOp::Restore(state),
                            )
                            .await?;
                            dispatch_vz_op(queue, vm, VzOp::ResumeRestored).await
                        }
                        .await
                    }
                }
            }
            Err(error) => Err(error),
        };
        let mut instance = owner.lock().await;
        match result {
            Ok(()) => {
                instance.info.state = VmState::Running;
                Ok(instance.info.clone())
            }
            Err(error) => {
                instance.info.state = VmState::Failed;
                Err(error)
            }
        }
    }
}

impl Drop for AppleVzBackend {
    fn drop(&mut self) {
        // Best-effort cleanup: request each VM to stop.
        // Uses try_lock to avoid blocking if the mutex is held elsewhere during
        // teardown. The actual VZVirtualMachine deallocation is handled by ObjC
        // ARC when the Retained<VZVirtualMachine> refcount drops to zero.
        if let Ok(mut instances) = self.instances.try_lock() {
            for (_, registered) in instances.drain() {
                let Ok(instance) = registered.owner.try_lock() else {
                    continue;
                };
                let Ok(vm) = instance.machine() else { continue };
                instance.queue.exec_async(move || {
                    let _capture_whole = &vm;
                    // Safety: requestStopWithError is called on the VM's serial
                    // dispatch queue. Errors are ignored (best-effort cleanup).
                    unsafe {
                        let _ = vm.0.requestStopWithError();
                    }
                });
            }
        }
    }
}

/// A configured, not yet started machine plus what validation said about it.
struct ConfiguredVm {
    vm: QueueConfined<Retained<VZVirtualMachine>>,
    /// `validateSaveRestoreSupport` error text, when the framework refuses.
    save_restore_refusal: Option<String>,
}

fn publish_configuration(
    owner: &Mutex<VzInstance>,
    id: Uuid,
    result: Result<ConfiguredVm, VmmError>,
) -> Result<(), VmmError> {
    let mut instance = owner.blocking_lock();
    if instance.info.id != id {
        return Err(VmmError::VmNotFound(id));
    }
    instance.configuration_inflight = false;
    match result {
        Ok(configured) => {
            instance.vm = Some(configured.vm);
            if instance.suspend_blocker.is_none() {
                instance.suspend_blocker = configured.save_restore_refusal.map(|reason| {
                    format!("Virtualization.framework cannot save this configuration: {reason}")
                });
            }
            Ok(())
        }
        Err(error) => {
            instance.info.state = VmState::Failed;
            Err(error)
        }
    }
}

async fn await_vz_operation<T>(
    operation: impl std::future::Future<Output = Result<T, VmmError>>,
    label: &str,
) -> Result<T, VmmError> {
    tokio::time::timeout(std::time::Duration::from_secs(30), operation)
        .await
        .map_err(|_| VmmError::ProcessError(format!("VZ {label} not confirmed within 30s")))?
}

/// The macOS version that wrote a saved state; a different one may not load it.
fn host_os_version() -> String {
    let mut buffer = [0u8; 64];
    let mut len = buffer.len();
    // SAFETY: the name is NUL-terminated and `buffer`/`len` describe a valid
    // writable region of the stated size.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return "macos-unknown".into();
    }
    let text = String::from_utf8_lossy(&buffer[..len]);
    format!("macos-{}", text.trim_end_matches('\0'))
}

type VsockCompletion = tokio::sync::oneshot::Sender<Result<std::os::fd::OwnedFd, VmmError>>;

fn publish_vsock_result(
    sender: &StdMutex<Option<VsockCompletion>>,
    result: Result<std::os::fd::OwnedFd, VmmError>,
) {
    if let Some(sender) = sender.lock().ok().and_then(|mut guard| guard.take()) {
        // Failed delivery drops OwnedFd, including a late callback after timeout.
        let _ = sender.send(result);
    }
}

// ── Dispatch helpers ────────────────────────────────────────────────────

/// Run a closure on a dispatch queue from async context and return its result.
///
/// Uses a oneshot channel to transfer the result from the dispatch queue thread
/// back to the async caller, avoiding any mutex unwrap.
pub(crate) async fn dispatch_sync_result<T: Send + 'static>(
    queue: DispatchRetained<DispatchQueue>,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, VmmError> {
    await_vz_operation(dispatch_sync_result_inner(queue, f), "dispatch result").await
}

async fn dispatch_sync_result_inner<T: Send + 'static>(
    queue: DispatchRetained<DispatchQueue>,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, VmmError> {
    let (tx, rx) = tokio::sync::oneshot::channel();

    tokio::task::spawn_blocking(move || {
        queue.exec_sync(|| {
            let _ = tx.send(f());
        });
    })
    .await
    .map_err(|e| VmmError::ProcessError(format!("dispatch join: {e}")))?;

    rx.await
        .map_err(|_| VmmError::ProcessError("dispatch produced no result".into()))
}

/// Run a fallible closure on a dispatch queue and flatten the nested Result.
///
/// Convenience wrapper over `dispatch_sync_result` for closures that return
/// `Result<T, VmmError>`, avoiding the `??` pattern at call sites.
pub(crate) async fn dispatch_sync_fallible<T: Send + 'static>(
    queue: DispatchRetained<DispatchQueue>,
    f: impl FnOnce() -> Result<T, VmmError> + Send + 'static,
) -> Result<T, VmmError> {
    dispatch_sync_result(queue, f).await?
}

/// Read the live state of `vm` on its serial dispatch queue.
async fn live_vz_state(
    queue: &DispatchRetained<DispatchQueue>,
    vm: &QueueConfined<Retained<VZVirtualMachine>>,
) -> Result<VZVirtualMachineState, VmmError> {
    let vm = QueueConfined(vm.0.clone());
    dispatch_sync_result(queue.clone(), move || -> VZVirtualMachineState {
        let _capture_whole = &vm;
        // Safety: Called on the VM's serial dispatch queue.
        unsafe { vm.0.state() }
    })
    .await
}

/// Whether a VZ state means the guest no longer executes: it stopped, or the
/// framework hit an internal error and abandoned it.
fn vz_has_ended(state: VZVirtualMachineState) -> bool {
    matches!(
        state,
        VZVirtualMachineState::Stopped | VZVirtualMachineState::Error
    )
}

/// Whether a VZ state observed on a VM that was running means its guest has
/// ended or is ending. The other transitions (Starting, Pausing, Resuming,
/// Saving, Restoring) are transient and say nothing about the guest.
fn vz_reports_guest_end(state: VZVirtualMachineState) -> bool {
    vz_has_ended(state) || state == VZVirtualMachineState::Stopping
}

/// Dispatch a VZ completion-handler operation on a queue and await the result.
///
/// The closure calling the VZ method executes synchronously on the dispatch queue.
/// The completion handler fires asynchronously on the same queue after the VZ
/// operation completes, sending the result through a oneshot channel.
async fn dispatch_vz_op(
    queue: DispatchRetained<DispatchQueue>,
    vm: QueueConfined<Retained<VZVirtualMachine>>,
    op: VzOp,
) -> Result<(), VmmError> {
    let unbounded = op.runs_without_deadline();
    let operation = match &op {
        VzOp::Start => "start",
        VzOp::Stop => "force-stop",
        VzOp::Pause => "pause",
        VzOp::Resume | VzOp::ResumeRestored => "resume",
        VzOp::Save(_) => "save-state",
        VzOp::Restore(_) => "restore-state",
    };
    let work = dispatch_vz_op_inner(queue, vm, op);
    // Save and restore (with the resume that finishes it) always get an answer
    // from the framework, and abandoning one mid-flight leaves the machine in
    // Saving, Restoring or Resuming where nothing else can move it. Core
    // registers them as abortable long operations, so they are awaited
    // without a deadline and reported while slow. The other operations,
    // including a plain unpause, stay bounded.
    if unbounded {
        await_without_deadline(work, operation, SLOW_OPERATION_REPORT).await
    } else {
        await_vz_operation(work, operation).await
    }
}

/// How often a still-pending framework operation is reported.
const SLOW_OPERATION_REPORT: std::time::Duration = std::time::Duration::from_secs(30);

/// Await `operation` until it answers, logging each `report` interval it is
/// still pending.
async fn await_without_deadline<T>(
    operation: impl std::future::Future<Output = Result<T, VmmError>>,
    label: &str,
    report: std::time::Duration,
) -> Result<T, VmmError> {
    tokio::pin!(operation);
    let started = std::time::Instant::now();
    loop {
        match tokio::time::timeout(report, &mut operation).await {
            Ok(result) => return result,
            Err(_) => tracing::warn!(
                operation = label,
                waited_secs = started.elapsed().as_secs(),
                "Virtualization.framework has not answered yet; still waiting"
            ),
        }
    }
}

/// The error for a framework that lacks the selector an operation needs.
fn selector_refusal(responds: bool, operation: &str) -> Option<String> {
    (!responds).then(|| {
        format!("this macOS version cannot {operation} machine state (needs macOS 14 or later)")
    })
}

/// A saved-state file the host cannot open is a retryable host problem, not
/// the framework refusing the state.
fn ensure_state_readable(path: &std::path::Path) -> Result<(), VmmError> {
    std::fs::File::open(path).map(|_| ()).map_err(|e| {
        VmmError::ProcessError(format!("cannot read saved state {}: {e}", path.display()))
    })
}

async fn dispatch_vz_op_inner(
    queue: DispatchRetained<DispatchQueue>,
    vm: QueueConfined<Retained<VZVirtualMachine>>,
    op: VzOp,
) -> Result<(), VmmError> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), VmmError>>();
    let tx = Arc::new(StdMutex::new(Some(tx)));
    let is_restore = matches!(op, VzOp::Restore(_));

    tokio::task::spawn_blocking(move || {
        queue.exec_sync(move || {
            // Force capture of entire `vm` (QueueConfined, which is Send) rather
            // than just `vm.0` (Retained<VZVirtualMachine>, which is !Send).
            // Rust 2021+ precise field captures would otherwise capture only vm.0.
            let _capture_whole = &vm;

            let needs = match &op {
                VzOp::Save(_) => Some((
                    "save",
                    objc2::sel!(saveMachineStateToURL:completionHandler:),
                )),
                VzOp::Restore(_) => Some((
                    "restore",
                    objc2::sel!(restoreMachineStateFromURL:completionHandler:),
                )),
                _ => None,
            };
            if let Some((what, selector)) = needs {
                let responds = vm.0.respondsToSelector(selector);
                if let Some(reason) = selector_refusal(responds, what) {
                    if let Some(tx) = tx.lock().ok().and_then(|mut g| g.take()) {
                        let _ = tx.send(Err(VmmError::ProcessError(reason)));
                    }
                    return;
                }
            }

            let tx_inner = tx.clone();
            let handler = RcBlock::new(move |error: *mut NSError| {
                let result = if error.is_null() {
                    Ok(())
                } else {
                    // Safety: non-null NSError pointer from VZ completion handler;
                    // valid for the duration of the callback under ObjC ARC.
                    let (desc, domain, code) = unsafe {
                        (
                            (*error).localizedDescription(),
                            (*error).domain(),
                            (*error).code(),
                        )
                    };
                    Err(vz_completion_error(
                        is_restore,
                        &domain.to_string(),
                        code,
                        desc.to_string(),
                    ))
                };
                if let Some(tx) = tx_inner.lock().ok().and_then(|mut guard| guard.take()) {
                    let _ = tx.send(result);
                }
            });
            // Safety: VZ methods called on the VM's dedicated serial dispatch queue.
            // The handler block is retained by VZ until the operation completes.
            unsafe {
                match op {
                    VzOp::Start => vm.0.startWithCompletionHandler(&handler),
                    VzOp::Stop => vm.0.stopWithCompletionHandler(&handler),
                    VzOp::Pause => vm.0.pauseWithCompletionHandler(&handler),
                    VzOp::Resume | VzOp::ResumeRestored => {
                        vm.0.resumeWithCompletionHandler(&handler)
                    }
                    VzOp::Save(path) => {
                        let url = state_file_url(&path);
                        vm.0.saveMachineStateToURL_completionHandler(&url, &handler)
                    }
                    VzOp::Restore(path) => {
                        let url = state_file_url(&path);
                        vm.0.restoreMachineStateFromURL_completionHandler(&url, &handler)
                    }
                }
            }
        });
    })
    .await
    .map_err(|e| VmmError::ProcessError(format!("dispatch join: {e}")))?;

    rx.await
        .map_err(|_| VmmError::ProcessError("completion channel closed".into()))?
}

/// The NSError domain of Virtualization.framework's own errors.
const VZ_ERROR_DOMAIN: &str = "VZErrorDomain";

/// The error for a failed VZ completion handler. Only a restore that the
/// framework itself reports as `VZErrorRestore` is a confirmed refusal of the
/// saved state. Any other failure (an internal error, a transient resource
/// problem, an error from another domain) says nothing about the file, so it
/// stays retryable and the checkpoint is kept. A timeout never reaches here.
/// The domain and code stay in the message for the operator.
fn vz_completion_error(
    is_restore: bool,
    domain: &str,
    code: isize,
    description: String,
) -> VmmError {
    let detailed = format!("{description} ({domain} code {code})");
    if is_restore && domain == VZ_ERROR_DOMAIN && code == VZErrorCode::Restore.0 {
        VmmError::SavedStateUnusable(detailed)
    } else {
        VmmError::ProcessError(detailed)
    }
}

fn state_file_url(path: &std::path::Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()))
}

// Apple documents Error as unrecoverable. An invalid stop transition must not
// prevent releasing its VZ object. All live/transitional states
// still retain ownership, including when the stop callback reported success.
fn confirm_destroy_state(
    state: VZVirtualMachineState,
    stop: Result<(), VmmError>,
) -> Result<(), VmmError> {
    if vz_has_ended(state) {
        Ok(())
    } else {
        Err(stop.err().unwrap_or_else(|| {
            VmmError::ProcessError(format!("VZ remains in state {state:?} after force-stop"))
        }))
    }
}

// ── VmmBackend impl ─────────────────────────────────────────────────────

impl VmmBackend for AppleVzBackend {
    type VsockStream = VzVsockStream;

    fn backend_kind(&self) -> &'static str {
        "apple_vz"
    }

    async fn create_vm(
        &self,
        selection: crate::BackendSelection,
        config: VmConfig,
    ) -> Result<CreatedVm, VmmError> {
        selection.validate_for_backend(&config, BackendKind::AppleVz)?;
        let info = self.launch(config, fresh_identity(), Launch::Boot).await?;
        Ok(CreatedVm::new(info, selection))
    }

    /// Stop the VM: send the guest an ACPI power-button request, wait up to the
    /// shared grace period for the VZVirtualMachine to stop, and force it off
    /// otherwise. On return the Virtualization.framework helper no longer holds
    /// the rootfs or serves the vsock device, so the caller may release them at
    /// once. When the guest already ended itself (the agent powered it off on
    /// the host's request), VZ refuses the request and the VM is recorded as
    /// stopped.
    async fn stop_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let owner = self.instance(id).await?;
        let (vm, queue) = {
            let inst = owner.lock().await;
            (inst.machine()?, inst.queue.clone())
        };

        let request_vm = QueueConfined(vm.0.clone());
        let requested = dispatch_sync_fallible(queue.clone(), move || -> Result<(), VmmError> {
            let _capture_whole = &request_vm;
            // Safety: Called on the VM's serial dispatch queue via dispatch_sync_fallible.
            unsafe {
                request_vm
                    .0
                    .requestStopWithError()
                    .map_err(|e| VmmError::ApiError(format!("requestStop: {e}")))
            }
        })
        .await;
        if let Err(error) = requested {
            // VZ refuses the request for a VM that is not running. When the
            // guest has already ended, that refusal is the outcome the stop
            // wanted; the wait below then observes the end at once.
            if !vz_reports_guest_end(live_vz_state(&queue, &vm).await?) {
                return Err(error);
            }
        }

        let exit = wait_for_guest_exit(
            GUEST_SHUTDOWN_GRACE,
            || async {
                let ended = vz_has_ended(live_vz_state(&queue, &vm).await?);
                Ok(ended.then_some(GuestExit::Clean))
            },
            || async {
                match dispatch_vz_op(queue.clone(), QueueConfined(vm.0.clone()), VzOp::Stop).await {
                    Ok(()) => Ok(GuestExit::Forced),
                    // The force stop is refused for a VM that ended meanwhile.
                    Err(_) if vz_has_ended(live_vz_state(&queue, &vm).await?) => {
                        Ok(GuestExit::Clean)
                    }
                    Err(error) => Err(error),
                }
            },
        )
        .await?;
        if exit == GuestExit::Forced {
            tracing::warn!(%id, "guest did not stop within the grace period; force-stopped the virtual machine");
        }

        // The wait ends only once the guest no longer executes, which is what
        // `Stopped` means, also when VZ abandoned the VM on an internal error.
        owner.lock().await.info.state = VmState::Stopped;
        Ok(())
    }

    async fn abort_create(&self, id: Uuid) -> Result<(), VmmError> {
        crate::abort_registered_create(self.destroy_vm(id).await)
    }

    async fn destroy_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let _creation = self.creation_locks.lock(id).await;
        // Keep ownership until the force-stop callback AND actual VZ state
        // establish shutdown. Cancellation/error must leave a retryable handle.
        let owner = self.instance(id).await?;
        let mut instance = owner.lock().await;
        if instance.configuration_inflight {
            return Err(VmmError::ProcessError(
                "VZ configuration remains in flight; ownership retained".into(),
            ));
        }
        if instance.vm.is_none() {
            if let Some(capture) = &mut instance.serial_capture {
                capture.finish().await?;
            }
            crate::serial_capture::remove_serial_log(&instance.serial_log_path).await?;
            drop(instance);
            return self.forget_stopped_instance(id, &owner).await;
        }
        // The framework accepts no stop while it saves or restores, and it
        // keeps the machine, and its helper process, until that operation
        // answers; dropping every reference here does not end it. The
        // instance stays registered, so the name and UUID stay reserved, and
        // the error says only a daemon restart ends a machine that never
        // answers.
        if self.in_transfer(&instance).await? {
            return Err(VmmError::Wedged(format!(
                "Virtualization.framework is still saving or restoring VM {id} and keeps its \
                 helper process until that finishes; restart the daemon to end it"
            )));
        }
        let stop = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            dispatch_vz_op(instance.queue.clone(), instance.machine()?, VzOp::Stop),
        )
        .await
        .map_err(|_| VmmError::ProcessError("VZ force-stop not confirmed within 5s".into()))?;
        let vm = instance.machine()?;
        let state = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            dispatch_sync_result(instance.queue.clone(), move || {
                let _capture_whole = &vm;
                unsafe { vm.0.state() }
            }),
        )
        .await
        .map_err(|_| VmmError::ProcessError("VZ stopped-state query timed out".into()))??;
        confirm_destroy_state(state, stop)?;
        if let Some(capture) = &mut instance.serial_capture {
            capture.finish().await?;
        }
        crate::serial_capture::remove_serial_log(&instance.serial_log_path).await?;
        instance.info.state = VmState::Stopped;
        drop(instance);
        self.forget_stopped_instance(id, &owner).await
    }

    async fn vm_info(&self, id: Uuid) -> Result<VmInfo, VmmError> {
        // For Running/Paused VMs, query the live VZVirtualMachine state on the
        // VM's dispatch queue to detect guest-initiated shutdown (poweroff,
        // reboot, kernel panic). For Stopped/Failed/other states, the stored
        // info is already final and no live query is needed.
        let owner = self.instance(id).await?;
        let (info, maybe_live) = {
            let inst = owner.lock().await;
            let needs_check = matches!(inst.info.state, VmState::Running | VmState::Paused);
            let live = if needs_check {
                Some((inst.machine()?, inst.queue.clone()))
            } else {
                None
            };
            (inst.info.clone(), live)
        };

        let Some((vm, queue)) = maybe_live else {
            return Ok(info);
        };

        let live_state = live_vz_state(&queue, &vm).await?;

        if !vz_reports_guest_end(live_state) {
            return Ok(info);
        }
        if live_state == VZVirtualMachineState::Error {
            tracing::warn!(%id, "Virtualization.framework hit an internal error and abandoned the VM");
        }

        // Update the stored VmInfo so subsequent calls reflect the actual state
        // without re-querying the dispatch queue.
        let mut updated = info;
        updated.state = VmState::Stopped;
        updated.pid = None;
        {
            let mut inst = owner.lock().await;
            inst.info.state = VmState::Stopped;
            inst.info.pid = None;
        }
        Ok(updated)
    }

    async fn pause_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let owner = self.instance(id).await?;
        let (vm, queue) = {
            let inst = owner.lock().await;
            (inst.machine()?, inst.queue.clone())
        };

        dispatch_vz_op(queue, vm, VzOp::Pause).await?;

        owner.lock().await.info.state = VmState::Paused;
        Ok(())
    }

    async fn resume_vm(&self, id: Uuid) -> Result<(), VmmError> {
        let owner = self.instance(id).await?;
        let (vm, queue) = {
            let inst = owner.lock().await;
            (inst.machine()?, inst.queue.clone())
        };

        dispatch_vz_op(queue, vm, VzOp::Resume).await?;

        owner.lock().await.info.state = VmState::Running;
        Ok(())
    }

    async fn set_balloon(&self, id: Uuid, amount_mib: u32) -> Result<(), VmmError> {
        let owner = self.instance(id).await?;
        let (vm, queue, balloon_enabled, mem_size_bytes) = {
            let inst = owner.lock().await;
            (
                inst.machine()?,
                inst.queue.clone(),
                inst.balloon,
                inst.mem_size_bytes,
            )
        };
        if !balloon_enabled {
            return Err(VmmError::InvalidConfig(
                "VM was created without a balloon device; rebuild with VmConfig.balloon = true"
                    .into(),
            ));
        }
        let target = balloon_target_bytes(mem_size_bytes, amount_mib)?;
        dispatch_sync_fallible(queue, move || -> Result<(), VmmError> {
            let _capture_whole = &vm;
            // Safety: Called on the VM's serial dispatch queue. memoryBalloonDevices
            // returns a live NSArray valid for the duration of this closure.
            let devices = unsafe { vm.0.memoryBalloonDevices() };
            let device = devices
                .firstObject()
                .ok_or_else(|| VmmError::ProcessError("no balloon device found on VM".into()))?;
            let device = device
                .downcast::<VZVirtioTraditionalMemoryBalloonDevice>()
                .map_err(|_| {
                    VmmError::ProcessError(
                        "balloon device is not a VZVirtioTraditionalMemoryBalloonDevice".into(),
                    )
                })?;
            // Safety: Called on the VM's serial dispatch queue.
            unsafe { device.setTargetVirtualMachineMemorySize(target) };
            Ok(())
        })
        .await
    }

    async fn suspend_support(&self, id: Uuid) -> Result<(), VmmError> {
        let owner = self.instance(id).await?;
        let blocker = owner.lock().await.suspend_blocker.clone();
        blocker.map_or(Ok(()), |reason| Err(VmmError::Unsupported(reason)))
    }

    /// Save the paused machine's state, then describe the machine (config,
    /// identity, disk fingerprints) next to it so `restore_vm` can rebuild it.
    /// Both files are owner-only; the state file holds the guest's memory.
    async fn snapshot_vm(
        &self,
        id: Uuid,
        dst: &crate::SnapshotPaths,
    ) -> Result<crate::SnapshotMeta, VmmError> {
        let owner = self.instance(id).await?;
        let (vm, queue, config, identity) = {
            let inst = owner.lock().await;
            if let Some(reason) = &inst.suspend_blocker {
                return Err(VmmError::Unsupported(reason.clone()));
            }
            if inst.info.state != VmState::Paused {
                return Err(VmmError::ProcessError(format!(
                    "VM must be paused to save its state, found {:?}",
                    inst.info.state
                )));
            }
            (
                inst.machine()?,
                inst.queue.clone(),
                inst.config.clone(),
                inst.identity.clone(),
            )
        };
        std::fs::set_permissions(
            &dst.dir,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .map_err(|e| VmmError::ProcessError(format!("chmod {}: {e}", dst.dir.display())))?;
        match std::fs::remove_file(&dst.vmstate) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(VmmError::ProcessError(format!(
                    "remove stale {}: {e}",
                    dst.vmstate.display()
                )));
            }
        }
        let saved = dispatch_vz_op(
            queue.clone(),
            QueueConfined(vm.0.clone()),
            VzOp::Save(dst.vmstate.clone()),
        )
        .await;
        saved?;
        restrict_to_owner(&dst.vmstate)?;
        SavedVz::capture(config, identity)?.write(&dst.config)?;
        Ok(crate::SnapshotMeta {
            backend: "apple_vz".into(),
            vmm_version: host_os_version(),
        })
    }

    /// Rebuild the saved machine with its saved MAC, machine identifier and
    /// topology, load the state file and resume it. A failure leaves the new
    /// instance registered as `Failed` for `abort_create`.
    async fn restore_vm(
        &self,
        src: &crate::SnapshotPaths,
        target: crate::RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        let (saved, id) = self.load_saved(src, target)?;
        saved.verify_disks()?;
        ensure_state_readable(&src.vmstate)?;
        self.launch(
            saved.config,
            saved.identity,
            Launch::Restore(src.vmstate.clone()),
        )
        .await
        .map(|mut info| {
            info.id = id;
            info
        })
    }

    async fn cold_boot_from_snapshot(
        &self,
        src: &crate::SnapshotPaths,
        target: crate::RestoreTarget,
    ) -> Result<VmInfo, VmmError> {
        let (saved, _) = self.load_saved(src, target)?;
        self.launch(saved.config, saved.identity, Launch::Boot)
            .await
    }

    async fn vsock_connect(&self, id: Uuid, port: u32) -> Result<Self::VsockStream, VmmError> {
        use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
        await_vz_operation(
            async {
                let owner = self.instance(id).await?;
                let (vm, queue) = {
                    let inst = owner.lock().await;
                    (inst.machine()?, inst.queue.clone())
                };

                // Connect to the guest vsock port via the VZ socket device.
                // This must execute on the VM's dispatch queue.
                let (tx, rx) = tokio::sync::oneshot::channel::<Result<OwnedFd, VmmError>>();
                let tx = Arc::new(StdMutex::new(Some(tx)));

                tokio::task::spawn_blocking(move || {
                    queue.exec_sync(move || {
                        let _capture_whole = &vm;

                        // Safety: Called on the VM's serial dispatch queue.
                        let socket_devices = unsafe { vm.0.socketDevices() };
                        let socket_device = match socket_devices.firstObject() {
                            Some(dev) => match Retained::downcast::<VZVirtioSocketDevice>(dev) {
                                Ok(dev) => dev,
                                Err(_) => {
                                    if let Some(tx) = tx.lock().ok().and_then(|mut g| g.take()) {
                                        let _ = tx.send(Err(VmmError::ProcessError(
                                            "socket device is not a VZVirtioSocketDevice".into(),
                                        )));
                                    }
                                    return;
                                }
                            },
                            None => {
                                if let Some(tx) = tx.lock().ok().and_then(|mut g| g.take()) {
                                    let _ = tx.send(Err(VmmError::ProcessError(
                                        "no socket devices configured".into(),
                                    )));
                                }
                                return;
                            }
                        };
                        let tx_inner = tx.clone();
                        let handler = RcBlock::new(
                            move |conn: *mut VZVirtioSocketConnection, error: *mut NSError| {
                                let result = if error.is_null() && !conn.is_null() {
                                    // Safety: conn is non-null and points to a valid ObjC object
                                    // from the VZ completion handler.
                                    let raw_fd = unsafe { (*conn).fileDescriptor() };
                                    // Dup the fd NOW with FD_CLOEXEC while the connection is still
                                    // alive so child processes cannot inherit a live vsock descriptor.
                                    let dup_fd =
                                        unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
                                    if dup_fd < 0 {
                                        Err(VmmError::ProcessError(format!(
                                            "failed to dup vsock fd: {}",
                                            std::io::Error::last_os_error()
                                        )))
                                    } else {
                                        Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
                                    }
                                } else if !error.is_null() {
                                    // Safety: non-null NSError pointer from VZ completion handler;
                                    // valid for the duration of the callback under ObjC ARC.
                                    let desc = unsafe { (*error).localizedDescription() };
                                    Err(VmmError::ProcessError(format!("vsock connect: {desc}")))
                                } else {
                                    Err(VmmError::ProcessError(
                                        "vsock connect returned null connection".into(),
                                    ))
                                };
                                publish_vsock_result(&tx_inner, result);
                            },
                        );

                        // Safety: Called on the VM's serial dispatch queue. The handler
                        // block is retained by VZ until the connection completes or fails.
                        unsafe {
                            socket_device.connectToPort_completionHandler(port, &handler);
                        }
                    });
                })
                .await
                .map_err(|e| VmmError::ProcessError(format!("dispatch join: {e}")))?;

                let dup_fd = rx.await.map_err(|_| {
                    VmmError::ProcessError("vsock completion channel closed".into())
                })??;

                // Safety: dup_fd is a valid fd that we own — it was dup'd inside the
                // completion handler while the VZ connection was still alive.
                unsafe {
                    FdStream::from_owned_raw_fd(dup_fd.into_raw_fd()).map_err(|e| {
                        VmmError::ProcessError(format!("failed to create async vsock stream: {e}"))
                    })
                }
            },
            "vsock connection",
        )
        .await
    }
}

/// Converts a reclaim amount in MiB into the absolute guest memory target
/// VZVirtioTraditionalMemoryBalloonDevice expects. Matches the QEMU backend's
/// semantics: amount_mib is taken FROM the guest.
fn balloon_target_bytes(mem_size_bytes: u64, amount_mib: u32) -> Result<u64, VmmError> {
    let reclaim = u64::from(amount_mib) * 1024 * 1024;
    if reclaim >= mem_size_bytes {
        return Err(VmmError::InvalidConfig(format!(
            "balloon amount {amount_mib} MiB must be less than VM memory {} MiB",
            mem_size_bytes / (1024 * 1024)
        )));
    }
    Ok(mem_size_bytes - reclaim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_internal_error_ends_the_guest_and_a_transition_does_not() {
        for ended in [
            VZVirtualMachineState::Stopped,
            VZVirtualMachineState::Stopping,
            VZVirtualMachineState::Error,
        ] {
            assert!(vz_reports_guest_end(ended), "{ended:?}");
        }
        for alive in [
            VZVirtualMachineState::Running,
            VZVirtualMachineState::Paused,
            VZVirtualMachineState::Starting,
            VZVirtualMachineState::Pausing,
            VZVirtualMachineState::Resuming,
            VZVirtualMachineState::Saving,
            VZVirtualMachineState::Restoring,
        ] {
            assert!(!vz_reports_guest_end(alive), "{alive:?}");
        }
    }

    #[test]
    fn destroy_accepts_terminal_error_after_invalid_stop_transition() {
        for state in [VZVirtualMachineState::Stopped, VZVirtualMachineState::Error] {
            assert!(confirm_destroy_state(state, Ok(())).is_ok());
            assert!(
                confirm_destroy_state(
                    state,
                    Err(VmmError::ProcessError(
                        "invalid transition to stopping".into()
                    ))
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn destroy_retains_every_live_or_transitional_state_even_after_stop_ack() {
        for state in [
            VZVirtualMachineState::Running,
            VZVirtualMachineState::Paused,
            VZVirtualMachineState::Starting,
            VZVirtualMachineState::Pausing,
            VZVirtualMachineState::Stopping,
            VZVirtualMachineState::Resuming,
            VZVirtualMachineState::Restoring,
            VZVirtualMachineState::Saving,
        ] {
            assert!(confirm_destroy_state(state, Ok(())).is_err());
            let error = confirm_destroy_state(
                state,
                Err(VmmError::ProcessError("original stop failure".into())),
            )
            .unwrap_err();
            assert!(error.to_string().contains("original stop failure"));
        }
    }

    fn test_config(name: &str) -> VmConfig {
        VmConfig {
            requested_id: None,
            name: name.into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: PathBuf::from("kernel"),
            rootfs_path: PathBuf::from("rootfs.img"),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 3,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot: crate::BootMode::DirectKernel,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        }
    }

    async fn tracked_fixture(backend: &AppleVzBackend, id: Uuid, name: &str) -> VzOwner {
        let path = backend.runtime_dir.join(format!("{id}-{name}.serial.log"));
        let owner = Arc::new(Mutex::new(VzInstance {
            info: VmInfo {
                id,
                name: name.into(),
                state: VmState::Creating,
                pid: None,
                vcpu_count: 1,
                mem_size_mib: 128,
                vsock_cid: 3,
            },
            queue: DispatchQueue::new(&format!("test.owner.{id}.{name}"), None),
            vm: None,
            configuration_inflight: false,
            serial_log_path: path.clone(),
            _serial_file: Arc::new(std::fs::File::create(path).unwrap()),
            serial_capture: None,
            balloon: false,
            mem_size_bytes: 128 * 1024 * 1024,
            config: test_config(name),
            identity: fresh_identity(),
            suspend_blocker: None,
        }));
        backend.instances.lock().await.insert(
            id,
            RegisteredVzInstance {
                name: name.into(),
                owner: owner.clone(),
            },
        );
        owner
    }

    #[tokio::test]
    async fn pending_serial_teardown_does_not_block_other_vm_and_cancel_retains_owner() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(AppleVzBackend::new(dir.path()));
        let blocked_id = Uuid::new_v4();
        let healthy_id = Uuid::new_v4();
        let blocked = tracked_fixture(&backend, blocked_id, "blocked").await;
        let healthy = tracked_fixture(&backend, healthy_id, "healthy").await;
        let path = blocked.lock().await.serial_log_path.clone();
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, gate) = tokio::sync::oneshot::channel();
        blocked.lock().await.serial_capture =
            Some(crate::serial_capture::SerialCapture::pending_shutdown_fixture(entered, gate));
        let cleanup_backend = backend.clone();
        let cleanup = tokio::spawn(async move { cleanup_backend.destroy_vm(blocked_id).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), ready)
            .await
            .unwrap()
            .unwrap();
        // The real destroy path is awaiting its owned serial worker. No VM is created.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            assert_eq!(
                backend.vm_info(healthy_id).await.unwrap().state,
                VmState::Creating
            );
            let publication = tokio::task::spawn_blocking(move || {
                publish_configuration(
                    &healthy,
                    healthy_id,
                    Err(VmmError::InvalidConfig(
                        "fixture construction failure".into(),
                    )),
                )
            });
            assert!(publication.await.unwrap().is_err());
            assert_eq!(
                backend.vm_info(healthy_id).await.unwrap().state,
                VmState::Failed
            );
            backend.destroy_vm(healthy_id).await.unwrap();
        })
        .await
        .unwrap();
        assert!(path.exists());
        assert!(Arc::ptr_eq(
            &backend.instance(blocked_id).await.unwrap(),
            &blocked
        ));
        cleanup.abort();
        assert!(cleanup.await.unwrap_err().is_cancelled());
        assert!(path.exists());
        assert!(Arc::ptr_eq(
            &backend.instance(blocked_id).await.unwrap(),
            &blocked
        ));
        release.send(()).unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            backend.destroy_vm(blocked_id),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!path.exists());
        assert!(matches!(
            backend.vm_info(blocked_id).await,
            Err(VmmError::VmNotFound(_))
        ));
    }

    #[tokio::test]
    async fn late_publication_and_forget_cannot_mutate_replacement_generation() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let id = Uuid::new_v4();
        let old = tracked_fixture(&backend, id, "old").await;
        let replacement = tracked_fixture(&backend, id, "replacement").await;
        replacement.lock().await.configuration_inflight = true;
        let publication_owner = old.clone();
        assert!(
            tokio::task::spawn_blocking(move || publish_configuration(
                &publication_owner,
                id,
                Err(VmmError::InvalidConfig(
                    "late old-generation failure".into()
                ))
            ))
            .await
            .unwrap()
            .is_err()
        );
        assert_eq!(old.lock().await.info.state, VmState::Failed);
        assert_eq!(backend.vm_info(id).await.unwrap().state, VmState::Creating);
        assert!(replacement.lock().await.configuration_inflight);
        assert!(
            backend
                .forget_stopped_instance(id, &old)
                .await
                .unwrap_err()
                .to_string()
                .contains("generation changed")
        );
        assert!(Arc::ptr_eq(
            &backend.instance(id).await.unwrap(),
            &replacement
        ));
        assert!(replacement.lock().await.serial_log_path.exists());
    }

    #[tokio::test]
    async fn lost_configuration_observer_preserves_owner_and_fd_until_late_completion() {
        use std::os::fd::AsRawFd;
        for cancel in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let backend = AppleVzBackend::new(dir.path());
            let id = Uuid::new_v4();
            let path = dir.path().join(format!("{id}.serial.log"));
            let file = Arc::new(std::fs::File::create(&path).unwrap());
            let queue = DispatchQueue::new("test.pending.configuration", None);
            let owner = Arc::new(Mutex::new(VzInstance {
                info: VmInfo {
                    id,
                    name: "pending".into(),
                    state: VmState::Creating,
                    pid: None,
                    vcpu_count: 1,
                    mem_size_mib: 128,
                    vsock_cid: 3,
                },
                queue: queue.clone(),
                vm: None,
                configuration_inflight: true,
                serial_log_path: path.clone(),
                _serial_file: file.clone(),
                serial_capture: None,
                balloon: false,
                mem_size_bytes: 128 * 1024 * 1024,
                config: test_config("pending"),
                identity: fresh_identity(),
                suspend_blocker: None,
            }));
            backend.instances.lock().await.insert(
                id,
                RegisteredVzInstance {
                    name: "pending".into(),
                    owner: owner.clone(),
                },
            );
            let publication_owner = owner.clone();
            let (entered, ready) = tokio::sync::oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            let (completed, completion) = tokio::sync::oneshot::channel();
            let observer = tokio::spawn(async move {
                await_vz_operation(
                    dispatch_sync_fallible(queue, move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            entered.send(()).unwrap();
                            gate.recv_timeout(std::time::Duration::from_secs(5))
                                .unwrap();
                            assert_ne!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) }, -1);
                            publish_configuration(
                                &publication_owner,
                                id,
                                Err(VmmError::InvalidConfig(
                                    "injected native configuration failure".into(),
                                )),
                            )
                        }));
                        let _ = completed.send(result.map_err(|panic| {
                            panic
                                .downcast_ref::<String>()
                                .cloned()
                                .or_else(|| {
                                    panic.downcast_ref::<&str>().map(|text| text.to_string())
                                })
                                .unwrap_or_else(|| "native fixture panic".into())
                        }));
                        Ok(())
                    }),
                    "configuration",
                )
                .await
            });
            ready.await.unwrap();
            if cancel {
                observer.abort();
                assert!(observer.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                // Cross the timer wheel's rounding boundary while the native
                // worker is deliberately blocked (auto-advance is inhibited).
                tokio::time::advance(std::time::Duration::from_secs(31)).await;
                assert!(
                    observer
                        .await
                        .unwrap()
                        .unwrap_err()
                        .to_string()
                        .contains("not confirmed within 30s")
                );
                tokio::time::resume();
            }
            assert!(
                backend
                    .destroy_vm(id)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("in flight")
            );
            assert!(path.exists());
            release.send(()).unwrap();
            assert!(
                completion.await.unwrap().is_ok(),
                "native publication panicked"
            );
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    if !owner.lock().await.configuration_inflight {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(backend.vm_info(id).await.unwrap().state, VmState::Failed);
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            assert!(backend.destroy_vm(id).await.is_err());
            assert!(backend.instances.lock().await.contains_key(&id));
            std::fs::remove_dir(&path).unwrap();
            // Left by a compaction a crash interrupted.
            let staging = crate::serial_log::compaction_staging_path(&path);
            std::fs::write(&staging, b"").unwrap();
            backend.destroy_vm(id).await.unwrap();
            assert!(!backend.instances.lock().await.contains_key(&id));
            assert!(!staging.exists());
        }
    }

    #[test]
    fn cancelled_vsock_delivery_closes_descriptors_before_and_after_channel_delivery() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        for cancelled_before_delivery in [false, true] {
            let (mut peer, connection) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let (sender, receiver) = tokio::sync::oneshot::channel();
            let sender = StdMutex::new(Some(sender));
            let mut receiver = Some(receiver);
            if cancelled_before_delivery {
                drop(receiver.take());
            }
            publish_vsock_result(&sender, Ok(connection.into()));
            drop(receiver);
            assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn only_the_long_operations_core_can_abort_run_without_a_deadline() {
        let path = PathBuf::from("/nonexistent");
        // A plain unpause and the suspend rollback's unpause hold the name
        // lock and nothing can take them over, so they must be bounded.
        for op in [VzOp::Start, VzOp::Stop, VzOp::Pause, VzOp::Resume] {
            assert!(!op.runs_without_deadline(), "{op:?} must be bounded");
        }
        for op in [
            VzOp::ResumeRestored,
            VzOp::Save(path.clone()),
            VzOp::Restore(path),
        ] {
            assert!(op.runs_without_deadline(), "{op:?} is a long operation");
        }
    }

    #[test]
    fn new_has_no_instances() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        rt.block_on(async {
            let instances = backend.instances.lock().await;
            assert!(instances.is_empty());
        });
    }

    /// No `--vmm` name maps to Apple VZ, so every explicit backend request is
    /// refused here rather than answered with an Apple VZ VM.
    #[test]
    fn every_vmm_request_is_refused_by_the_apple_backend() {
        use crate::{BackendKind, BackendRequirements, BootKind, VmmKind};

        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let requirements = |requested| BackendRequirements {
            requested,
            boot: BootKind::DirectKernel,
            has_host_shares: false,
        };

        let unrequested = backend.select_backend(requirements(None)).unwrap();
        assert_eq!(unrequested.backend(), BackendKind::AppleVz);
        for requested in VmmKind::ALL {
            let error = backend
                .select_backend(requirements(Some(requested)))
                .unwrap_err();
            let VmmError::InvalidConfig(message) = error else {
                panic!("expected InvalidConfig for {requested}, got {error:?}");
            };
            assert!(
                message.contains(&format!("\"{requested}\"")) && message.contains("apple_vz only"),
                "message must name the request and the running backend: {message}"
            );
        }
    }

    #[tokio::test]
    async fn vm_not_found_errors() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let id = Uuid::new_v4();

        assert!(matches!(
            backend.vm_info(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.stop_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.destroy_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.pause_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.resume_vm(id).await,
            Err(VmmError::VmNotFound(_))
        ));
        assert!(matches!(
            backend.vsock_connect(id, 52).await,
            Err(VmmError::VmNotFound(_))
        ));
    }

    #[test]
    fn offline_topology_has_no_network_devices_and_nat_keeps_one() {
        let identity = fresh_identity();
        assert!(network_devices(true, &identity).unwrap().is_empty());
        assert_eq!(network_devices(false, &identity).unwrap().len(), 1);
    }

    #[test]
    fn nat_device_carries_the_identity_mac() {
        let identity = fresh_identity();
        let devices = network_devices(false, &identity).unwrap();
        let mac = unsafe { devices[0].MACAddress() };
        assert_eq!(unsafe { mac.string() }.to_string(), identity.mac);
    }

    #[test]
    fn fresh_identities_are_distinct_and_the_machine_id_reloads() {
        let first = fresh_identity();
        let second = fresh_identity();
        assert_ne!(first.mac, second.mac);
        assert_ne!(first.machine_id_hex, second.machine_id_hex);
        let reloaded = generic_machine_identifier(&first).unwrap();
        let bytes = unsafe { reloaded.dataRepresentation() }.to_vec();
        assert_eq!(first.machine_id_bytes().unwrap(), bytes);
        // Locally administered, unicast: second-least-significant bit of the
        // first octet set, least-significant clear.
        let first_octet = u8::from_str_radix(&first.mac[..2], 16).unwrap();
        assert_eq!(first_octet & 0b11, 0b10);
    }

    #[test]
    fn corrupt_machine_identifier_is_rejected() {
        let identity = VzIdentity::from_parts("02:00:00:00:00:01".into(), b"not an identifier");
        assert!(generic_machine_identifier(&identity).is_err());
    }

    #[tokio::test]
    async fn suspend_support_reports_the_recorded_reason() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let ok = Uuid::new_v4();
        let blocked = Uuid::new_v4();
        tracked_fixture(&backend, ok, "ok").await;
        let owner = tracked_fixture(&backend, blocked, "blocked").await;
        owner.lock().await.suspend_blocker = Some("volumes are not supported".into());
        backend.suspend_support(ok).await.unwrap();
        let error = backend.suspend_support(blocked).await.unwrap_err();
        assert!(matches!(error, VmmError::Unsupported(ref why) if why.contains("volumes")));
        assert!(matches!(
            backend.suspend_support(Uuid::new_v4()).await,
            Err(VmmError::VmNotFound(_))
        ));
    }

    #[tokio::test]
    async fn snapshot_refuses_a_blocked_or_unpaused_vm_before_touching_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let slot = crate::SnapshotPaths::in_dir(dir.path().join("slot"));
        let blocked = Uuid::new_v4();
        let owner = tracked_fixture(&backend, blocked, "blocked").await;
        owner.lock().await.suspend_blocker = Some("no shares".into());
        let error = backend.snapshot_vm(blocked, &slot).await.unwrap_err();
        assert!(matches!(error, VmmError::Unsupported(ref why) if why == "no shares"));

        let running = Uuid::new_v4();
        let owner = tracked_fixture(&backend, running, "running").await;
        owner.lock().await.info.state = VmState::Running;
        let error = backend.snapshot_vm(running, &slot).await.unwrap_err();
        assert!(error.to_string().contains("paused"), "{error}");
        assert!(!slot.dir.exists());
    }

    #[tokio::test]
    async fn restore_and_cold_boot_reject_forks_and_missing_slots() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let slot = crate::SnapshotPaths::in_dir(dir.path());
        let resume = |vcpu_count, mem_size_mib| crate::RestoreTarget::Resume {
            id: Uuid::new_v4(),
            name: "x".into(),
            vcpu_count,
            mem_size_mib,
            vsock_cid: 3,
            private_rootfs: None,
        };
        // No config.json in the slot.
        assert!(backend.restore_vm(&slot, resume(1, 128)).await.is_err());
        assert!(
            backend
                .cold_boot_from_snapshot(&slot, resume(1, 128))
                .await
                .is_err()
        );
        // A topology that differs from the saved one is refused up front.
        std::fs::write(dir.path().join("rootfs.img"), b"disk").unwrap();
        let mut config = test_config("x");
        config.rootfs_path = dir.path().join("rootfs.img");
        SavedVz::capture(config, fresh_identity())
            .unwrap()
            .write(&slot.config)
            .unwrap();
        let error = backend.restore_vm(&slot, resume(2, 128)).await.unwrap_err();
        assert!(error.to_string().contains("vCPU"), "{error}");
    }

    #[tokio::test]
    async fn dispatch_sync_result_returns_value() {
        let queue = DispatchQueue::new("com.husker.test.dispatch", None);
        let result = dispatch_sync_result(queue, || 42).await.unwrap();
        assert_eq!(result, 42);
    }

    #[tokio::test]
    async fn dispatch_sync_fallible_propagates_error() {
        let queue = DispatchQueue::new("com.husker.test.fallible", None);
        let result: Result<(), VmmError> =
            dispatch_sync_fallible(queue, || Err(VmmError::ProcessError("test error".into())))
                .await;
        assert!(matches!(result, Err(VmmError::ProcessError(ref msg)) if msg == "test error"));
    }

    #[tokio::test]
    async fn dispatch_sync_fallible_returns_ok() {
        let queue = DispatchQueue::new("com.husker.test.fallible-ok", None);
        let result: Result<String, VmmError> =
            dispatch_sync_fallible(queue, || Ok("hello".to_string())).await;
        assert_eq!(result.unwrap(), "hello");
    }

    #[tokio::test]
    async fn dispatch_sync_fallible_propagates_api_error() {
        let queue = DispatchQueue::new("com.husker.test.fallible-api-err", None);
        let result: Result<(), VmmError> =
            dispatch_sync_fallible(queue, || Err(VmmError::ApiError("api failed".into()))).await;
        assert!(matches!(result, Err(VmmError::ApiError(ref msg)) if msg == "api failed"));
    }

    #[test]
    fn new_sets_runtime_dir() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        assert_eq!(backend.runtime_dir, dir.path().to_path_buf());
    }

    #[test]
    fn drop_on_empty_backend_is_safe() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        drop(backend);
        // No panic = pass
    }

    /// Minimal VmConfig for boot-mode rejection tests. VZ object construction is
    /// not reached when the boot mode is rejected before the dispatch closure.
    fn minimal_config_with_boot(boot: crate::BootMode) -> crate::VmConfig {
        crate::VmConfig {
            requested_id: None,
            name: "test-vm".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            kernel_path: "/nonexistent/kernel".into(),
            rootfs_path: "/nonexistent/rootfs.img".into(),
            kernel_args: None,
            initrd_path: None,
            vsock_cid: 3,
            tap_device: None,
            guest_mac: None,
            vmm: None,
            boot,
            seed_path: None,
            balloon: false,
            volume_path: None,
            network_disabled: false,
            factory_recovery: false,
            reserved_slot: false,
            host_shares: Vec::new(),
        }
    }

    // ── set_balloon ──────────────────────────────────────────────────────
    // The `balloon: false -> InvalidConfig` branch has no dedicated unit test
    // because constructing a VzInstance requires a live VZVirtualMachine, which
    // requires the com.apple.security.virtualization entitlement. Coverage for
    // that branch comes from real-hardware verification.

    #[tokio::test]
    async fn set_balloon_unknown_id_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let id = Uuid::new_v4();
        let err = backend.set_balloon(id, 64).await.unwrap_err();
        assert!(
            matches!(err, VmmError::VmNotFound(_)),
            "expected VmNotFound, got: {err:?}"
        );
    }

    // ── balloon_target_bytes ─────────────────────────────────────────────

    #[test]
    fn balloon_target_bytes_normal_case() {
        let target = balloon_target_bytes(1024 * 1024 * 1024, 256).unwrap();
        assert_eq!(target, 768 * 1024 * 1024);
    }

    #[test]
    fn balloon_target_bytes_zero_reclaim_is_full_memory() {
        let target = balloon_target_bytes(1024 * 1024 * 1024, 0).unwrap();
        assert_eq!(target, 1024 * 1024 * 1024);
    }

    #[test]
    fn balloon_target_bytes_equal_to_mem_is_invalid() {
        assert!(balloon_target_bytes(1024 * 1024 * 1024, 1024).is_err());
    }

    #[test]
    fn balloon_target_bytes_exceeding_mem_is_invalid() {
        assert!(balloon_target_bytes(1024 * 1024 * 1024, 2048).is_err());
    }

    /// `BootMode::Uefi` is rejected before any VZ framework call is made.
    /// The check happens in `create_vm` before entering the dispatch
    /// closure, so no Virtualization entitlement is required to run this test.
    #[tokio::test]
    async fn uefi_boot_mode_is_rejected_with_invalid_config() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let config = minimal_config_with_boot(crate::BootMode::Uefi {
            ovmf_code: "/nonexistent/OVMF_CODE.fd".into(),
            ovmf_vars_template: "/nonexistent/OVMF_VARS.fd".into(),
        });
        let result = backend
            .create_vm(backend.select_backend_for_config(&config).unwrap(), config)
            .await;
        assert!(
            matches!(&result, Err(VmmError::InvalidConfig(msg)) if msg.contains("OVMF boot")),
            "expected InvalidConfig with OVMF hint, got {result:?}"
        );
    }

    #[test]
    fn framework_without_the_save_check_is_never_asked() {
        let reason = save_restore_refusal(false, || panic!("the check must not run"))
            .expect("a framework without the check cannot save");
        assert!(reason.contains("macOS 14"), "{reason}");
    }

    #[test]
    fn framework_verdict_is_passed_through_when_it_has_the_check() {
        assert_eq!(save_restore_refusal(true, || Ok(())), None);
        assert_eq!(
            save_restore_refusal(true, || Err("USB controller".into())),
            Some("USB controller".into())
        );
    }

    #[test]
    fn only_the_frameworks_restore_error_is_a_confirmed_unusable_state() {
        let restore = VZErrorCode::Restore.0;
        let refused = vz_completion_error(true, VZ_ERROR_DOMAIN, restore, "bad".into());
        assert!(
            matches!(refused, VmmError::SavedStateUnusable(_)),
            "{refused:?}"
        );
        assert!(refused.to_string().contains("VZErrorDomain code 12"));
        // Everything else about a restore is retryable: an internal error or a
        // busy host says nothing about the file, and a foreign domain's code
        // numbers mean something else.
        for (domain, code) in [
            (VZ_ERROR_DOMAIN, VZErrorCode::Internal.0),
            (VZ_ERROR_DOMAIN, VZErrorCode::InvalidVirtualMachineState.0),
            (VZ_ERROR_DOMAIN, VZErrorCode::OutOfDiskSpace.0),
            ("NSPOSIXErrorDomain", restore),
            ("NSCocoaErrorDomain", 260),
        ] {
            let error = vz_completion_error(true, domain, code, "x".into());
            assert!(
                matches!(error, VmmError::ProcessError(_)),
                "{domain} {code}"
            );
        }
        let save = vz_completion_error(false, VZ_ERROR_DOMAIN, restore, "bad".into());
        assert!(matches!(save, VmmError::ProcessError(_)));
    }

    #[tokio::test]
    async fn an_unbounded_wait_outlives_the_slow_warning_interval() {
        let result = await_without_deadline(
            async {
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                Ok::<_, VmmError>(7)
            },
            "save-state",
            std::time::Duration::from_millis(10),
        )
        .await;
        assert_eq!(result.unwrap(), 7);
    }

    #[test]
    fn an_unreadable_state_file_is_retryable_and_not_a_confirmed_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vmstate");
        std::fs::write(&file, b"state").unwrap();
        assert!(ensure_state_readable(&file).is_ok());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&file).is_ok() {
            return; // running as a user that ignores file modes
        }
        let error = ensure_state_readable(&file).unwrap_err();
        assert!(matches!(error, VmmError::ProcessError(_)), "{error:?}");
        std::fs::remove_file(dir.path().join("vmstate")).unwrap();
        assert!(matches!(
            ensure_state_readable(&file).unwrap_err(),
            VmmError::ProcessError(_)
        ));
    }

    #[test]
    fn a_framework_without_the_selector_is_an_error_not_an_exception() {
        assert!(selector_refusal(true, "restore").is_none());
        let reason = selector_refusal(false, "restore").unwrap();
        assert!(reason.contains("macOS 14"), "{reason}");
    }

    /// A daemon crash can leave the serial log of an earlier run behind; a new
    /// instance of the same VM must replace it instead of failing to start.
    #[tokio::test]
    async fn a_stale_serial_log_does_not_block_launch() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let id = Uuid::new_v4();
        let mut config = test_config("stale-log");
        config.requested_id = Some(id);
        let stale = dir.path().join(backend.serial_log_file(id));
        std::fs::write(&stale, b"previous run").unwrap();
        let result = backend
            .create_vm(backend.select_backend_for_config(&config).unwrap(), config)
            .await;
        // The machine itself cannot start (no kernel), but never because the
        // log was in the way.
        let error = result.expect_err("the fixture has no kernel").to_string();
        assert!(!error.contains("serial capture"), "{error}");
    }

    #[tokio::test]
    async fn efi_host_shares_are_rejected_before_any_vz_call() {
        let dir = tempfile::tempdir().unwrap();
        let backend = AppleVzBackend::new(dir.path());
        let mut config = minimal_config_with_boot(crate::BootMode::Efi {
            variable_store: dir.path().join("nvram"),
        });
        config.host_shares = vec![crate::HostShare {
            host: "/srv/work".into(),
            guest: "/work".into(),
            read_only: false,
            tag: "fs0".into(),
        }];
        let result = backend
            .create_vm(backend.select_backend_for_config(&config).unwrap(), config)
            .await;
        assert!(
            matches!(&result, Err(VmmError::Unsupported(msg)) if msg.contains("--mount")),
            "expected Unsupported naming --mount, got {result:?}"
        );
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "a refused VM must leave no runtime file behind"
        );
    }
}

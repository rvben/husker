//! cgroup v2 resource limits for the Linux VMM process (Firecracker/QEMU).
//! Opt-in; a no-op when disabled. See
//! docs/superpowers/specs/2026-07-01-husker-cgroup-resource-limits-design.md.

use std::fs::{self, File};
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

/// Default host-memory margin over the guest RAM, covering the VMM's own
/// anonymous memory. Firecracker-safe; QEMU with large VMs may need more.
pub const DEFAULT_MEMORY_OVERHEAD_MIB: u32 = 256;

/// cgroup v2 CPU accounting period (microseconds).
const CPU_PERIOD_US: u32 = 100_000;

/// How long a SIGKILLed cgroup member is given to exit before the cgroup is
/// removed; rmdir fails while a task remains.
const MEMBER_EXIT_GRACE: std::time::Duration = std::time::Duration::from_millis(50);

/// Resource-limit configuration resolved from the daemon config.
#[derive(Clone, Debug)]
pub struct CgroupConfig {
    pub enabled: bool,
    pub memory_overhead_mib: u32,
    pub host_memory_reserve_mib: Option<NonZeroU32>,
    pub reserved_guest_mib: Option<NonZeroU32>,
    pub cpu_limit: bool,
}

/// `memory.max` value in bytes: guest RAM plus the VMM overhead margin.
fn memory_max_bytes(mem_size_mib: u32, overhead_mib: u32) -> u64 {
    (mem_size_mib as u64 + overhead_mib as u64) * 1024 * 1024
}

/// `cpu.max` line ("<quota> <period>") capping the VM to `vcpu_count` cores.
fn cpu_max_line(vcpu_count: u32) -> String {
    format!(
        "{} {}",
        vcpu_count.max(1) as u64 * CPU_PERIOD_US as u64,
        CPU_PERIOD_US
    )
}

/// Extract the cgroup v2 path from `/proc/self/cgroup` (the `0::<path>` line).
fn parse_self_cgroup_path(proc_self_cgroup: &str) -> Option<String> {
    proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string()))
        .filter(|p| !p.is_empty())
}

/// Per-VM cgroup directory name under the delegated subtree.
fn vm_cgroup_dir_name(id: uuid::Uuid) -> String {
    format!("vm-{id}")
}

/// Where cgroup v2 is mounted.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Host admission accounting at the moment a VM allocation is refused.
#[derive(Debug, thiserror::Error)]
#[error(
    "insufficient host memory: {available_mib} MiB available, {required_mib} MiB required (guest {guest_mib} + VMM overhead {overhead_mib} + outstanding VM commitments {pending_mib} + host reserve {reserve_mib}, all in MiB), short by {shortfall_mib} MiB (figures rounded)"
)]
pub struct HostMemoryBudget {
    pub available_mib: u64,
    pub required_mib: u64,
    pub guest_mib: u32,
    pub overhead_mib: u32,
    pub pending_mib: u64,
    pub reserve_mib: u32,
    pub shortfall_mib: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum CgroupError {
    #[error("cgroup resource limits unavailable: {0}")]
    Unavailable(String),
    #[error("VM cgroup already exists for {0}")]
    AlreadyExists(uuid::Uuid),
    #[error(transparent)]
    MemoryBudget(HostMemoryBudget),
    #[error("cgroup io at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

fn write_file(path: &Path, contents: &str) -> Result<(), CgroupError> {
    std::fs::write(path, contents).map_err(|source| CgroupError::Io {
        path: path.to_path_buf(),
        source,
    })
}

const MIB: u64 = 1024 * 1024;

fn service_slice(service: &Path) -> Option<&Path> {
    service
        .parent()
        .filter(|_| service.extension().is_some_and(|name| name == "service"))
}

fn lock_slice(slice: &Path) -> Result<File, CgroupError> {
    File::open(slice)
        .and_then(|file| {
            file.lock()?;
            Ok(file)
        })
        .map_err(|source| CgroupError::Io {
            path: slice.to_path_buf(),
            source,
        })
}

struct MemoryAdmission {
    slice: PathBuf,
    meminfo: PathBuf,
    reserve: NonZeroU32,
    slot: std::sync::Mutex<Option<uuid::Uuid>>,
}

impl MemoryAdmission {
    fn read_number(path: &Path) -> Result<u64, CgroupError> {
        fs::read_to_string(path)
            .map_err(|source| CgroupError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .trim()
            .parse()
            .map_err(|_| CgroupError::Unavailable(format!("invalid number in {}", path.display())))
    }

    fn field(
        contents: &str,
        path: &Path,
        name: &str,
        unit: Option<&str>,
    ) -> Result<u64, CgroupError> {
        let value = contents.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != name {
                return None;
            }
            let value = fields.next()?.parse::<u64>().ok()?;
            (fields.next() == unit && fields.next().is_none()).then_some(value)
        });
        value.ok_or_else(|| {
            CgroupError::Unavailable(format!("missing or invalid {name} in {}", path.display()))
        })
    }

    fn available(&self) -> Result<u64, CgroupError> {
        let contents = fs::read_to_string(&self.meminfo).map_err(|source| CgroupError::Io {
            path: self.meminfo.clone(),
            source,
        })?;
        Self::field(&contents, &self.meminfo, "MemAvailable:", Some("kB"))?
            .checked_mul(1024)
            .ok_or_else(|| CgroupError::Unavailable("MemAvailable overflow".into()))
    }

    /// Existing VM caps reserve memory even before the VMM faults it in. Credit
    /// resident anonymous and shared memory, which MemAvailable already excludes.
    fn pending(&self, slot: Option<uuid::Uuid>) -> Result<(u64, u64), CgroupError> {
        let mut pending = 0_u64;
        let mut occupied = 0;
        for service in fs::read_dir(&self.slice).map_err(|source| CgroupError::Io {
            path: self.slice.clone(),
            source,
        })? {
            let service = service
                .map_err(|source| CgroupError::Io {
                    path: self.slice.clone(),
                    source,
                })?
                .path();
            if service.extension().is_none_or(|ext| ext != "service") {
                continue;
            }
            let groups = match fs::read_dir(&service) {
                Ok(groups) => groups,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(CgroupError::Io {
                        path: service,
                        source,
                    });
                }
            };
            for group in groups {
                let group = group
                    .map_err(|source| CgroupError::Io {
                        path: service.clone(),
                        source,
                    })?
                    .path();
                let Some(id) = group
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix("vm-"))
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                else {
                    continue;
                };
                let reservation = (|| {
                    let cap = Self::read_number(&group.join("memory.max"))?;
                    let stat = group.join("memory.stat");
                    let contents = fs::read_to_string(&stat).map_err(|source| CgroupError::Io {
                        path: stat.clone(),
                        source,
                    })?;
                    let anon = Self::field(&contents, &stat, "anon", None)?;
                    let shmem = Self::field(&contents, &stat, "shmem", None)?;
                    Ok::<_, CgroupError>((cap, cap.saturating_sub(anon).saturating_sub(shmem)))
                })();
                let (cap, charge) = match reservation {
                    Err(CgroupError::Io { source, .. })
                        if (source.kind() == io::ErrorKind::NotFound
                            || source.raw_os_error() == Some(libc::ENODEV))
                            && matches!(group.try_exists(), Ok(false)) =>
                    {
                        continue;
                    }
                    other => other?,
                };
                // A live reservation is already covered by resident pages and
                // outstanding commitments. Credit only this exact generation.
                if Some(id) == slot {
                    occupied = cap;
                }
                pending = pending.checked_add(charge).ok_or_else(|| {
                    CgroupError::Unavailable("host VM memory commitments overflow".into())
                })?;
            }
        }
        Ok((pending, occupied))
    }

    #[cfg(test)]
    fn admit(&self, guest_mib: u32, overhead_mib: u32) -> Result<File, CgroupError> {
        self.admit_with_slot(guest_mib, overhead_mib, None, None)
    }

    fn admit_with_slot(
        &self,
        guest_mib: u32,
        overhead_mib: u32,
        reserved_guest: Option<NonZeroU32>,
        claim: Option<uuid::Uuid>,
    ) -> Result<File, CgroupError> {
        // The directory inode is shared by every guarded daemon in this slice.
        // The caller holds the lock until its new memory.max is visible.
        let lock = lock_slice(&self.slice)?;
        let before = self.available()?;
        let mut slot = self
            .slot
            .lock()
            .map_err(|_| CgroupError::Unavailable("reservation lock poisoned".into()))?;
        let (pending, occupied) = self.pending(*slot)?;
        let reserve_mib = match (reserved_guest, claim) {
            (Some(guest), None) => {
                let spare = memory_max_bytes(guest.get(), overhead_mib).saturating_sub(occupied);
                // Allow for host activity between manual admission and runner boot.
                const HEADROOM_MIB: u64 = 256;
                u32::try_from(u64::from(self.reserve.get()) + spare.div_ceil(MIB) + HEADROOM_MIB)
                    .map_err(|_| CgroupError::Unavailable("shared host reserve overflow".into()))?
            }
            _ => self.reserve.get(),
        };
        let requested = memory_max_bytes(guest_mib, overhead_mib);
        let required = pending
            .checked_add(u64::from(reserve_mib) * MIB + requested)
            .ok_or_else(|| {
                CgroupError::Unavailable("host VM memory requirement overflow".into())
            })?;
        let available = before.min(self.available()?);
        if available < required {
            return Err(CgroupError::MemoryBudget(HostMemoryBudget {
                guest_mib,
                overhead_mib,
                reserve_mib,
                pending_mib: pending.div_ceil(MIB),
                shortfall_mib: (required - available).div_ceil(MIB),
                available_mib: available / MIB,
                required_mib: required.div_ceil(MIB),
            }));
        }
        if let Some(id) = claim {
            *slot = Some(id);
        }
        Ok(lock)
    }
}

pub struct CgroupSupervisor {
    /// Directory under which per-VM cgroups are created. `None` = disabled.
    base: Option<PathBuf>,
    config: CgroupConfig,
    memory_admission: Option<MemoryAdmission>,
}

impl CgroupSupervisor {
    pub fn disabled() -> Self {
        Self {
            base: None,
            memory_admission: None,
            config: CgroupConfig {
                enabled: false,
                memory_overhead_mib: DEFAULT_MEMORY_OVERHEAD_MIB,
                host_memory_reserve_mib: None,
                reserved_guest_mib: None,
                cpu_limit: false,
            },
        }
    }

    #[cfg(test)]
    pub fn with_base_for_test(base: PathBuf, config: CgroupConfig) -> Self {
        Self {
            base: Some(base),
            memory_admission: None,
            config,
        }
    }

    /// Set up the delegated topology and return a live supervisor. Errors if the
    /// delegated subtree / controllers are unavailable (never silently disables).
    pub fn init(config: CgroupConfig) -> Result<Self, CgroupError> {
        if !config.enabled {
            return Ok(Self::disabled());
        }
        // 1. Our own v2 cgroup path.
        let self_cg = std::fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| CgroupError::Unavailable(format!("read /proc/self/cgroup: {e}")))?;
        let rel = parse_self_cgroup_path(&self_cg).ok_or_else(|| {
            CgroupError::Unavailable("not on a cgroup v2 unified hierarchy".into())
        })?;
        let svc = PathBuf::from(CGROUP_ROOT).join(rel.trim_start_matches('/'));
        let memory_admission = config
            .host_memory_reserve_mib
            .map(|reserve| {
                let slice = service_slice(&svc).ok_or_else(|| {
                    CgroupError::Unavailable(
                        "host memory admission requires a systemd service cgroup".into(),
                    )
                })?;
                let admission = MemoryAdmission {
                    slot: Default::default(),
                    slice: slice.to_path_buf(),
                    meminfo: PathBuf::from("/proc/meminfo"),
                    reserve,
                };
                admission.available()?;
                lock_slice(slice)?;
                Ok::<_, CgroupError>(admission)
            })
            .transpose()?;

        // 2. Move ourselves to a leaf so the parent can hold child cgroups.
        let supervisor = svc.join("supervisor");
        std::fs::create_dir_all(&supervisor).map_err(|e| CgroupError::Io {
            path: supervisor.clone(),
            source: e,
        })?;
        write_file(
            &supervisor.join("cgroup.procs"),
            &format!("{}\n", std::process::id()),
        )?;

        // 3. Enable controllers in the parent, then verify by read-back.
        write_file(&svc.join("cgroup.subtree_control"), "+memory +cpu\n")?;
        let probe = svc.join("vm-probe");
        std::fs::create_dir_all(&probe).map_err(|e| CgroupError::Io {
            path: probe.clone(),
            source: e,
        })?;
        let controllers =
            std::fs::read_to_string(probe.join("cgroup.controllers")).unwrap_or_default();
        let _ = std::fs::remove_dir(&probe);
        for c in ["memory", "cpu"] {
            if !controllers.split_whitespace().any(|t| t == c) {
                return Err(CgroupError::Unavailable(format!(
                    "the '{c}' controller is not delegated to husker.service - \
                     add Delegate=yes to the unit and ensure the parent slice exposes it"
                )));
            }
        }

        // 4. Sweep orphan vm-* cgroups from a prior crash.
        if let Ok(rd) = std::fs::read_dir(&svc) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("vm-") {
                    Self::kill_and_rmdir_blocking(&entry.path());
                }
            }
        }
        Ok(Self {
            memory_admission,
            base: Some(svc),
            config,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn recovery_path(&self, id: uuid::Uuid) -> Option<PathBuf> {
        self.base
            .as_ref()
            .map(|base| base.join(vm_cgroup_dir_name(id)))
    }

    pub(crate) fn create_for_boot(
        &self,
        id: uuid::Uuid,
        config: &crate::VmConfig,
    ) -> Result<VmCgroup, CgroupError> {
        if config.reserved_slot {
            self.create_reserved_vm_cgroup(id, config.vcpu_count, config.mem_size_mib)
        } else {
            self.create_vm_cgroup(id, config.vcpu_count, config.mem_size_mib)
        }
    }

    fn create_reserved_vm_cgroup(
        &self,
        id: uuid::Uuid,
        vcpu_count: u32,
        mem_size_mib: u32,
    ) -> Result<VmCgroup, CgroupError> {
        if self
            .config
            .reserved_guest_mib
            .is_none_or(|size| mem_size_mib > size.get())
        {
            return Err(CgroupError::Unavailable(
                "VM exceeds the reserved slot".into(),
            ));
        }
        self.allocate(id, vcpu_count, mem_size_mib, true)
    }

    pub fn create_vm_cgroup(
        &self,
        id: uuid::Uuid,
        vcpu_count: u32,
        mem_size_mib: u32,
    ) -> Result<VmCgroup, CgroupError> {
        self.allocate(id, vcpu_count, mem_size_mib, false)
    }

    fn allocate(
        &self,
        id: uuid::Uuid,
        vcpu_count: u32,
        mem_size_mib: u32,
        reserved: bool,
    ) -> Result<VmCgroup, CgroupError> {
        let Some(base) = &self.base else {
            return Ok(VmCgroup { dir: None });
        };
        let memory_max = memory_max_bytes(mem_size_mib, self.config.memory_overhead_mib);
        let _admission = if let Some(admission) = &self.memory_admission {
            Some(admission.admit_with_slot(
                mem_size_mib,
                self.config.memory_overhead_mib,
                self.config.reserved_guest_mib,
                reserved.then_some(id),
            )?)
        } else {
            // Publish the cap atomically to guarded daemons in the same slice.
            service_slice(base).map(lock_slice).transpose()?
        };
        let dir = base.join(vm_cgroup_dir_name(id));
        let mut group = VmCgroup { dir: None };
        match fs::create_dir(&dir) {
            Ok(()) => group.dir = Some(dir.clone()),
            Err(error)
                if self.memory_admission.is_none()
                    && error.kind() == io::ErrorKind::AlreadyExists
                    && dir.is_dir() => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {
                return Err(CgroupError::AlreadyExists(id));
            }
            Err(source) => {
                return Err(CgroupError::Io { path: dir, source });
            }
        };
        write_file(&dir.join("memory.max"), &memory_max.to_string())?;
        write_file(&dir.join("memory.swap.max"), "0")?;
        write_file(&dir.join("memory.oom.group"), "1")?;
        if self.config.cpu_limit {
            write_file(&dir.join("cpu.max"), &cpu_max_line(vcpu_count))?;
        }
        group.dir = Some(dir);
        Ok(group)
    }

    /// SIGKILL every pid listed in a cgroup. Returns whether any was listed: a
    /// signalled member needs a moment to exit before the cgroup can be
    /// removed, and a pid that is already gone is harmless to wait on.
    fn kill_members(dir: &Path) -> bool {
        let mut killed_any = false;
        if let Ok(procs) = std::fs::read_to_string(dir.join("cgroup.procs")) {
            for pid in procs
                .split_whitespace()
                .filter_map(|p| p.parse::<i32>().ok())
            {
                // SAFETY: kill(2) with a pid + SIGKILL; harmless if the pid is gone.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                killed_any = true;
            }
        }
        killed_any
    }

    /// Remove a cgroup directory. Best-effort: real cgroup pseudo-files cannot
    /// be unlinked and rmdir only works once every task has exited; whatever
    /// is still busy is reaped by the next daemon-start orphan sweep.
    fn rmdir(dir: &Path) {
        #[cfg(not(test))]
        let _ = std::fs::remove_dir(dir);
        #[cfg(test)]
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Kill a cgroup's members and remove it, waiting on the calling thread for
    /// signalled members to exit. For the startup orphan sweep, which runs
    /// before the daemon serves anything.
    fn kill_and_rmdir_blocking(dir: &Path) {
        if Self::kill_members(dir) {
            std::thread::sleep(MEMBER_EXIT_GRACE);
        }
        Self::rmdir(dir);
    }
}

pub struct VmCgroup {
    dir: Option<PathBuf>,
}

impl VmCgroup {
    pub fn place(&self, pid: u32) -> Result<(), CgroupError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        write_file(&dir.join("cgroup.procs"), &format!("{pid}\n"))
    }

    /// Confirm removal before releasing ownership. Unlike Drop/best-effort
    /// cleanup, failures retain the directory for a later destruction retry.
    pub async fn remove_confirmed(&mut self) -> Result<(), CgroupError> {
        let Some(dir) = self.dir.as_ref() else {
            return Ok(());
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            #[cfg(not(test))]
            let result = std::fs::remove_dir(dir);
            #[cfg(test)]
            let result = std::fs::remove_dir_all(dir);
            match result {
                Ok(()) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::EBUSY | libc::ENOTEMPTY))
                        && tokio::time::Instant::now() < deadline =>
                {
                    write_file(&dir.join("cgroup.kill"), "1")?;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(source) => {
                    return Err(CgroupError::Io {
                        path: dir.clone(),
                        source,
                    });
                }
            }
        }
        self.dir = None;
        Ok(())
    }

    /// Kill the cgroup's members and remove it. A signalled member gets
    /// `MEMBER_EXIT_GRACE` to exit, awaited on the runtime clock so the worker
    /// running a stop or destroy stays free for other VMs. A directory that is
    /// still present stays owned, so Drop or a confirmed removal retries it.
    pub async fn remove(&mut self) {
        let Some(dir) = self.dir.as_ref() else { return };
        if CgroupSupervisor::kill_members(dir) {
            tokio::time::sleep(MEMBER_EXIT_GRACE).await;
        }
        CgroupSupervisor::rmdir(dir);
        if std::fs::symlink_metadata(dir)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            self.dir = None;
        }
    }
}

impl Drop for VmCgroup {
    fn drop(&mut self) {
        // A dropped guard cannot wait for its members to exit: signal them and
        // attempt the rmdir once; the startup orphan sweep reaps what is still
        // busy.
        if let Some(dir) = self.dir.take() {
            CgroupSupervisor::kill_members(&dir);
            CgroupSupervisor::rmdir(&dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn memory_fixture(available_mib: u64) -> (tempfile::TempDir, MemoryAdmission) {
        let temp = tempfile::tempdir().unwrap();
        let meminfo = temp.path().join("meminfo");
        fs::write(
            &meminfo,
            format!("MemAvailable: {} kB\n", available_mib * 1024),
        )
        .unwrap();
        let slice = temp.path().join("system.slice");
        fs::create_dir(&slice).unwrap();
        let admission = MemoryAdmission {
            slot: Default::default(),
            slice,
            meminfo,
            reserve: NonZeroU32::new(2048).unwrap(),
        };
        (temp, admission)
    }

    fn reserve_vm(
        admission: &MemoryAdmission,
        service: &str,
        id: u128,
        cap: u64,
        anon: u64,
    ) -> PathBuf {
        let group = admission
            .slice
            .join(service)
            .join(vm_cgroup_dir_name(uuid::Uuid::from_u128(id)));
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("memory.max"), (cap * MIB).to_string()).unwrap();
        fs::write(
            group.join("memory.stat"),
            format!("anon {}\nfile {}\nshmem 0\n", anon * MIB, MIB),
        )
        .unwrap();
        group
    }

    #[test]
    fn budget_reserves_both_daemons_and_only_credits_anonymous_ram() {
        let (_temp, admission) = memory_fixture(5000);
        let existing = reserve_vm(&admission, "husker.service", 1, 2048, 1800);
        reserve_vm(&admission, "husker-factory.service", 2, 1024, 0);
        assert!(admission.admit(1680, 0).is_ok());
        assert!(matches!(
            admission.admit(1425, 256),
            Err(CgroupError::MemoryBudget(HostMemoryBudget {
                available_mib: 5000,
                required_mib: 5001,
                guest_mib: 1425,
                overhead_mib: 256,
                pending_mib: 1272,
                reserve_mib: 2048,
                shortfall_mib: 1
            }))
        ));
        fs::remove_dir_all(existing).unwrap();
        assert!(admission.admit(1681, 0).is_ok());
    }

    #[test]
    fn memfd_guest_ram_counts_as_resident_without_crediting_reclaimable_cache() {
        let (_temp, admission) = memory_fixture(5000);
        let group = reserve_vm(&admission, "husker.service", 1, 2048, 0);
        fs::write(
            group.join("memory.stat"),
            format!("anon 0\nfile {}\nshmem {}\n", 1600 * MIB, 1024 * MIB),
        )
        .unwrap();
        assert!(admission.admit(1928, 0).is_ok());
        assert!(matches!(
            admission.admit(1929, 0),
            Err(CgroupError::MemoryBudget { .. })
        ));
    }

    #[test]
    fn a_second_daemon_sees_the_first_boot_reservation() {
        let (_temp, admission) = memory_fixture(5400);
        let lock = admission.admit(2048, 0).unwrap();
        let waiter = std::thread::scope(|scope| {
            let (queued, waiting) = std::sync::mpsc::channel();
            let (finished, result) = std::sync::mpsc::channel();
            let budget = &admission;
            let second = scope.spawn(move || {
                queued.send(()).unwrap();
                finished.send(budget.admit(2048, 0)).unwrap();
            });
            waiting.recv().unwrap();
            let premature = result.recv_timeout(std::time::Duration::from_millis(100));
            reserve_vm(&admission, "husker.service", 1, 2048, 0);
            drop(lock);
            second.join().unwrap();
            assert!(matches!(
                premature,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ));
            result.recv().unwrap()
        });
        assert!(matches!(
            waiter,
            Err(CgroupError::MemoryBudget(HostMemoryBudget {
                available_mib: 5400,
                required_mib: 6144,
                ..
            }))
        ));
    }

    #[test]
    fn unreadable_host_capacity_or_live_commitment_fails_closed() {
        let (_temp, admission) = memory_fixture(5000);
        let group = reserve_vm(&admission, "husker.service", 1, 1024, 0);
        fs::remove_file(group.join("memory.stat")).unwrap();
        assert!(matches!(admission.admit(1, 0), Err(CgroupError::Io { .. })));
        fs::remove_dir_all(group).unwrap();
        fs::write(&admission.meminfo, "MemFree: 8000000 kB\n").unwrap();
        assert!(matches!(
            admission.admit(1, 0),
            Err(CgroupError::Unavailable(_))
        ));
    }

    // Build a CgroupSupervisor rooted at a temp dir (no real kernel cgroups),
    // so we can assert the files it writes. Enforcement is a gated e2e (Task 5).
    fn temp_supervisor(cpu: bool) -> (tempfile::TempDir, CgroupSupervisor) {
        let dir = tempfile::tempdir().unwrap();
        let sup = CgroupSupervisor::with_base_for_test(
            dir.path().to_path_buf(),
            CgroupConfig {
                enabled: true,
                memory_overhead_mib: 256,
                host_memory_reserve_mib: None,
                reserved_guest_mib: None,
                cpu_limit: cpu,
            },
        );
        (dir, sup)
    }

    #[test]
    fn shared_host_admission_preserves_a_whole_runner() {
        let (_temp, mut admission) = memory_fixture(4956);
        admission.reserve = NonZeroU32::new(1024).unwrap();
        let (_base, mut sup) = temp_supervisor(false);
        sup.memory_admission = Some(admission);
        sup.config.reserved_guest_mib = NonZeroU32::new(1536);
        let id = uuid::Uuid::from_u128(17);
        assert!(matches!(
            sup.create_vm_cgroup(id, 3, 3500),
            Err(CgroupError::MemoryBudget(HostMemoryBudget {
                reserve_mib: 3072,
                ..
            }))
        ));
        assert!(sup.create_vm_cgroup(id, 1, 1629).is_err());
        assert!(sup.create_vm_cgroup(id, 1, 1628).is_ok());
        let meminfo = &sup.memory_admission.as_ref().unwrap().meminfo;
        fs::write(meminfo, format!("MemAvailable: {} kB\n", 2816 * 1024)).unwrap();
        assert!(sup.create_vm_cgroup(id, 1, 1).is_err());
        assert!(
            sup.create_reserved_vm_cgroup(uuid::Uuid::from_u128(18), 2, 1536)
                .is_ok()
        );
        fs::write(meminfo, format!("MemAvailable: {} kB\n", 2815 * 1024)).unwrap();
        assert!(sup.create_reserved_vm_cgroup(id, 2, 1536).is_err());
        fs::write(meminfo, format!("MemAvailable: {} kB\n", 4956 * 1024)).unwrap();
        assert!(sup.create_reserved_vm_cgroup(id, 2, 1537).is_err());
        let admission = sup.memory_admission.as_ref().unwrap();
        let live = reserve_vm(admission, "husker.service", 18, 1792, 0);
        assert!(sup.create_vm_cgroup(uuid::Uuid::new_v4(), 1, 1628).is_ok());
        assert!(sup.create_vm_cgroup(uuid::Uuid::new_v4(), 1, 1629).is_err());
        fs::remove_dir_all(live).unwrap();
        assert!(sup.create_vm_cgroup(uuid::Uuid::new_v4(), 1, 1629).is_err());
    }

    #[test]
    fn vm_creation_reports_shortfall_before_rounding_the_totals() {
        let (_temp, mut admission) = memory_fixture(3240);
        admission.reserve = NonZeroU32::new(1024).unwrap();
        let group = reserve_vm(&admission, "husker.service", 1, 3328, 1856);
        fs::write(
            group.join("memory.stat"),
            format!("anon {}\nfile 0\nshmem 0\n", 1856 * MIB + MIB / 2),
        )
        .unwrap();
        fs::write(
            &admission.meminfo,
            format!("MemAvailable: {} kB\n", 3240 * 1024 + 768),
        )
        .unwrap();
        let (_base, mut supervisor) = temp_supervisor(false);
        supervisor.memory_admission = Some(admission);
        assert!(matches!(
            supervisor.create_vm_cgroup(uuid::Uuid::from_u128(2), 2, 1024),
            Err(CgroupError::MemoryBudget(HostMemoryBudget {
                available_mib: 3240,
                required_mib: 3776,
                guest_mib: 1024,
                overhead_mib: 256,
                pending_mib: 1472,
                reserve_mib: 1024,
                shortfall_mib: 535
            }))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn create_vm_cgroup_writes_memory_swap_and_oom_group() {
        let (dir, sup) = temp_supervisor(false);
        let id = uuid::Uuid::from_u128(1);
        let mut vc = sup.create_vm_cgroup(id, 2, 512).unwrap();
        let d = dir.path().join(format!("vm-{id}"));
        assert_eq!(
            fs::read_to_string(d.join("memory.max")).unwrap().trim(),
            (768u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            fs::read_to_string(d.join("memory.swap.max"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(d.join("memory.oom.group"))
                .unwrap()
                .trim(),
            "1"
        );
        assert!(
            !d.join("cpu.max").exists(),
            "cpu.max only when cpu_limit=true"
        );
        let start = tokio::time::Instant::now();
        vc.remove().await;
        assert!(!d.exists(), "remove() rmdirs the cgroup");
        assert_eq!(
            start.elapsed(),
            std::time::Duration::ZERO,
            "an empty cgroup is removed without waiting"
        );
    }

    /// A signalled member is given its exit grace on the runtime clock: under
    /// a paused clock the grace elapses instantly, which a sleep on the worker
    /// thread could never satisfy.
    #[tokio::test(start_paused = true)]
    async fn remove_awaits_the_exit_grace_for_signalled_members() {
        let (dir, sup) = temp_supervisor(false);
        let id = uuid::Uuid::from_u128(4);
        let mut vc = sup.create_vm_cgroup(id, 1, 128).unwrap();
        let d = dir.path().join(format!("vm-{id}"));
        // Above every kernel's pid ceiling, so kill(2) reports ESRCH and no
        // real process is touched; the member still counts as signalled.
        fs::write(d.join("cgroup.procs"), format!("{}\n", i32::MAX)).unwrap();
        let start = tokio::time::Instant::now();
        vc.remove().await;
        assert!(!d.exists(), "remove() rmdirs the cgroup after the grace");
        assert_eq!(
            start.elapsed(),
            MEMBER_EXIT_GRACE,
            "the grace is awaited on the runtime clock"
        );
    }

    #[tokio::test]
    async fn create_vm_cgroup_writes_cpu_max_when_enabled() {
        let (dir, sup) = temp_supervisor(true);
        let id = uuid::Uuid::from_u128(2);
        let _vc = sup.create_vm_cgroup(id, 4, 1024).unwrap();
        let d = dir.path().join(format!("vm-{id}"));
        assert_eq!(
            fs::read_to_string(d.join("cpu.max")).unwrap().trim(),
            "400000 100000"
        );
    }

    #[tokio::test]
    async fn place_writes_pid_to_cgroup_procs() {
        let (dir, sup) = temp_supervisor(false);
        let id = uuid::Uuid::from_u128(3);
        let vc = sup.create_vm_cgroup(id, 1, 128).unwrap();
        vc.place(4242).unwrap();
        let procs = dir.path().join(format!("vm-{id}")).join("cgroup.procs");
        assert_eq!(fs::read_to_string(procs).unwrap().trim(), "4242");
    }

    #[tokio::test]
    async fn disabled_supervisor_produces_noop_cgroups() {
        let sup = CgroupSupervisor::disabled();
        let mut vc = sup.create_vm_cgroup(uuid::Uuid::nil(), 1, 128).unwrap();
        vc.place(1).unwrap(); // no-op, no error
        vc.remove().await; // no-op
    }

    #[test]
    fn drop_removes_the_cgroup() {
        let (dir, sup) = temp_supervisor(false);
        let id = uuid::Uuid::from_u128(9);
        let d = dir.path().join(format!("vm-{id}"));
        {
            let _vc = sup.create_vm_cgroup(id, 1, 128).unwrap();
            assert!(d.exists());
        } // _vc drops here → Drop rmdirs
        assert!(!d.exists(), "Drop removes the cgroup dir");
    }

    #[test]
    fn memory_max_is_guest_plus_overhead_in_bytes() {
        // 512 MiB guest + 256 MiB margin = 768 MiB.
        assert_eq!(memory_max_bytes(512, 256), 768 * 1024 * 1024);
        assert_eq!(memory_max_bytes(0, 256), 256 * 1024 * 1024);
    }

    #[test]
    fn cpu_max_line_caps_to_vcpu_cores() {
        // 2 vCPUs at the 100000us period => "200000 100000".
        assert_eq!(cpu_max_line(2), "200000 100000");
        assert_eq!(cpu_max_line(1), "100000 100000");
    }

    #[test]
    fn parse_self_cgroup_takes_the_v2_line() {
        let content = "0::/system.slice/husker.service\n";
        assert_eq!(
            parse_self_cgroup_path(content).as_deref(),
            Some("/system.slice/husker.service")
        );
        // A v1-only cgroup file has no `0::` line.
        assert_eq!(parse_self_cgroup_path("1:cpu:/foo\n"), None);
    }

    #[test]
    fn vm_cgroup_dir_name_is_prefixed() {
        let id = uuid::Uuid::nil();
        assert_eq!(
            vm_cgroup_dir_name(id),
            "vm-00000000-0000-0000-0000-000000000000"
        );
    }
    #[tokio::test]
    async fn confirmed_cleanup_preserves_failed_ownership_for_retry() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cgroup");
        std::fs::write(&path, b"invalid directory fixture").unwrap();
        let mut group = VmCgroup {
            dir: Some(path.clone()),
        };
        assert!(group.remove_confirmed().await.is_err());
        assert_eq!(group.dir.as_ref(), Some(&path));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        group.remove_confirmed().await.unwrap();
        assert!(group.dir.is_none());
        assert!(!path.exists());
        group.remove_confirmed().await.unwrap();
    }
}

//! Linux host observations. Sampling never connects to or wakes a guest.

use std::io::Read;
use std::path::Path;

use husker_state::LiveVmMemory;
use husker_vmm::VmmBackend;
use uuid::Uuid;

use crate::{CoreError, HuskerCore, orphan_process};

#[derive(Debug, Default)]
pub struct VmMemory {
    pub id: Uuid,
    pub configured: u64,
    pub rss: Option<u64>,
    pub pss: Option<u64>,
    pub charged: Option<u64>,
    pub inactive_file: Option<u64>,
    pub reclaimable_slab: Option<u64>,
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Read live VMMs only. Host counters include VMM overhead. They cannot
    /// tell how much memory a guest application could allocate.
    pub fn vm_memory(&self) -> Result<Vec<VmMemory>, CoreError> {
        Ok(self
            .state
            .live_vm_memory()?
            .into_iter()
            .map(sample)
            .collect())
    }
}

fn field(text: &str, key: &str, unit: Option<&str>) -> Option<u64> {
    let mut fields = text
        .lines()
        .map(str::split_whitespace)
        .find(|parts| parts.clone().next() == Some(key))?;
    fields.next()?;
    let value = fields.next()?.parse().ok()?;
    (fields.next() == unit && fields.next().is_none()).then_some(value)
}

fn sample(vm: LiveVmMemory) -> VmMemory {
    let mut result = VmMemory {
        id: vm.id,
        configured: u64::from(vm.mem_size_mib) << 20,
        ..VmMemory::default()
    };
    let Some(pid) = vm.pid else { return result };
    let ids = [vm.id].into();
    if orphan_process::pending_match(pid, &ids).is_none() {
        return result;
    }
    let process = format!("/proc/{pid}");
    let read = |file: &str| {
        let mut text = String::new();
        std::fs::File::open(format!("{process}/{file}"))
            .ok()?
            .take(65537)
            .read_to_string(&mut text)
            .ok()?;
        (text.len() <= 65536).then_some(text)
    };
    let rollup = read("smaps_rollup");
    let group = read("cgroup");
    // Discard the observation if the VM exited or its PID was recycled.
    if orphan_process::pending_match(pid, &ids).is_none() {
        return result;
    }
    if let Some(text) = rollup {
        let bytes = |key| field(&text, key, Some("kB"))?.checked_mul(1024);
        result.rss = bytes("Rss:");
        result.pss = bytes("Pss:");
    }
    if let Some(dir) = group.as_deref().and_then(|text| vm_group(text, vm.id)) {
        let path = Path::new("/sys/fs/cgroup").join(dir);
        result.charged = std::fs::read_to_string(path.join("memory.current"))
            .ok()
            .and_then(|s| s.trim().parse().ok());
        if let Ok(stat) = std::fs::read_to_string(path.join("memory.stat")) {
            result.inactive_file = field(&stat, "inactive_file", None);
            result.reclaimable_slab = field(&stat, "slab_reclaimable", None);
        }
    }
    result
}

/// A shared service cgroup would count siblings and the daemon itself.
fn vm_group(text: &str, id: Uuid) -> Option<&Path> {
    let dir = Path::new(text.lines().find_map(|line| line.strip_prefix("0::/"))?);
    (dir.ends_with(format!("vm-{id}"))
        && dir
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_))))
    .then_some(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_do_not_turn_into_zero_or_match_other_counters() {
        let text = "Pss_Anon: 99 kB\nPss: 0 kB\nRss: 40 MB\ninactive_file 21\n";
        assert_eq!(field(text, "Pss:", Some("kB")), Some(0));
        assert_eq!(field(text, "Rss:", Some("kB")), None);
        assert_eq!(field(text, "inactive_file", None), Some(21));
        assert_eq!(field(text, "slab_reclaimable", None), None);
    }

    #[test]
    fn cgroup_must_belong_to_this_vm() {
        let id = Uuid::new_v4();
        let path = format!("system.slice/husker.service/vm-{id}");
        let group = format!("0::/{path}\n");
        assert_eq!(vm_group(&group, id), Some(Path::new(&path)));
        assert!(vm_group(&group, Uuid::new_v4()).is_none());
        assert!(vm_group("0::/system.slice/husker.service", id).is_none());
        assert!(vm_group(&format!("0::/../vm-{id}"), id).is_none());
    }
}

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use husker_api::BearerToken;
#[cfg(feature = "linux-net")]
use husker_net::DaemonNetwork as _;

use crate::config::Config;
use crate::vm_creation::profile_to_daemon;

pub(crate) fn validate_daemon_bind(
    listen: SocketAddr,
    allow_remote: bool,
    has_token: bool,
) -> Result<()> {
    if !listen.ip().is_loopback() && !allow_remote {
        anyhow::bail!(
            "refusing to bind daemon to non-loopback address {listen} without \
             --allow-remote"
        );
    }
    // A remotely reachable daemon must require authentication. Without this guard,
    // `husker daemon --listen 0.0.0.0:7777 --allow-remote` with no token would start
    // silently with every route (exec, shell, secret reveal, destroy) open to anyone
    // on the network.
    if !listen.ip().is_loopback() && !has_token {
        anyhow::bail!(
            "refusing to bind daemon to non-loopback address {listen} without an api_token: \
             a remotely reachable daemon must require authentication. Set `api_token` in the \
             config file, or the HUSKER_API_TOKEN env var, or pass --api-token."
        );
    }
    Ok(())
}

/// The bearer tokens a daemon enforces, parsed from the configuration once,
/// before the bind check and before anything is started. A setting that is
/// present but blank is a misconfiguration (an unset variable in a unit file, a
/// failed secret substitution) and is refused here rather than accepted as a
/// token nobody can present.
#[derive(Debug)]
pub(crate) struct DaemonAuth {
    pub(crate) api_token: Option<BearerToken>,
    pub(crate) metrics_token: Option<BearerToken>,
}

impl DaemonAuth {
    pub(crate) fn from_config(config: &Config) -> Result<Self> {
        Ok(Self {
            api_token: configured_token(
                config.api_token.as_deref(),
                "api_token",
                "HUSKER_API_TOKEN or --api-token",
            )?,
            metrics_token: configured_token(
                config.metrics_token.as_deref(),
                "metrics_token",
                "HUSKER_METRICS_TOKEN",
            )?,
        })
    }
}

fn configured_token(
    value: Option<&str>,
    setting: &str,
    overrides: &str,
) -> Result<Option<BearerToken>> {
    value
        .map(|token| {
            BearerToken::new(token).map_err(|e| {
                anyhow::anyhow!(
                    "{setting} is set but blank ({e}): unset it in the config file and {overrides} \
                     to run without this token, or set a long random value"
                )
            })
        })
        .transpose()
}

/// Restrict a daemon-owned directory to owner-only (0700). Best-effort: logs on
/// failure rather than aborting startup. The state and runtime dirs hold the
/// secrets key, the SQLite DB, and per-VM sockets, so they must not be left
/// group/world-readable by the process umask on a shared host.
#[cfg(unix)]
pub(crate) fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
        tracing::warn!(
            path = %path.display(),
            error = %e,
            "could not restrict directory permissions to 0700"
        );
    }
}

#[cfg(not(unix))]
pub(crate) fn restrict_dir_permissions(_path: &Path) {}

/// Parse a CIDR string (e.g. "172.20.0.0/24") into base address and prefix length.
///
/// Validates that:
/// - The string contains a `/` separator
/// - The base address is a valid IPv4 address
/// - The prefix length is between 1 and 30 (inclusive)
/// - The base address is network-aligned (host bits are zero)
#[cfg(feature = "linux-net")]
pub(crate) fn parse_cidr(cidr: &str) -> Result<(std::net::Ipv4Addr, u8)> {
    let (base_str, prefix_str) = cidr.split_once('/').context("invalid CIDR: missing '/'")?;
    let base: std::net::Ipv4Addr = base_str.parse().context("invalid CIDR base address")?;
    let prefix_len: u8 = prefix_str.parse().context("invalid CIDR prefix length")?;
    anyhow::ensure!(
        (1..=30).contains(&prefix_len),
        "prefix length must be 1..=30 (got {prefix_len})"
    );

    // Verify the base address has no host bits set (is a proper network address).
    let base_u32 = u32::from(base);
    let host_mask = (1u32 << (32 - prefix_len)) - 1;
    anyhow::ensure!(
        base_u32 & host_mask == 0,
        "base address {base} is not network-aligned for /{prefix_len} \
         (did you mean {}/{}?)",
        std::net::Ipv4Addr::from(base_u32 & !host_mask),
        prefix_len,
    );

    Ok((base, prefix_len))
}

/// Where husker installs the Firecracker it downloads.
#[cfg(all(target_os = "linux", feature = "linux-net"))]
fn installed_firecracker(config: &Config) -> std::path::PathBuf {
    config.data_dir.join("bin/firecracker")
}

/// The Firecracker binary the daemon runs: the configured path, a name found on
/// PATH, or else the copy husker installed in its data directory, which is not
/// on PATH in most setups.
#[cfg(all(target_os = "linux", feature = "linux-net"))]
pub(crate) fn resolve_firecracker(config: &Config) -> Option<std::path::PathBuf> {
    find_in_path(&config.firecracker_bin).or_else(|| {
        let installed = installed_firecracker(config);
        (is_bare_name(&config.firecracker_bin) && husker_vmm::is_executable_file(&installed))
            .then_some(installed)
    })
}

/// Whether a Firecracker binary is there that only another user may run or
/// see. The daemon often runs as root, so this process cannot tell whether such
/// a binary works for it.
#[cfg(all(target_os = "linux", feature = "linux-net"))]
fn another_user_may_run_firecracker(config: &Config) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let may_run = |path: &Path| match std::fs::metadata(path) {
        Ok(found) => found.is_file() && found.permissions().mode() & 0o111 != 0,
        Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
    };
    if !is_bare_name(&config.firecracker_bin) {
        return may_run(&config.firecracker_bin);
    }
    let on_path = std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| may_run(&dir.join(&config.firecracker_bin)))
    });
    on_path || may_run(&installed_firecracker(config))
}

/// Ensure Firecracker is available before a request is sent to a local daemon.
/// If the binary can't be found, auto-install when
/// `HUSKER_AUTO_INSTALL_FIRECRACKER=1` is set, prompt interactively on a TTY, or
/// bail with a hint otherwise.
#[cfg(all(target_os = "linux", feature = "linux-net"))]
pub(crate) async fn ensure_firecracker(config: &Config) -> anyhow::Result<()> {
    if resolve_firecracker(config).is_some() || another_user_may_run_firecracker(config) {
        return Ok(());
    }
    // The daemon runs a configured path as it is, so a download would not help.
    if !is_bare_name(&config.firecracker_bin) {
        anyhow::bail!(
            "firecracker_bin is set to {}, which is not an executable file",
            config.firecracker_bin.display()
        );
    }

    let env = std::env::var("HUSKER_AUTO_INSTALL_FIRECRACKER").ok();
    let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stderr());
    let url = husker::firecracker::firecracker_download_url();

    let should_install = match decide_auto_install(env.as_deref(), is_tty) {
        AutoInstallDecision::Yes => true,
        AutoInstallDecision::No => false,
        AutoInstallDecision::Prompt => prompt_firecracker_install(&url)?,
    };

    if !should_install {
        anyhow::bail!(
            "firecracker not found on PATH. Install it, or re-run with HUSKER_AUTO_INSTALL_FIRECRACKER=1 to download {url}"
        );
    }
    let installed = husker::firecracker::install(&config.data_dir).await?;
    eprintln!("Installed firecracker to {}", installed.display());
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "linux-net"))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum AutoInstallDecision {
    Yes,
    No,
    Prompt,
}

#[cfg(all(target_os = "linux", feature = "linux-net"))]
pub(crate) fn decide_auto_install(env: Option<&str>, is_tty: bool) -> AutoInstallDecision {
    match env {
        Some("1") => AutoInstallDecision::Yes,
        _ if is_tty => AutoInstallDecision::Prompt,
        _ => AutoInstallDecision::No,
    }
}

#[cfg(all(target_os = "linux", feature = "linux-net"))]
pub(crate) fn prompt_firecracker_install(url: &str) -> anyhow::Result<bool> {
    use std::io::Write;
    eprintln!("firecracker not found on PATH.");
    eprintln!("husker can download a pinned release from:");
    eprintln!("  {url}");
    eprint!("Install it now? [Y/n] ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let answer = answer.trim().to_lowercase();
    Ok(matches!(answer.as_str(), "" | "y" | "yes"))
}

#[cfg(all(test, target_os = "linux", feature = "linux-net"))]
mod auto_install_tests {
    use super::program_lookup_tests::write_script;
    use super::{
        AutoInstallDecision, decide_auto_install, ensure_firecracker, resolve_firecracker,
    };

    #[tokio::test]
    async fn a_data_directory_copy_counts_only_when_it_can_run() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("bin/firecracker");
        std::fs::create_dir(dir.path().join("bin")).unwrap();
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            // A name no PATH holds, so only the data directory can answer.
            firecracker_bin: "firecracker-husker-test-absent".into(),
            ..Default::default()
        };

        write_script(&installed, "644");
        assert_eq!(resolve_firecracker(&config), None);
        write_script(&installed, "755");
        assert_eq!(resolve_firecracker(&config), Some(installed));
        ensure_firecracker(&config).await.unwrap();
    }

    /// The daemon may run as a user who can start what this process cannot, so
    /// only a file nobody may run is reported before the request is sent.
    #[tokio::test]
    async fn a_binary_that_another_user_may_run_is_left_to_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let configured = dir.path().join("firecracker");
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            firecracker_bin: configured.clone(),
            ..Default::default()
        };

        // Execute permission for others only: its owner may not run it.
        write_script(&configured, "601");
        ensure_firecracker(&config).await.unwrap();
        write_script(&configured, "600");
        ensure_firecracker(&config).await.unwrap_err();
    }

    /// The daemon runs a configured path as it is, so neither the copy in the
    /// data directory nor a download makes up for one that cannot run.
    #[tokio::test]
    async fn a_configured_path_that_cannot_run_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("bin")).unwrap();
        write_script(&dir.path().join("bin/firecracker"), "755");
        let config = crate::config::Config {
            data_dir: dir.path().to_path_buf(),
            firecracker_bin: dir.path().join("absent"),
            ..Default::default()
        };
        let error = ensure_firecracker(&config).await.unwrap_err().to_string();
        assert!(error.contains("firecracker_bin is set to"), "{error}");
    }

    #[test]
    fn env_one_always_installs() {
        assert_eq!(
            decide_auto_install(Some("1"), true),
            AutoInstallDecision::Yes
        );
        assert_eq!(
            decide_auto_install(Some("1"), false),
            AutoInstallDecision::Yes
        );
    }

    #[test]
    fn no_env_on_tty_prompts() {
        assert_eq!(decide_auto_install(None, true), AutoInstallDecision::Prompt);
        assert_eq!(
            decide_auto_install(Some(""), true),
            AutoInstallDecision::Prompt
        );
        assert_eq!(
            decide_auto_install(Some("0"), true),
            AutoInstallDecision::Prompt
        );
    }

    #[test]
    fn no_env_without_tty_bails() {
        assert_eq!(decide_auto_install(None, false), AutoInstallDecision::No);
        assert_eq!(
            decide_auto_install(Some(""), false),
            AutoInstallDecision::No
        );
        assert_eq!(
            decide_auto_install(Some("0"), false),
            AutoInstallDecision::No
        );
    }
}

/// Resolve a program the way the daemon starts it: an absolute path stands on
/// its own, a bare name is looked up in PATH. Compiled where a daemon or a
/// config check resolves one: Linux with the networking stack, and macOS.
#[cfg(any(all(feature = "linux-net", target_os = "linux"), target_os = "macos"))]
pub(crate) fn find_in_path(name: &Path) -> Option<std::path::PathBuf> {
    if !is_bare_name(name) {
        return husker_vmm::is_executable_file(name).then(|| name.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if husker_vmm::is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Whether `name` is looked up on PATH. A name with a directory in it, such as
/// `./firecracker`, names one file.
#[cfg(any(all(feature = "linux-net", target_os = "linux"), target_os = "macos"))]
fn is_bare_name(name: &Path) -> bool {
    name.components().count() == 1 && !name.is_absolute()
}

#[cfg(all(
    test,
    any(all(feature = "linux-net", target_os = "linux"), target_os = "macos")
))]
mod program_lookup_tests {
    use super::{find_in_path, is_bare_name};
    use husker_vmm::is_executable_file;
    use std::path::Path;

    /// A child shell writes the script: a file this process held open for
    /// writing could be inherited by another test's child and then fail to
    /// start as "text file busy".
    pub(super) fn write_script(path: &Path, mode: &str) {
        let status = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\nexit 0\n' > \"$1\" && chmod \"$2\" \"$1\"",
                "sh",
            ])
            .arg(path)
            .arg(mode)
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// The system decides per user, so the expected answer is whether this
    /// user can start the file (root may run what an ordinary owner may not).
    #[test]
    fn a_file_counts_as_executable_when_this_user_can_start_it() {
        let dir = tempfile::tempdir().unwrap();
        for mode in ["755", "700", "645", "654", "644", "600"] {
            let path = dir.path().join(mode);
            write_script(&path, mode);
            let starts = std::process::Command::new(&path)
                .status()
                .is_ok_and(|status| status.success());
            assert_eq!(is_executable_file(&path), starts, "mode {mode}");
            if mode == "755" {
                assert!(starts, "the control script does not start");
            }
            if mode == "600" {
                assert!(!starts, "the control file starts");
            }
        }
        assert!(!is_executable_file(dir.path()), "a directory is no program");
    }

    #[test]
    fn only_a_name_without_a_directory_is_looked_up_on_the_path() {
        assert!(is_bare_name(Path::new("sh")));
        assert!(find_in_path(Path::new("sh")).is_some());
        for name in ["./sh", "bin/sh", "/bin/sh"] {
            assert!(!is_bare_name(Path::new(name)), "{name}");
        }
        assert_eq!(find_in_path(Path::new("./sh")), None);
    }
}

/// Acquire an exclusive, non-blocking advisory lock on `path` (the daemon lock
/// file, or a per-operation lock such as a macOS image install). The returned
/// `File` holds the lock until it is dropped or the process exits. An error of
/// kind `WouldBlock` means another process already holds it.
pub(crate) fn try_lock_exclusive(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    // SAFETY: file owns a valid fd for the duration of this call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

/// Whether the daemon may proceed under the storage-volume policy. When the
/// data dir is a dedicated mount (`storage_volume`), the loopback must be
/// mounted, proven by the sentinel file existing under the data dir.
pub(crate) fn storage_mount_satisfied(storage_volume: bool, sentinel_exists: bool) -> bool {
    !storage_volume || sentinel_exists
}

/// Remove `vms_dir` subdirectories that have no backing VM record. These are
/// orphaned rootfs clones left by a failed create or an interrupted destroy.
/// Pure filesystem logic (unit-tested); suspend snapshots live under
/// `data_dir/suspend/`, not `vms_dir`, so they are never touched.
pub(crate) fn remove_orphan_clone_dirs(
    vms_dir: &Path,
    known_names: &std::collections::HashSet<&str>,
) -> usize {
    let Ok(entries) = std::fs::read_dir(vms_dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !known_names.contains(name) && std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// The VM id a runtime-dir entry belongs to. Every backend names its runtime
/// files `<uuid>.<kind>` (`sock`, `vsock`, `qmp`, `pid`, `serial.log`,
/// `boot.log`, `userdata.log`, `OVMF_VARS.fd`) or `<uuid>-fs<n>.sock`, so the
/// id is the hyphenated UUID that opens the name, followed by a `.` or `-`.
/// Anything else in the directory is not a VM's and yields `None`.
pub(crate) fn runtime_file_vm_id(name: &str) -> Option<uuid::Uuid> {
    let (id, rest) = name.split_at_checked(36)?;
    if !rest.starts_with(['.', '-']) {
        return None;
    }
    uuid::Uuid::parse_str(id).ok()
}

/// Remove the files in `runtime_dir` that belong to a VM id with no record:
/// sockets, logs and firmware variables left behind when a destroy was
/// interrupted after the record was deleted, or by a daemon that crashed
/// mid-create. Files whose id is known, files not named after a VM at all, and
/// subdirectories are left alone. The runtime dir sits beside this daemon's
/// state database, so every VM-named file in it was written on behalf of a
/// record in that database.
pub(crate) fn remove_orphan_runtime_files(
    runtime_dir: &Path,
    known_ids: &std::collections::HashSet<uuid::Uuid>,
) -> usize {
    let Ok(entries) = std::fs::read_dir(runtime_dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        let Some(id) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(runtime_file_vm_id)
        else {
            continue;
        };
        if !known_ids.contains(&id) && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Keep interrupted creation addresses reserved before new work can allocate.
/// A lease address outside the selected subnet must be reconciled explicitly;
/// silently skipping it would discard durable ownership.
///
/// A VM record naming the same address does not prevent startup: the address
/// stays reserved either way, and lease recovery preserves the lease until that
/// VM is gone. Refusing to start would leave no daemon to destroy it with.
/// Two leases naming one address have no such resolution and are refused.
#[cfg(feature = "linux-net")]
fn reserve_creation_lease_addresses(
    state: &husker_state::StateStore,
    allocator: &husker_net::IpAllocator,
) -> Result<usize> {
    let leases = state
        .list_host_resource_leases()
        .context("reading creation lease IP ownership")?;
    let vm_addresses: std::collections::HashSet<std::net::Ipv4Addr> = state
        .list_vms()
        .context("reading VM IP ownership before lease reservation")?
        .into_iter()
        .filter_map(|vm| vm.guest_ip.and_then(|address| address.parse().ok()))
        .collect();
    let mut leased_addresses = std::collections::HashSet::new();
    let mut reserved = 0;
    for lease in leases {
        if let Some(address) = lease.guest_ip {
            let address = address
                .parse::<std::net::Ipv4Addr>()
                .context("creation lease has an invalid guest IP")?;
            if !leased_addresses.insert(address) {
                anyhow::bail!(
                    "creation lease address has another durable owner; reconciliation required"
                );
            }
            if vm_addresses.contains(&address) {
                tracing::warn!(vm = %lease.vm_name, lease = %lease.id, %address,
                    "interrupted creation shares its address with a VM record; destroy that VM to recover the lease");
            }
            allocator
                .reserve(address)
                .context("creation lease address cannot be reserved in the configured subnet")?;
            reserved += 1;
        }
    }
    Ok(reserved)
}

/// Reconcile host resources against DB state on startup: reclaim the TAP devices
/// and API/vsock sockets of VMs that are no longer running, remove orphaned
/// rootfs clone directories, and remove runtime files of VMs that no longer
/// have a record. Scoped to this daemon's own state and data dir, so a
/// co-located daemon's resources are never touched.
///
/// Runs after `mark_stale_vms_stopped`. A stopped record is not destruction
/// proof for factory jobs or interrupted creations; their ownership is preserved
/// for explicit recovery. Suspended VMs keep their TAP, IP, and rootfs for resume.
async fn reconcile_host_resources(
    state: &husker_state::StateStore,
    storage: &husker_storage::StorageConfig,
    runtime_dir: &Path,
    #[cfg(feature = "linux-net")] host_network: &dyn husker_net::HostNetwork,
) {
    let vms = match state.list_vms() {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "host reconcile: could not list VMs");
            return;
        }
    };
    let leases = match state.list_host_resource_leases() {
        Ok(leases) => leases,
        Err(error) => {
            tracing::warn!(%error, "host reconcile: preserving files because creation ownership cannot be read");
            return;
        }
    };
    let jobs = match state.recoverable_jobs() {
        Ok(jobs) => jobs,
        Err(error) => {
            tracing::warn!(%error, "host reconcile: preserving files because factory ownership cannot be read");
            return;
        }
    };
    let known_names: std::collections::HashSet<&str> = vms
        .iter()
        .map(|v| v.name.as_str())
        .chain(leases.iter().map(|lease| lease.vm_name.as_str()))
        .chain(jobs.iter().filter_map(|job| job.vm_name.as_deref()))
        .collect();
    let factory_generations: std::collections::HashSet<_> =
        jobs.iter().filter_map(|job| job.vm_id).collect();
    let known_ids: std::collections::HashSet<uuid::Uuid> = vms
        .iter()
        .map(|v| v.id)
        .chain(leases.iter().filter_map(|lease| lease.vm_id))
        .chain(factory_generations.iter().copied())
        .collect();

    #[cfg(feature = "linux-net")]
    let mut taps = 0usize;
    let mut socks = 0usize;
    for vm in &vms {
        // Generic stale-resource cleanup is not a factory destruction receipt.
        // Its exact-generation worker must confirm destruction first.
        if factory_generations.contains(&vm.id) {
            continue;
        }
        // Suspended VMs keep their TAP/sockets/rootfs for resume; leave them.
        if vm.state == husker_core::VmLifecycleState::Suspended {
            continue;
        }
        #[cfg(feature = "linux-net")]
        if let Some(tap) = vm.tap_device.as_deref()
            && host_network.delete_tap(tap).await.is_ok()
        {
            taps += 1;
        }
        for ext in ["sock", "vsock"] {
            let p = runtime_dir.join(format!("{}.{ext}", vm.id));
            if p.exists() && std::fs::remove_file(&p).is_ok() {
                socks += 1;
            }
        }
    }

    let dirs = remove_orphan_clone_dirs(&storage.vms_dir(), &known_names);
    let orphan_files = remove_orphan_runtime_files(runtime_dir, &known_ids);

    #[cfg(feature = "linux-net")]
    if taps + socks + dirs + orphan_files > 0 {
        tracing::info!(
            taps,
            socks,
            dirs,
            orphan_files,
            "reconciled leaked host resources from a prior run"
        );
    }
    #[cfg(not(feature = "linux-net"))]
    if socks + dirs + orphan_files > 0 {
        tracing::info!(
            socks,
            dirs,
            orphan_files,
            "reconciled leaked host resources from a prior run"
        );
    }
}

pub(crate) async fn start_daemon(
    mut config: Config,
    listen: SocketAddr,
    auth: DaemonAuth,
) -> Result<()> {
    tracing::info!("starting husker daemon");
    if let Some(shared) = &mut config.shared_host {
        if !cfg!(all(target_os = "linux", feature = "linux-net"))
            || !config.resource_limits
            || config.host_memory_reserve_mib.is_none()
            || config.max_vms.is_some()
            || !listen.ip().is_loopback()
            || auth.api_token.is_some()
        {
            anyhow::bail!(
                "shared_host requires Linux resource_limits, host_memory_reserve_mib and a loopback listener without api_token or max_vms"
            );
        }
        let limits = shared.lifetimes;
        if limits.default_secs == 0
            || limits.default_secs > limits.max_secs
            || limits.max_secs > limits.reserved_max_secs
        {
            anyhow::bail!("shared_host requires 0 < default_secs <= max_secs <= reserved_max_secs");
        }
        let raw = std::env::var("HUSKER_RESERVED_TOKEN")
            .context("shared_host requires HUSKER_RESERVED_TOKEN")?;
        if raw.len() < 32 || !raw.bytes().all(|b| b.is_ascii_graphic()) {
            anyhow::bail!(
                "HUSKER_RESERVED_TOKEN must contain at least 32 visible ASCII characters"
            );
        }
        let token = BearerToken::new(raw)?;
        if auth.metrics_token.as_ref() == Some(&token) {
            anyhow::bail!("shared_host requires a dedicated token distinct from the metrics token");
        }
        shared.token = Some(token);
    }
    if config.firecracker_free_page_reporting
        && !cfg!(all(target_os = "linux", feature = "linux-net"))
    {
        anyhow::bail!("firecracker_free_page_reporting requires Linux with linux-net");
    }
    if let Some(worker) = &config.apple_vz_worker {
        worker.validate()?;
        #[cfg(not(all(not(feature = "linux-net"), target_os = "macos")))]
        anyhow::bail!(
            "apple_vz_worker requires macOS with linux-net disabled; refusing backend fallback"
        );
    }
    if config.host_memory_reserve_mib.is_some()
        && (!cfg!(all(target_os = "linux", feature = "linux-net")) || !config.resource_limits)
    {
        anyhow::bail!("host_memory_reserve_mib requires Linux per-VM resource_limits");
    }
    if let Some(budget) = &config.factory_resource_budget {
        budget.validate().context("factory resource budget")?;
    } else if config.factory_jobs_enabled {
        anyhow::bail!("factory_jobs_enabled requires an explicit factory_resource_budget");
    }
    config
        .image_store
        .validate()
        .map_err(|error| anyhow::anyhow!("invalid [image_store] configuration: {error}"))?;

    // Resolve firecracker_bin before handing it to the VMM backend, and say so
    // when that release is known to break restored guests.
    #[cfg(all(target_os = "linux", feature = "linux-net"))]
    let config = {
        let mut config = config;
        if let Some(path) = resolve_firecracker(&config) {
            match husker_vmm::firecracker::installed_version(&path).await {
                Ok(version) => {
                    if let Some(warning) = husker_vmm::firecracker::restore_warning(version) {
                        tracing::warn!(path = %path.display(), "{warning}");
                    }
                }
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "could not read the Firecracker version");
                }
            }
            config.firecracker_bin = path;
        }
        config
    };

    let storage = husker_storage::StorageConfig {
        data_dir: config.data_dir.clone(),
        state_dir: config.effective_state_dir(),
    };

    // Pin and validate routing before creating state/runtime directories. This
    // only reads the reviewed executable; it launches no child or native VM.
    #[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
    let vz_worker_backend = config
        .apple_vz_worker
        .as_ref()
        .map(|worker| {
            let executable = husker_vmm::vz_worker_owner::WorkerExecutable::new(
                worker.executable.clone(),
                worker.validate()?,
            )?;
            let backend = husker_vmm::apple_vz_worker::AppleVzWorkerBackend::new(
                storage.runtime_dir(),
                executable.clone(),
                worker.lifetime_secs,
            )?;
            executable.verify_virtualization_entitlement()?;
            Ok::<_, anyhow::Error>(backend)
        })
        .transpose()
        .context("preparing apple_vz_worker backend")?;

    // Mount guard: when data_dir is a dedicated storage mount, refuse to start
    // (and create nothing under it) until the loopback is actually mounted.
    if !storage_mount_satisfied(config.storage_volume, storage.sentinel_path().exists()) {
        anyhow::bail!(
            "storage_volume is enabled but the storage loopback is not mounted \
             (sentinel {} missing). Mount it before starting husker \
             (systemctl start the .mount unit, or mount -o loop the image).",
            storage.sentinel_path().display()
        );
    }

    // Daemon lock: refuse to start a second daemon against the same state dir.
    std::fs::create_dir_all(storage.state_dir.clone()).context("creating state directory")?;
    restrict_dir_permissions(&storage.state_dir);
    let _daemon_lock = try_lock_exclusive(&storage.lock_path())
        .context("another husker daemon is already running (state dir is locked)")?;

    let runtime_dir = storage.runtime_dir();
    let db_path = storage.db_path();

    std::fs::create_dir_all(&runtime_dir).context("creating runtime directory")?;
    restrict_dir_permissions(&runtime_dir);
    std::fs::create_dir_all(storage.vms_dir()).context("creating vms directory")?;
    restrict_dir_permissions(&storage.vms_dir());

    let state = husker_state::StateStore::open(&db_path)
        .context("opening state database")?
        .with_vm_limit(config.max_vms);

    #[cfg(target_os = "linux")]
    {
        let reaped = husker_core::reap_orphaned_vmms(&state);
        if reaped > 0 {
            tracing::info!(reaped, "reaped orphaned VMM processes from a prior run");
        }
    }

    if let Ok(images) = state.list_images() {
        for image in images {
            if matches!(
                image.name.as_str(),
                "catalog" | "ensure" | "prune" | "import-oci"
            ) {
                tracing::warn!(
                    image = %image.name,
                    "catalog image uses a name reserved by the worker image API; rename it (import under a new name and delete the old entry) to reach it by name"
                );
            }
        }
    }
    let stale_count = state
        .mark_stale_vms_stopped()
        .context("reconciling stale VM state")?;
    if stale_count > 0 {
        tracing::info!(stale_count, "marked stale VMs as stopped");
    }

    #[cfg(feature = "linux-net")]
    let host_network = Arc::new(husker_net::SystemHostNetwork);

    // Reclaim host resources (TAP devices, sockets, orphaned rootfs clones) that a
    // prior daemon incarnation may have leaked on an unclean exit. Runs after the
    // stale-state pass, so nothing this daemon manages is running.
    reconcile_host_resources(
        &state,
        &storage,
        &runtime_dir,
        #[cfg(feature = "linux-net")]
        host_network.as_ref(),
    )
    .await;

    // macOS userspace port-forward proxies do not survive a daemon restart, so
    // every persisted forward is stale. Clear them so `list` reflects reality.
    #[cfg(not(feature = "linux-net"))]
    if let Err(e) = state.clear_all_port_forwards() {
        tracing::warn!(error = %e, "failed to clear stale port forwards on startup");
    }

    #[cfg(feature = "linux-net")]
    state
        .ensure_cid_base(config.cid_base)
        .context("applying cid_base")?;

    #[cfg(feature = "linux-net")]
    {
        let (base, prefix_len) = parse_cidr(&config.bridge_subnet)?;
        let ip_allocator = husker_net::IpAllocator::new(base, prefix_len);

        // Fail before creating host-network resources. The old hard exit lived
        // after bridge/NAT setup and made cleanup impossible on cgroup failure.
        #[cfg(target_os = "linux")]
        let cgroup = Arc::new(
            husker_vmm::cgroup::CgroupSupervisor::init(husker_vmm::cgroup::CgroupConfig {
                enabled: config.resource_limits,
                memory_overhead_mib: config.memory_overhead_mib,
                host_memory_reserve_mib: config.host_memory_reserve_mib,
                reserved_guest_mib: config.shared_host.as_ref().map(|s| s.reserved_guest_mib),
                cpu_limit: config.cpu_limit,
            })
            .context("initializing cgroup resource limits")?,
        );

        // The allocator is in-memory and starts empty on each restart. Rebuild
        // its state from persisted VMs so a new allocation cannot collide with an
        // IP still recorded for an existing VM, and so releasing such an IP on
        // destroy succeeds. IPs outside this subnet (e.g. bridged-mode VMs) are
        // rejected by reserve() and skipped.
        if let Ok(vms) = state.list_vms() {
            let mut reserved = 0usize;
            for vm in &vms {
                if let Some(ip) = vm
                    .guest_ip
                    .as_deref()
                    .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
                    && ip_allocator.reserve(ip).is_ok()
                {
                    reserved += 1;
                }
            }
            if reserved > 0 {
                tracing::info!(reserved, "seeded IP allocator from persisted VMs");
            }
        }

        let leased_addresses = reserve_creation_lease_addresses(&state, &ip_allocator)?;
        if leased_addresses > 0 {
            tracing::info!(
                leased_addresses,
                "seeded IP allocator from interrupted creations"
            );
        }

        // Clean up any stale bridge from a previous run
        let _ = host_network.delete_bridge(&config.bridge_name).await;

        // With our own bridge removed, any host route still overlapping the
        // configured subnet is a foreign conflict: reject it now with guidance
        // rather than silently hijacking host traffic once NAT rules go in.
        husker_net::check_subnet_conflict(
            base,
            prefix_len,
            &config.bridge_subnet,
            &config.bridge_name,
        )
        .await
        .context("checking bridge subnet for conflicts")?;

        // Resolve the NAT uplink ("auto" follows the IPv4 default route) and
        // surface anything that would silently leave guests without WAN.
        let uplink = husker_net::resolve_host_interface(&config.host_interface);
        for warning in &uplink.warnings {
            tracing::warn!("{warning}");
        }
        tracing::info!(
            iface = %uplink.effective,
            source = ?uplink.source,
            "guest NAT uplink"
        );

        // Build the isolation policy from config. Resolvers that parse as IPv4
        // become DNS carve-outs so guests keep name resolution under the deny.
        let isolation = config.guest_isolation.then(|| {
            let resolvers = config
                .dns_servers
                .iter()
                .filter_map(|s| s.parse::<std::net::Ipv4Addr>().ok())
                .collect();
            husker_net::IsolationPolicy { resolvers }
        });
        if isolation.is_some() {
            tracing::info!("guest isolation enabled: NAT guests denied LAN + host access");
        }
        let linux_network = LinuxHostNetworkConfig {
            bridge_name: config.bridge_name.clone(),
            gateway_ip: ip_allocator.gateway(),
            prefix_len,
            bridge_subnet: config.bridge_subnet.clone(),
            host_interface: uplink.effective.clone(),
            isolation,
        };

        // Once bridge setup begins, every return path flows through host-network
        // teardown. This includes nftables initialization and runtime failures.
        run_linux_network(host_network.as_ref(), &linux_network, async {
            let runtime_config = DaemonRuntimeConfig::from_config(&config, auth, listen);

            #[cfg(target_os = "linux")]
            let core = {
                let firecracker = husker_vmm::firecracker::FirecrackerBackend::new(
                    &config.firecracker_bin,
                    &runtime_dir,
                    Arc::clone(&cgroup),
                )
                .with_free_page_reporting(config.firecracker_free_page_reporting);
                // A bare name is left when startup found no Firecracker. A
                // client on this host then offers to install one.
                let firecracker = if is_bare_name(&config.firecracker_bin) {
                    firecracker.with_fallback_binary(installed_firecracker(&config))
                } else {
                    firecracker
                };
                let qemu =
                    husker_vmm::qemu::QemuKvmBackend::new(&config.qemu_bin, &runtime_dir, cgroup);
                let vmm = husker_vmm::LinuxDispatchBackend::new(firecracker, qemu, config.vmm);
                if husker::agent_embedded() {
                    tracing::info!("cloud-image support enabled (guest agent embedded)");
                } else {
                    tracing::info!(
                        "cloud-image support disabled (no embedded agent; run make build-agent)"
                    );
                }
                Arc::new(
                    husker_core::HuskerCore::new(
                        vmm,
                        state,
                        ip_allocator,
                        storage,
                        config.bridge_name.clone(),
                        config.dns_servers,
                        runtime_dir.clone(),
                    )
                    .with_host_network(host_network.clone())
                    .with_guest_source_binding(config.guest_isolation)
                    .with_embedded_agent(husker::EMBEDDED_AGENT)
                    .with_image_store_config(config.image_store.clone())
                    .with_storage_volume(config.storage_volume)
                    .with_resource_limits(config.resource_limits)
                    .with_vm_lifetimes(config.shared_host.as_ref().map(|s| s.lifetimes))
                    .with_factory_resource_budget(config.factory_resource_budget)
                    .with_host_interface(uplink.effective.clone())
                    .with_uefi_firmware(config.ovmf_code.clone(), config.ovmf_vars.clone())
                    .with_lan_bridge(config.lan_bridge.clone())
                    .with_default_images(
                        Some(config.default_kernel.clone()),
                        Some(config.default_rootfs.clone()),
                        config.default_initrd.clone(),
                    )
                    .with_default_resources(config.default_memory, config.default_cpus)
                    .with_profiles(
                        config
                            .profiles
                            .iter()
                            .map(|(k, v)| (k.clone(), profile_to_daemon(v)))
                            .collect(),
                    )
                    .with_idle_policy(config.idle_policy.clone().into()),
                )
            };
            #[cfg(not(target_os = "linux"))]
            let core = {
                // linux-net without target_os=linux (not a real deployment target):
                // no QEMU/vsock available, so Firecracker only.
                anyhow::ensure!(
                    config.vmm == husker_vmm::VmmKind::Firecracker,
                    "vmm = \"{}\" is only available on Linux; this build runs Firecracker only",
                    config.vmm
                );
                let vmm = husker_vmm::firecracker::FirecrackerBackend::new(
                    &config.firecracker_bin,
                    &runtime_dir,
                    std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
                );
                Arc::new(
                    husker_core::HuskerCore::new(
                        vmm,
                        state,
                        ip_allocator,
                        storage,
                        config.bridge_name.clone(),
                        config.dns_servers,
                        runtime_dir.clone(),
                    )
                    .with_host_network(host_network.clone())
                    .with_guest_source_binding(config.guest_isolation)
                    .with_image_store_config(config.image_store.clone())
                    .with_storage_volume(config.storage_volume)
                    .with_resource_limits(config.resource_limits)
                    .with_vm_lifetimes(config.shared_host.as_ref().map(|s| s.lifetimes))
                    .with_factory_resource_budget(config.factory_resource_budget)
                    .with_host_interface(uplink.effective.clone())
                    .with_default_images(
                        Some(config.default_kernel.clone()),
                        Some(config.default_rootfs.clone()),
                        config.default_initrd.clone(),
                    )
                    .with_default_resources(config.default_memory, config.default_cpus)
                    .with_profiles(
                        config
                            .profiles
                            .iter()
                            .map(|(k, v)| (k.clone(), profile_to_daemon(v)))
                            .collect(),
                    )
                    .with_idle_policy(config.idle_policy.clone().into()),
                )
            };
            run_daemon_runtime(core, runtime_config).await
        })
        .await
    }

    #[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
    {
        match vz_worker_backend {
            Some(vmm) => run_mac_daemon(config, listen, auth, state, storage, vmm).await,
            None => {
                let vmm = husker_vmm::apple_vz::AppleVzBackend::new(&runtime_dir);
                run_mac_daemon(config, listen, auth, state, storage, vmm).await
            }
        }
    }

    #[cfg(all(not(feature = "linux-net"), not(target_os = "macos")))]
    {
        let runtime_config = DaemonRuntimeConfig::from_config(&config, auth, listen);
        // No networking stack available (no `linux-net` feature, not macOS).
        // The API server can still run; VM operations will fail at create time
        // because no networking is configured. Primarily used by CI drills.
        let vmm = husker_vmm::firecracker::FirecrackerBackend::new(
            std::path::PathBuf::from("firecracker"),
            &runtime_dir,
            std::sync::Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
        );

        let core = Arc::new(
            husker_core::HuskerCore::new(vmm, state, storage, runtime_dir.clone())
                .with_embedded_agent(husker::EMBEDDED_AGENT)
                .with_image_store_config(config.image_store.clone())
                .with_storage_volume(config.storage_volume)
                .with_resource_limits(config.resource_limits)
                .with_vm_lifetimes(config.shared_host.as_ref().map(|s| s.lifetimes))
                .with_factory_resource_budget(config.factory_resource_budget)
                .with_default_images(
                    Some(config.default_kernel.clone()),
                    Some(config.default_rootfs.clone()),
                    config.default_initrd.clone(),
                )
                .with_default_resources(config.default_memory, config.default_cpus)
                .with_profiles(
                    config
                        .profiles
                        .iter()
                        .map(|(k, v)| (k.clone(), profile_to_daemon(v)))
                        .collect(),
                ),
        );

        run_daemon_runtime(core, runtime_config).await
    }
}

/// The macOS core with every configured setting applied, including the idle
/// policy that drives idle suspend and the TTL reaper.
#[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
fn build_mac_core<B: husker_vmm::VmmBackend + 'static>(
    config: &Config,
    vmm: B,
    state: husker_state::StateStore,
    storage: husker_storage::StorageConfig,
) -> Arc<husker_core::HuskerCore<B>> {
    let runtime_dir = storage.runtime_dir();
    Arc::new(
        husker_core::HuskerCore::new(vmm, state, storage, runtime_dir)
            .with_embedded_agent(husker::EMBEDDED_AGENT)
            .with_image_store_config(config.image_store.clone())
            .with_storage_volume(config.storage_volume)
            .with_resource_limits(config.resource_limits)
            .with_vm_lifetimes(config.shared_host.as_ref().map(|s| s.lifetimes))
            .with_factory_resource_budget(config.factory_resource_budget)
            .with_default_images(
                Some(config.default_kernel.clone()),
                Some(config.default_rootfs.clone()),
                config.default_initrd.clone(),
            )
            .with_default_resources(config.default_memory, config.default_cpus)
            .with_profiles(
                config
                    .profiles
                    .iter()
                    .map(|(k, v)| (k.clone(), profile_to_daemon(v)))
                    .collect(),
            )
            .with_idle_policy(config.idle_policy.clone().into()),
    )
}

#[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
async fn run_mac_daemon<B: husker_vmm::VmmBackend + 'static>(
    config: Config,
    listen: SocketAddr,
    auth: DaemonAuth,
    state: husker_state::StateStore,
    storage: husker_storage::StorageConfig,
    vmm: B,
) -> Result<()> {
    let runtime_config = DaemonRuntimeConfig::from_config(&config, auth, listen);
    let core = build_mac_core(&config, vmm, state, storage);
    run_daemon_runtime(core, runtime_config).await
}

/// Run an initial service reconcile for all services, then create the ordinal index.
/// Always run on daemon startup (independent of the periodic-loop setting).
async fn run_initial_service_reconcile<B: husker_vmm::VmmBackend + 'static>(
    core: &Arc<husker_core::HuskerCore<B>>,
) {
    // Preserve ambiguous disk aliases: an absent backend instance is not proof
    // that a prior fork has finished opening its snapshot's embedded disk path.
    let stranded_disks = core.inspect_stranded_fork_rootfs();
    if stranded_disks > 0 {
        tracing::warn!(
            stranded_disks,
            "fork source reconciliation pending; resume and source deletion remain blocked"
        );
    }
    match core.list_services() {
        Ok(services) => {
            for svc in &services {
                let outcome = core.reconcile_service(svc.id).await;
                log_reconcile_outcome("startup service reconcile", &svc.name, &outcome);
            }
        }
        Err(e) => tracing::warn!(error = %e, "failed to list services for startup reconcile"),
    }
    if let Err(e) = core.create_service_ordinal_index() {
        tracing::warn!(error = %e, "failed to create service ordinal index");
    }
}

/// Log one service's reconcile outcome under `phase`.
///
/// Every instance that could not be created or destroyed gets its own
/// warning carrying the instance name and the error, so an operator reading
/// the journal sees what failed and why. The count summary that follows is
/// emitted only when the reconcile changed or failed anything, so a quiet
/// tick stays silent.
fn log_reconcile_outcome(phase: &str, service: &str, outcome: &husker_core::ReconcileOutcome) {
    for (instance, error) in &outcome.failed {
        tracing::warn!(
            service,
            instance,
            error,
            "{phase}: instance reconcile failed"
        );
    }
    if !outcome.created.is_empty() || !outcome.destroyed.is_empty() || !outcome.failed.is_empty() {
        tracing::info!(
            service,
            created = outcome.created.len(),
            destroyed = outcome.destroyed.len(),
            failed = outcome.failed.len(),
            "{phase}"
        );
    }
}

/// Configuration for the lifecycle that begins after a platform adapter has
/// assembled its `HuskerCore`.
#[derive(Debug)]
struct DaemonRuntimeConfig {
    listen: SocketAddr,
    api_token: Option<BearerToken>,
    api_policy: husker_api::ApiPolicy,
    metrics_listen: Option<SocketAddr>,
    metrics_token: Option<BearerToken>,
    service_reconcile_enabled: bool,
    service_reconcile_interval: u64,
    /// Seconds a stopped VM keeps its host network resources before the
    /// reclaim loop releases them. Only a `linux-net` daemon owns host
    /// networking, so only that build carries the setting; the Linux-only
    /// recovery and workers in `run_daemon_runtime` are gated the same way.
    #[cfg(feature = "linux-net")]
    reclaim_grace_secs: u64,
}

impl DaemonRuntimeConfig {
    fn from_config(config: &Config, auth: DaemonAuth, listen: SocketAddr) -> Self {
        Self {
            listen,
            api_token: auth.api_token,
            api_policy: husker_api::ApiPolicy {
                reserved_slot: config
                    .shared_host
                    .as_ref()
                    .and_then(|s| s.token.clone().map(|t| (t, s.reserved_guest_mib.get()))),
                factory_jobs_enabled: config.factory_jobs_enabled,
                max_request_bytes: config.api_max_request_bytes,
                max_file_read_bytes: config.api_max_file_read_bytes,
                max_file_write_bytes: config.api_max_file_write_bytes,
                sensitive_rate_limit_per_minute: config.api_sensitive_rate_limit_per_minute,
                allowed_read_paths: config.allowed_read_paths.clone(),
                allowed_write_paths: config.allowed_write_paths.clone(),
                allowed_mount_host_paths: config.allowed_mount_host_paths.clone(),
                exec_timeout_secs: config.exec_timeout_secs,
                exec_timeout_max_secs: config.exec_timeout_max_secs,
                exec_allowlist: config.exec_allowlist.clone(),
                exec_denylist: config.exec_denylist.clone(),
                exec_env_allowlist: config.exec_env_allowlist.clone(),
                max_vms: config.max_vms,
            },
            metrics_listen: config.metrics_listen,
            metrics_token: auth.metrics_token,
            service_reconcile_enabled: config.service_reconcile_enabled,
            service_reconcile_interval: config.service_reconcile_interval_secs,
            #[cfg(feature = "linux-net")]
            reclaim_grace_secs: config.reclaim_grace_secs,
        }
    }
}

/// Own every task started by the daemon runtime. Mutating workers receive a
/// cooperative stop signal, so an in-flight reconciliation completes before VM
/// draining begins. Read-only endpoints may be aborted after those workers stop.
struct RuntimeWorkers {
    shutdown: tokio::sync::watch::Sender<bool>,
    cooperative: Vec<tokio::task::JoinHandle<()>>,
    abortable: Vec<tokio::task::JoinHandle<()>>,
}

impl RuntimeWorkers {
    const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

    fn new() -> Self {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        Self {
            shutdown,
            cooperative: Vec::new(),
            abortable: Vec::new(),
        }
    }

    fn shutdown_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    fn supervise(&mut self, worker: Option<tokio::task::JoinHandle<()>>) {
        if let Some(worker) = worker {
            self.cooperative.push(worker);
        }
    }

    fn supervise_abortable(&mut self, worker: Option<tokio::task::JoinHandle<()>>) {
        if let Some(worker) = worker {
            self.abortable.push(worker);
        }
    }

    async fn stop_with_grace(&mut self, grace: std::time::Duration) {
        tracing::info!(
            cooperative = self.cooperative.len(),
            abortable = self.abortable.len(),
            "stopping daemon background workers"
        );
        self.shutdown.send_replace(true);
        let deadline = tokio::time::Instant::now() + grace;
        for mut worker in self.cooperative.drain(..) {
            match tokio::time::timeout_at(deadline, &mut worker).await {
                Ok(result) => report_worker_exit(result, "background worker"),
                Err(_) => {
                    tracing::warn!("background worker did not stop within grace period; aborting");
                    worker.abort();
                    report_worker_exit(worker.await, "background worker");
                }
            }
        }
        for worker in &self.abortable {
            worker.abort();
        }
        for worker in self.abortable.drain(..) {
            report_worker_exit(worker.await, "background endpoint");
        }
        tracing::info!("daemon background workers stopped");
    }
}

impl Drop for RuntimeWorkers {
    fn drop(&mut self) {
        // A panic or future early-return must never detach daemon-owned work.
        for worker in self.cooperative.iter().chain(&self.abortable) {
            worker.abort();
        }
    }
}

fn report_worker_exit(result: std::result::Result<(), tokio::task::JoinError>, kind: &str) {
    if let Err(error) = result
        && !error.is_cancelled()
    {
        tracing::error!(%error, "{kind} failed while stopping daemon runtime");
    }
}

async fn wait_for_runtime_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Complete the daemon lifecycle in a fixed order and preserve the original
/// server outcome: stop workers, drain VMs, then return the serving result.
async fn finish_daemon_runtime<S, D>(workers: RuntimeWorkers, serve: S, drain: D) -> Result<()>
where
    S: std::future::Future<Output = Result<()>>,
    D: std::future::Future<Output = ()>,
{
    finish_daemon_runtime_with_grace(workers, serve, drain, RuntimeWorkers::SHUTDOWN_GRACE).await
}

async fn finish_daemon_runtime_with_grace<S, D>(
    mut workers: RuntimeWorkers,
    serve: S,
    drain: D,
    worker_grace: std::time::Duration,
) -> Result<()>
where
    S: std::future::Future<Output = Result<()>>,
    D: std::future::Future<Output = ()>,
{
    let serve_result = serve.await;
    workers.stop_with_grace(worker_grace).await;
    drain.await;
    serve_result
}

#[cfg(feature = "linux-net")]
struct LinuxHostNetworkConfig {
    bridge_name: String,
    gateway_ip: std::net::Ipv4Addr,
    prefix_len: u8,
    bridge_subnet: String,
    host_interface: String,
    isolation: Option<husker_net::IsolationPolicy>,
}

/// Own bridge and NAT setup around the daemon runtime so every post-create
/// return path tears both resources down.
#[cfg(feature = "linux-net")]
async fn run_linux_network<N, R>(
    network: &N,
    config: &LinuxHostNetworkConfig,
    runtime: R,
) -> Result<()>
where
    N: husker_net::DaemonNetwork + ?Sized,
    R: std::future::Future<Output = Result<()>>,
{
    network
        .create_bridge(&config.bridge_name, config.gateway_ip, config.prefix_len)
        .await
        .context("creating bridge")?;

    let runtime_result = async {
        network
            .init_nat(
                &config.bridge_name,
                &config.bridge_subnet,
                &config.host_interface,
                config.isolation.as_ref(),
            )
            .await
            .context("initializing nftables")?;
        runtime.await
    }
    .await;

    finish_linux_network(
        runtime_result,
        async {
            network
                .cleanup_nat(&config.bridge_name)
                .await
                .context("cleaning up daemon NAT rules")
        },
        async {
            network
                .delete_bridge(&config.bridge_name)
                .await
                .context("deleting daemon bridge")
        },
    )
    .await
}

#[cfg(feature = "linux-net")]
async fn finish_linux_network<N, B>(
    runtime_result: Result<()>,
    cleanup_nat: N,
    delete_bridge: B,
) -> Result<()>
where
    N: std::future::Future<Output = Result<()>>,
    B: std::future::Future<Output = Result<()>>,
{
    let nat_result = within_teardown_grace("cleaning up daemon NAT rules", cleanup_nat).await;
    let bridge_result = within_teardown_grace("deleting daemon bridge", delete_bridge).await;

    match runtime_result {
        Err(runtime_error) => {
            if let Err(error) = nat_result {
                tracing::warn!(%error, "secondary NAT cleanup failure");
            }
            if let Err(error) = bridge_result {
                tracing::warn!(%error, "secondary bridge cleanup failure");
            }
            Err(runtime_error)
        }
        Ok(()) => match (nat_result, bridge_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(secondary)) => {
                tracing::warn!(error = %secondary, "secondary bridge cleanup failure");
                Err(error)
            }
        },
    }
}

/// Bound one step of the host-network teardown, so that a stuck `nft` or `ip`
/// cannot hold the daemon's exit.
#[cfg(feature = "linux-net")]
async fn within_teardown_grace(
    step: &str,
    teardown: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    match tokio::time::timeout(NETWORK_TEARDOWN_GRACE, teardown).await {
        Ok(result) => result,
        Err(_) => anyhow::bail!(
            "{step} did not finish within {}s",
            NETWORK_TEARDOWN_GRACE.as_secs()
        ),
    }
}

/// Take back the host resources that an earlier daemon left with VMs it no
/// longer runs: those of interrupted creations, then those of stopped VMs that
/// its shutdown skipped or never reached. Interrupted suspends are settled in
/// between, because one without a usable checkpoint becomes a stopped VM.
///
/// Runs before service reconciliation, so a replacement instance never meets
/// the directory or TAP of an interrupted creation, and before port forwards
/// are restored, so none is restored for a stopped VM.
async fn recover_host_ownership<B: husker_vmm::VmmBackend>(
    core: &husker_core::HuskerCore<B>,
) -> Result<()> {
    let recovery = core
        .recover_host_resource_leases()
        .await
        .context("recovering interrupted VM host resources")?;
    if recovery.recovered > 0 {
        tracing::info!(
            recovered = recovery.recovered,
            "recovered interrupted VM creations"
        );
    }
    if recovery.failed > 0 {
        tracing::warn!(
            failed = recovery.failed,
            "interrupted VM creations still hold host resources; their leases are retried at the next start"
        );
    }
    // Recover any VM interrupted mid-suspend on the previous run, so a VM whose
    // memory was freed before its state write is finished to "suspended"
    // (resumable) instead of being lost. Runs on every platform branch.
    match core.reconcile_suspended_vms().await {
        Ok(n) if n > 0 => tracing::info!(reconciled = n, "recovered interrupted suspends"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "failed to reconcile interrupted suspends"),
    }
    #[cfg(feature = "linux-net")]
    reclaim_within_grace(core.reclaim_stopped_vms()).await;
    Ok(())
}

/// Run the shared post-core daemon lifecycle. Platform adapters retain backend
/// construction and host-network setup/teardown; this interface owns startup
/// reconciliation, workers, serving, cancellation, draining, and outcome order.
async fn run_daemon_runtime<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    config: DaemonRuntimeConfig,
) -> Result<()> {
    let interrupted = core
        .recover_factory_jobs_after_restart()
        .context("recovering factory job outcomes before ingress")?;
    if interrupted > 0 {
        tracing::warn!(
            interrupted,
            "factory jobs interrupted by restart; no execution resumed"
        );
    }
    recover_host_ownership(&core).await?;
    run_initial_service_reconcile(&core).await;

    // Only a daemon that owns host networking has suspended VM networks and
    // port-forward rules to recover.
    #[cfg(feature = "linux-net")]
    {
        let networks = core
            .restore_suspended_vm_networks()
            .await
            .context("restoring suspended VM networks")?;
        if networks.restored > 0 {
            tracing::info!(
                restored = networks.restored,
                recreated = networks.recreated,
                "restored suspended VM networks (egress policy and bridge attachment)"
            );
        }
        if networks.failed > 0 {
            tracing::warn!(
                failed = networks.failed,
                "suspended VMs whose network could not be restored will fail to resume until the host is repaired"
            );
        }
        let reconcile = core.reconcile_port_forwards_from_state().await;
        if reconcile.restored > 0 {
            tracing::info!(
                restored = reconcile.restored,
                "restored persisted port-forward nftables rules"
            );
        }
        if reconcile.skipped_suspended > 0 {
            tracing::info!(
                skipped = reconcile.skipped_suspended,
                "skipped DNAT restore for suspended VMs; re-installing resume listeners instead"
            );
        }
        core.reinstall_resume_listeners().await;
    }

    let mut workers = RuntimeWorkers::new();
    workers.supervise(spawn_service_reconcile_loop(
        Arc::clone(&core),
        config.service_reconcile_enabled,
        config.service_reconcile_interval,
        workers.shutdown_signal(),
    ));
    workers.supervise(Some(spawn_factory_cleanup_loop(
        Arc::clone(&core),
        workers.shutdown_signal(),
    )));
    workers.supervise(Some(spawn_expiration_loop(
        Arc::clone(&core),
        workers.shutdown_signal(),
    )));
    workers.supervise_abortable(spawn_metrics_endpoint(
        Arc::clone(&core),
        config.metrics_listen,
        config.metrics_token,
    ));

    #[cfg(feature = "linux-net")]
    {
        workers.supervise(spawn_reclaim_loop(
            Arc::clone(&core),
            config.reclaim_grace_secs,
            workers.shutdown_signal(),
        ));
    }

    workers.supervise(Some(spawn_idle_policy_loop(
        Arc::clone(&core),
        core.idle_policy().poll_interval_secs,
        workers.shutdown_signal(),
    )));

    let serve = async {
        husker_api::serve_with_auth(
            Arc::clone(&core),
            config.api_policy,
            config.listen,
            config.api_token,
        )
        .await
        .context("serving daemon API")
    };
    let drain = async {
        core.quiesce_shutdown_ingress();
        wait_for_operations_on_shutdown(&core).await;
        match core.shutdown_factory_jobs(FACTORY_SHUTDOWN_GRACE).await {
            Ok(report) => {
                tracing::info!(
                    joined = report.workers_joined,
                    pending = report.workers_pending,
                    cleanup_pending = report.cleanup_pending,
                    "factory shutdown ownership report"
                );
                if report.workers_pending > 0 {
                    tracing::warn!(
                        "factory allocation or cleanup remains unresolved at shutdown; durable ownership retained"
                    );
                }
            }
            Err(error) => {
                tracing::error!(%error, "factory shutdown outcome could not be persisted")
            }
        }
        drain_vms_on_shutdown(&core).await;
        #[cfg(feature = "linux-net")]
        reclaim_within_grace(core.reclaim_stopped_vms()).await;
    };
    finish_daemon_runtime(workers, serve, drain).await
}

/// Spawn the standalone metrics endpoint if configured. It is read-only and is
/// aborted after cooperative mutating workers have stopped. A bind failure is
/// logged, not fatal: the daemon must still serve its primary API.
fn spawn_metrics_endpoint<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    metrics_listen: Option<SocketAddr>,
    metrics_token: Option<BearerToken>,
) -> Option<tokio::task::JoinHandle<()>> {
    metrics_listen.map(|addr| {
        tokio::spawn(async move {
            if let Err(error) = husker_api::serve_metrics(core, addr, metrics_token).await {
                tracing::error!(%addr, %error, "metrics endpoint failed to serve");
            }
        })
    })
}

/// Spawn the periodic self-healing reconcile loop (only when enabled).
/// Spawn the crashed-VM reclaim sweep: periodically release leaked host
/// resources (TAP/nftables/IP) from VMs abandoned past `grace_secs`, keeping the
/// stopped record. Disabled when `grace_secs == 0`. Linux only.
#[cfg(feature = "linux-net")]
fn spawn_reclaim_loop<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    grace_secs: u64,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if grace_secs == 0 {
        return None;
    }
    // Sweep at roughly half the grace period, bounded to [30s, 300s], so a leak
    // is reclaimed reasonably soon after the grace expires without busy-looping.
    let interval = std::time::Duration::from_secs((grace_secs / 2).clamp(30, 300));
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                biased;
                () = wait_for_runtime_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => {
                    let n = core.reclaim_abandoned_vms(grace_secs).await;
                    if n > 0 {
                        tracing::info!(
                            reclaimed = n,
                            "reclaim sweep released abandoned VM resources"
                        );
                    }
                }
            }
        }
    }))
}

fn spawn_service_reconcile_loop<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    enabled: bool,
    interval_secs: u64,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !enabled {
        return None;
    }
    let interval = std::time::Duration::from_secs(interval_secs.max(1));
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                biased;
                () = wait_for_runtime_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => {
                    let services = match core.list_services() {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!(error = %e, "reconcile loop: list_services failed");
                            continue;
                        }
                    };
                    for svc in &services {
                        let outcome = core.reconcile_service(svc.id).await;
                        log_reconcile_outcome("reconcile loop", &svc.name, &outcome);
                    }
                    // Attempt to create the unique ordinal index after reconciling all
                    // services. It is idempotent (CREATE UNIQUE INDEX IF NOT EXISTS) and
                    // only fails while a duplicate ordinal still exists. Each tick's
                    // reconcile removes duplicates, so a later tick will succeed.
                    if let Err(e) = core.create_service_ordinal_index() {
                        tracing::warn!(error = %e, "reconcile loop: failed to create ordinal index");
                    }
                }
            }
        }
    }))
}

/// Spawn the periodic idle-policy evaluation loop: one `idle_policy_sweep` per
/// poll interval, suspending idle VMs and reaping expired suspends.
///
/// Runs on every platform: a VM only carries an idle policy when its backend
/// can suspend it. On Linux the tick also reads port-forward counters; on macOS
/// only control-plane activity counts, and a suspended VM wakes through the
/// control plane (no connect-triggered resume listener).
fn spawn_idle_policy_loop<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    poll_interval_secs: u64,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval = std::time::Duration::from_secs(poll_interval_secs.max(1));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                biased;
                () = wait_for_runtime_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => {
                    // The actions run as their own tasks: a slow save must not
                    // delay the next sweep or the other VMs' reaps.
                    drop(core.idle_policy_sweep().await);
                }
            }
        }
    })
}

/// Retry terminal factory ownership and expire only cleanup-confirmed evidence.
fn spawn_factory_cleanup_loop<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = wait_for_runtime_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => {
                    match core.factory_cleanup_tick().await {
                        Ok(report) if report.attempted > 0 || report.expired_evidence > 0 || report.outcomes_reconciled > 0 || report.outcome_publication_pending > 0 || report.allocation_aborts_confirmed > 0 || report.allocation_aborts_pending > 0 => {
                            tracing::info!(attempted = report.attempted, confirmed = report.confirmed,
                                pending = report.pending, expired_evidence = report.expired_evidence,
                                outcomes_reconciled = report.outcomes_reconciled,
                                outcome_publication_pending = report.outcome_publication_pending,
                                allocation_aborts_confirmed = report.allocation_aborts_confirmed,
                                allocation_aborts_pending = report.allocation_aborts_pending,
                                "factory cleanup reconciliation");
                        }
                        Ok(_) => (),
                        Err(error) => tracing::warn!(%error, "factory cleanup journal unavailable"),
                    }
                }
            }
        }
    })
}

/// Spawn the hard-lifetime reaper used by externally orchestrated ephemeral
/// VMs. This runs in every daemon mode: unlike suspend-based idle policy,
/// destroying an expired VM does not depend on Linux host networking.
fn spawn_expiration_loop<B: husker_vmm::VmmBackend + 'static>(
    core: Arc<husker_core::HuskerCore<B>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        // Run once immediately so overdue VMs from a daemon restart do not
        // wait for another full interval.
        loop {
            tokio::select! {
                biased;
                () = wait_for_runtime_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => core.expiration_tick().await,
            }
        }
    })
}

/// Outer bound on the whole shutdown drain. The core stops the live VMs
/// concurrently under a per-VM timeout, a VM that comes up late starts its own
/// within the grace for late starts, and the rest is state bookkeeping.
const DRAIN_DEADLINE: std::time::Duration = husker_core::DRAIN_STOP_TIMEOUT
    .saturating_add(husker_core::LATE_START_GRACE)
    .saturating_add(std::time::Duration::from_secs(5));

/// How long shutdown waits for saves and other operations already in flight.
/// Saves wait on the platform without a deadline, so this only bounds the
/// daemon's exit.
const OPERATION_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long shutdown waits for factory workers to hand over their jobs.
const FACTORY_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

/// How long shutdown gives each step of the host-network teardown: removing the
/// NAT rules, then the bridge.
#[cfg(any(test, feature = "linux-net"))]
const NETWORK_TEARDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long startup and shutdown each spend on the host networking of stopped
/// VMs.
#[cfg(any(test, feature = "linux-net"))]
const RECLAIM_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Report what `reclaim` released, giving up on it after [`RECLAIM_GRACE`]: a
/// host command that hangs must hold neither the start nor the exit.
#[cfg(feature = "linux-net")]
async fn reclaim_within_grace(reclaim: impl std::future::Future<Output = usize>) {
    match tokio::time::timeout(RECLAIM_GRACE, reclaim).await {
        Ok(0) => {}
        Ok(reclaimed) => {
            tracing::info!(reclaimed, "released the host resources of stopped VMs");
        }
        Err(_) => tracing::warn!(
            grace_secs = RECLAIM_GRACE.as_secs(),
            "releasing the host resources of stopped VMs did not finish; the next start reclaims the rest"
        ),
    }
}

/// Let operations in flight finish before the VMs are drained, so that no
/// guest appears behind the drain's back. New saves and new guests are already
/// refused. A save still running afterwards leaves its VM `suspending`, never
/// deleted: startup publishes it as suspended if its checkpoint was completed
/// and as stopped otherwise.
async fn wait_for_operations_on_shutdown<B: husker_vmm::VmmBackend>(
    core: &husker_core::HuskerCore<B>,
) {
    let (saves, operations) = tokio::join!(
        core.wait_for_suspends(OPERATION_SHUTDOWN_GRACE),
        core.wait_for_operations(OPERATION_SHUTDOWN_GRACE),
    );
    if saves > 0 {
        tracing::warn!(
            remaining = saves,
            grace_secs = OPERATION_SHUTDOWN_GRACE.as_secs(),
            "saves still running at shutdown; their VMs stay suspending until the next start"
        );
    }
    if operations > 0 {
        tracing::warn!(
            remaining = operations,
            grace_secs = OPERATION_SHUTDOWN_GRACE.as_secs(),
            "operations still running at shutdown; the next start reconciles what they leave"
        );
    }
}

/// Drain all running/paused VMs before the daemon exits.
async fn drain_vms_on_shutdown<B: husker_vmm::VmmBackend>(core: &husker_core::HuskerCore<B>) {
    tracing::info!("shutting down, draining VMs");
    match tokio::time::timeout(DRAIN_DEADLINE, core.drain_vms()).await {
        Ok(report) if report.unclean > 0 => {
            tracing::warn!(
                stopped = report.stopped,
                unclean = report.unclean,
                "drained VMs on shutdown; some stops failed or timed out"
            );
        }
        Ok(report) => {
            if report.stopped > 0 {
                tracing::info!(count = report.stopped, "drained VMs on shutdown");
            }
        }
        Err(_) => {
            tracing::warn!(
                deadline_secs = DRAIN_DEADLINE.as_secs(),
                "VM drain did not finish within the shutdown deadline"
            );
        }
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;

    #[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
    #[test]
    fn the_macos_core_applies_the_configured_idle_policy() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.idle_policy.poll_interval_secs = 7;
        config.idle_policy.default_idle_timeout_secs = 11;
        config.idle_policy.default_suspend_ttl_secs = 13;
        let storage = husker_storage::StorageConfig {
            data_dir: temp.path().to_path_buf(),
            state_dir: temp.path().to_path_buf(),
        };
        let vmm = husker_vmm::apple_vz::AppleVzBackend::new(storage.runtime_dir());
        let state = husker_state::StateStore::open_memory().unwrap();
        let core = build_mac_core(&config, vmm, state, storage);
        let policy = core.idle_policy();
        assert_eq!(policy.poll_interval_secs, 7);
        assert_eq!(policy.default_idle_timeout_secs, 11);
        assert_eq!(policy.default_suspend_ttl_secs, 13);
    }

    #[tokio::test]
    async fn worker_config_errors_prevent_startup_resource_creation_and_fallback() {
        let temp = tempfile::tempdir().unwrap();
        for sha256 in ["bad".into(), "ab".repeat(32)] {
            let data_dir = temp.path().join("must-not-be-created");
            let config = Config {
                data_dir: data_dir.clone(),
                apple_vz_worker: Some(crate::config::AppleVzWorkerConfig {
                    executable: temp.path().join("missing-worker"),
                    sha256,
                    protocol_version: 1,
                    lifetime_secs: 60,
                }),
                ..Config::default()
            };
            let error = start_daemon(
                config,
                "127.0.0.1:0".parse().unwrap(),
                DaemonAuth {
                    api_token: None,
                    metrics_token: None,
                },
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("apple_vz_worker"));
            assert!(!data_dir.exists());
        }
    }

    #[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
    #[tokio::test]
    async fn unsigned_worker_is_rejected_before_startup_creates_state() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir_in("/private/tmp").unwrap();
        let executable = temp.path().join("never-launched-fixture");
        let bytes = b"#!/bin/sh\nexit 0\n";
        std::fs::write(&executable, bytes).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let data_dir = temp.path().join("state");
        let config = Config {
            data_dir: data_dir.clone(),
            apple_vz_worker: Some(crate::config::AppleVzWorkerConfig {
                executable,
                sha256: hex::encode(Sha256::digest(bytes)),
                protocol_version: 1,
                lifetime_secs: 60,
            }),
            ..Config::default()
        };
        let error = start_daemon(
            config,
            "127.0.0.1:0".parse().unwrap(),
            DaemonAuth {
                api_token: None,
                metrics_token: None,
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("code signing"));
        assert!(!data_dir.exists());
    }

    #[cfg(all(not(feature = "linux-net"), target_os = "macos"))]
    #[tokio::test]
    async fn worker_socket_path_is_rejected_before_startup_creates_state() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("never-launched-fixture");
        let bytes = b"#!/bin/sh\nexit 0\n";
        std::fs::write(&executable, bytes).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let data_dir = temp.path().join("x".repeat(120));
        let config = Config {
            data_dir: data_dir.clone(),
            apple_vz_worker: Some(crate::config::AppleVzWorkerConfig {
                executable,
                sha256: hex::encode(Sha256::digest(bytes)),
                protocol_version: 1,
                lifetime_secs: 60,
            }),
            ..Config::default()
        };
        let error = start_daemon(
            config,
            "127.0.0.1:0".parse().unwrap(),
            DaemonAuth {
                api_token: None,
                metrics_token: None,
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("socket path"));
        assert!(!data_dir.exists());
    }

    #[tokio::test]
    async fn factory_budget_errors_prevent_startup_resource_creation() {
        let temp = tempfile::tempdir().unwrap();
        for invalid in [
            None,
            Some(husker_state::jobs::FactoryResourceBudget {
                max_jobs: 0,
                max_vcpus: 4,
                max_memory_mib: 4096,
                memory_overhead_mib: 128,
                max_root_disk_bytes: 8 * 1024 * 1024 * 1024,
                max_boot_storage_bytes: 20 * 1024 * 1024 * 1024,
                min_free_storage_bytes: 16 * 1024 * 1024,
            }),
        ] {
            let data_dir = temp.path().join("must-not-be-created");
            let config = Config {
                factory_jobs_enabled: true,
                factory_resource_budget: invalid,
                data_dir: data_dir.clone(),
                ..Config::default()
            };
            let error = start_daemon(
                config,
                "127.0.0.1:0".parse().unwrap(),
                DaemonAuth {
                    api_token: None,
                    metrics_token: None,
                },
            )
            .await
            .unwrap_err();
            assert!(
                error.to_string().contains("factory_resource_budget")
                    || error.to_string().contains("factory resource budget")
            );
            assert!(!data_dir.exists());
        }
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn startup_reserves_uncertain_creation_addresses_before_new_allocations() {
        let state = husker_state::StateStore::open_memory().unwrap();
        let lease = state
            .begin_host_resource_lease("uncertain-address")
            .unwrap();
        state
            .set_host_resource_lease_network(lease.id, Some("husker3"), Some("172.20.0.2"))
            .unwrap();
        state
            .enter_host_resource_lease_backend(lease.id, uuid::Uuid::new_v4())
            .unwrap();
        let allocator = husker_net::IpAllocator::new("172.20.0.0".parse().unwrap(), 24);
        assert_eq!(
            reserve_creation_lease_addresses(&state, &allocator).unwrap(),
            1
        );
        assert_eq!(
            allocator.allocate().unwrap(),
            "172.20.0.3".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(state.list_host_resource_leases().unwrap()[0].id, lease.id);
        assert!(state.release_host_resource_lease(lease.id).is_err());
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn startup_rejects_invalid_or_incompatible_creation_addresses_without_releasing_ownership() {
        for address in ["invalid", "10.1.2.3", "172.20.0.1"] {
            let state = husker_state::StateStore::open_memory().unwrap();
            let lease = state
                .begin_host_resource_lease("incompatible-address")
                .unwrap();
            state
                .set_host_resource_lease_network(lease.id, Some("husker3"), Some(address))
                .unwrap();
            let allocator = husker_net::IpAllocator::new("172.20.0.0".parse().unwrap(), 24);
            assert!(reserve_creation_lease_addresses(&state, &allocator).is_err());
            assert_eq!(state.list_host_resource_leases().unwrap()[0].id, lease.id);
            assert_ne!(state.allocate_cid().unwrap(), lease.vsock_cid);
        }
    }

    #[cfg(feature = "linux-net")]
    #[test]
    fn startup_rejects_overlapping_creation_address_owners() {
        let state = husker_state::StateStore::open_memory().unwrap();
        for name in ["first-address-owner", "second-address-owner"] {
            let lease = state.begin_host_resource_lease(name).unwrap();
            state
                .set_host_resource_lease_network(lease.id, None, Some("172.20.0.2"))
                .unwrap();
        }
        let allocator = husker_net::IpAllocator::new("172.20.0.0".parse().unwrap(), 24);
        let error = reserve_creation_lease_addresses(&state, &allocator).unwrap_err();
        assert!(error.to_string().contains("another durable owner"));
        assert_eq!(state.list_host_resource_leases().unwrap().len(), 2);
        assert_eq!(state.allocate_cid().unwrap(), 5);
    }

    /// A crash can leave a lease whose address a VM record also names. The
    /// daemon starts, and the address is not handed out a third time.
    #[cfg(feature = "linux-net")]
    #[test]
    fn startup_accepts_a_creation_address_a_vm_record_also_names() {
        let state = husker_state::StateStore::open_memory().unwrap();
        let now = jiff::Timestamp::now();
        let vm = husker_state::VmRecord {
            id: uuid::Uuid::new_v4(),
            name: "address-owner".into(),
            state: husker_state::VmLifecycleState::Stopped,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
            tap_device: None,
            host_ip: Some("172.20.0.1".into()),
            guest_ip: Some("172.20.0.2".into()),
            kernel_path: "/tmp/kernel".into(),
            rootfs_path: "/tmp/rootfs".into(),
            created_at: now,
            updated_at: now,
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: husker_state::BackendKind::Firecracker,
            boot_mode: husker_state::BootKind::DirectKernel,
            balloon: false,
            volume: None,
            network: husker_state::NetworkMode::Nat,
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: true,
            forked_from: None,
            egress_policy: None,
        };
        state.insert_vm(&vm).unwrap();
        let lease = state.begin_host_resource_lease("interrupted").unwrap();
        state
            .set_host_resource_lease_network(lease.id, None, Some("172.20.0.2"))
            .unwrap();

        let allocator = husker_net::IpAllocator::new("172.20.0.0".parse().unwrap(), 24);
        assert_eq!(
            reserve_creation_lease_addresses(&state, &allocator).unwrap(),
            1
        );
        let next: std::net::Ipv4Addr = "172.20.0.3".parse().unwrap();
        assert_eq!(allocator.allocate().unwrap(), next);
    }

    fn stopped_vm(id: uuid::Uuid, name: &str) -> husker_state::VmRecord {
        let now = jiff::Timestamp::now();
        husker_state::VmRecord {
            id,
            name: name.into(),
            state: husker_state::VmLifecycleState::Stopped,
            pid: None,
            vcpu_count: 1,
            mem_size_mib: 512,
            vsock_cid: 999,
            tap_device: None,
            host_ip: None,
            guest_ip: None,
            kernel_path: "kernel".into(),
            rootfs_path: "rootfs".into(),
            created_at: now,
            updated_at: now,
            userdata: None,
            userdata_status: None,
            userdata_env: None,
            service_id: None,
            service_ordinal: None,
            vmm: husker_core::BackendKind::AppleVz,
            boot_mode: husker_core::BootKind::DirectKernel,
            balloon: false,
            volume: None,
            network: husker_core::NetworkMode::Isolated,
            egress_policy: None,
            last_activity_at: now,
            suspended_at: None,
            idle_timeout_secs: None,
            suspend_ttl_secs: None,
            auto_resume: false,
            forked_from: None,
        }
    }

    #[tokio::test]
    async fn generic_startup_reconcile_preserves_leases_and_pending_factory_resources() {
        let temp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        let storage = husker_storage::StorageConfig {
            data_dir: temp.path().join("data"),
            state_dir: temp.path().join("state"),
        };
        let runtime = temp.path().join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let lease = state.begin_host_resource_lease("leased-creation").unwrap();
        let current = jiff::Timestamp::now();
        let deadline = current + jiff::SignedDuration::from_mins(5);
        let retention = current + jiff::SignedDuration::from_hours(24);
        let mut jobs = Vec::new();
        for key in ["no-vm-row", "has-vm-row"] {
            let job = state
                .accept_job(key, "{\"version\":1}", deadline, retention)
                .unwrap()
                .0;
            let claimed = state.claim_job_vm(job.id).unwrap();
            let name = claimed.vm_name.unwrap();
            let vm_id = uuid::Uuid::new_v4();
            state.bind_job_vm(job.id, vm_id, &name).unwrap();
            state
                .finish_job(
                    job.id,
                    husker_state::jobs::JobState::Unknown,
                    husker_state::jobs::CollectionState::Failed,
                    "{\"version\":1}",
                )
                .unwrap();
            jobs.push((job.id, name, vm_id));
        }
        let (_, name, vm_id) = &jobs[1];
        state.insert_vm(&stopped_vm(*vm_id, name)).unwrap();
        for name in [
            lease.vm_name.as_str(),
            jobs[0].1.as_str(),
            jobs[1].1.as_str(),
            "unowned-clone",
        ] {
            let directory = storage.vm_dir(name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("rootfs.ext4"), b"owned bytes").unwrap();
        }
        for extension in ["sock", "vsock"] {
            std::fs::write(
                runtime.join(format!("{vm_id}.{extension}")),
                b"owned runtime",
            )
            .unwrap();
        }
        reconcile_host_resources(
            &state,
            &storage,
            &runtime,
            #[cfg(feature = "linux-net")]
            &husker_net::SystemHostNetwork,
        )
        .await;
        for name in [
            lease.vm_name.as_str(),
            jobs[0].1.as_str(),
            jobs[1].1.as_str(),
        ] {
            assert_eq!(
                std::fs::read(storage.vm_dir(name).join("rootfs.ext4")).unwrap(),
                b"owned bytes"
            );
        }
        assert!(!storage.vm_dir("unowned-clone").exists());
        for extension in ["sock", "vsock"] {
            assert_eq!(
                std::fs::read(runtime.join(format!("{vm_id}.{extension}"))).unwrap(),
                b"owned runtime"
            );
        }
        assert_eq!(state.list_host_resource_leases().unwrap()[0].id, lease.id);
        for (job, _, _) in jobs {
            assert!(state.get_job(job).unwrap().cleanup_pending);
        }
    }

    #[cfg(feature = "linux-net")]
    #[derive(Default)]
    struct FailingNatNetwork {
        bridge_present: std::sync::atomic::AtomicBool,
        nat_cleanup_attempted: std::sync::atomic::AtomicBool,
    }

    #[cfg(feature = "linux-net")]
    impl husker_net::DaemonNetwork for FailingNatNetwork {
        fn create_bridge<'a>(
            &'a self,
            _name: &'a str,
            _gateway_ip: std::net::Ipv4Addr,
            _prefix_len: u8,
        ) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async move {
                self.bridge_present
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }

        fn delete_bridge<'a>(&'a self, _name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async move {
                self.bridge_present
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }

        fn init_nat<'a>(
            &'a self,
            _bridge_name: &'a str,
            _bridge_subnet: &'a str,
            _host_interface: &'a str,
            _isolation: Option<&'a husker_net::IsolationPolicy>,
        ) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async {
                Err(husker_net::NetError::CommandFailed {
                    cmd: "nft add table".into(),
                    message: "injected NAT setup failure".into(),
                })
            })
        }

        fn cleanup_nat<'a>(&'a self, _bridge_name: &'a str) -> husker_net::NetworkFuture<'a, ()> {
            Box::pin(async move {
                self.nat_cleanup_attempted
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }

    type Events = Arc<std::sync::Mutex<Vec<&'static str>>>;

    fn record(events: &Events, event: &'static str) {
        events.lock().expect("events lock poisoned").push(event);
    }

    /// A tracing writer that keeps everything logged in memory.
    #[derive(Clone, Default)]
    struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

    impl CapturedLog {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().expect("log lock poisoned").clone())
                .expect("log output is UTF-8")
        }
    }

    impl std::io::Write for CapturedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("log lock poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = CapturedLog;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Run `f` with a plain-text tracing subscriber and return what it logged.
    fn capture_log(f: impl FnOnce()) -> String {
        let log = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        log.contents()
    }

    #[test]
    fn reconcile_outcome_logs_each_failed_instance_with_its_error() {
        let outcome = husker_core::ReconcileOutcome {
            created: vec!["web-0".into()],
            destroyed: vec![],
            failed: vec![
                (
                    "web-1".into(),
                    "rootfs not found: /images/missing.ext4".into(),
                ),
                ("web-2".into(), "no free vsock CID".into()),
            ],
        };

        let log = capture_log(|| log_reconcile_outcome("reconcile loop", "web", &outcome));
        let lines: Vec<&str> = log.lines().collect();

        assert_eq!(lines.len(), 3, "{log}");
        let first = lines[0];
        assert!(first.contains("WARN"), "{first}");
        assert!(first.contains("instance reconcile failed"), "{first}");
        assert!(first.contains("service=\"web\""), "{first}");
        assert!(first.contains("instance=\"web-1\""), "{first}");
        assert!(
            first.contains("error=\"rootfs not found: /images/missing.ext4\""),
            "{first}"
        );
        let second = lines[1];
        assert!(second.contains("instance=\"web-2\""), "{second}");
        assert!(second.contains("error=\"no free vsock CID\""), "{second}");

        let summary = lines[2];
        assert!(summary.contains("INFO"), "{summary}");
        assert!(summary.contains("reconcile loop"), "{summary}");
        assert!(summary.contains("created=1"), "{summary}");
        assert!(summary.contains("destroyed=0"), "{summary}");
        assert!(summary.contains("failed=2"), "{summary}");
    }

    #[test]
    fn reconcile_outcome_without_changes_logs_nothing() {
        let outcome = husker_core::ReconcileOutcome {
            created: vec![],
            destroyed: vec![],
            failed: vec![],
        };
        let log = capture_log(|| log_reconcile_outcome("reconcile loop", "web", &outcome));
        assert!(log.is_empty(), "{log}");
    }

    #[tokio::test]
    async fn runtime_stops_workers_before_drain() {
        let events = Events::default();
        let mut workers = RuntimeWorkers::new();
        let mut shutdown = workers.shutdown_signal();
        let worker_events = Arc::clone(&events);
        workers.supervise(Some(tokio::spawn(async move {
            wait_for_runtime_shutdown(&mut shutdown).await;
            record(&worker_events, "worker stopping");
            tokio::task::yield_now().await;
            record(&worker_events, "worker stopped");
        })));

        let serve_events = Arc::clone(&events);
        let serve = async move {
            record(&serve_events, "server stopped");
            Ok(())
        };
        let drain_events = Arc::clone(&events);
        let drain = async move { record(&drain_events, "VMs drained") };

        finish_daemon_runtime(workers, serve, drain).await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            [
                "server stopped",
                "worker stopping",
                "worker stopped",
                "VMs drained"
            ]
        );
    }

    #[tokio::test]
    async fn runtime_drains_and_preserves_server_error() {
        let events = Events::default();
        let workers = RuntimeWorkers::new();
        let drain_events = Arc::clone(&events);

        let error = finish_daemon_runtime(
            workers,
            async { anyhow::bail!("primary server failure") },
            async move { record(&drain_events, "VMs drained") },
        )
        .await
        .unwrap_err();

        assert_eq!(error.to_string(), "primary server failure");
        assert_eq!(*events.lock().unwrap(), ["VMs drained"]);
    }

    struct RecordDrop {
        events: Events,
    }

    impl Drop for RecordDrop {
        fn drop(&mut self) {
            record(&self.events, "worker aborted");
        }
    }

    #[tokio::test]
    async fn stuck_worker_is_aborted_before_drain() {
        let events = Events::default();
        let mut workers = RuntimeWorkers::new();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let worker_events = Arc::clone(&events);
        workers.supervise(Some(tokio::spawn(async move {
            let _drop = RecordDrop {
                events: worker_events,
            };
            ready_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        })));
        ready_rx.await.unwrap();

        let drain_events = Arc::clone(&events);
        finish_daemon_runtime_with_grace(
            workers,
            async { Ok(()) },
            async move { record(&drain_events, "VMs drained") },
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();

        assert_eq!(*events.lock().unwrap(), ["worker aborted", "VMs drained"]);
    }

    /// The daemon stops in sequential phases: the API server's connection
    /// grace, the worker grace, the operations in flight, the factory jobs, the
    /// VM drain, the release of the guests' host networking, then the removal of
    /// the NAT rules and of the bridge. systemd must
    /// not SIGKILL the daemon before the last phase can finish, or the guests
    /// still draining are swept with it; the shipped unit's `TimeoutStopSec` has
    /// to cover the sum.
    #[test]
    fn shipped_unit_outlasts_the_sequential_stop_phases() {
        let unit_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contrib/husker.service");
        let unit = std::fs::read_to_string(unit_path).expect("read contrib/husker.service");
        let timeout_stop = unit
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="))
            .expect("contrib/husker.service sets TimeoutStopSec");
        let timeout_stop: u64 = timeout_stop
            .trim()
            .parse()
            .expect("TimeoutStopSec is a plain number of seconds");
        let timeout_stop = std::time::Duration::from_secs(timeout_stop);

        let phases = husker_api::GRACEFUL_SHUTDOWN_GRACE
            + RuntimeWorkers::SHUTDOWN_GRACE
            + OPERATION_SHUTDOWN_GRACE
            + FACTORY_SHUTDOWN_GRACE
            + DRAIN_DEADLINE
            + RECLAIM_GRACE
            + NETWORK_TEARDOWN_GRACE * 2;

        assert!(
            timeout_stop > phases,
            "TimeoutStopSec={}s does not outlast the daemon's sequential stop phases ({}s)",
            timeout_stop.as_secs(),
            phases.as_secs()
        );
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn linux_cleanup_attempts_both_steps_and_preserves_runtime_error() {
        let events = Events::default();
        let nat_events = Arc::clone(&events);
        let bridge_events = Arc::clone(&events);

        let error = finish_linux_network(
            Err(anyhow::anyhow!("runtime failed")),
            async move {
                record(&nat_events, "NAT cleaned");
                anyhow::bail!("NAT cleanup failed")
            },
            async move {
                record(&bridge_events, "bridge deleted");
                anyhow::bail!("bridge cleanup failed")
            },
        )
        .await
        .unwrap_err();

        assert_eq!(error.to_string(), "runtime failed");
        assert_eq!(*events.lock().unwrap(), ["NAT cleaned", "bridge deleted"]);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn linux_cleanup_error_is_returned_after_successful_runtime() {
        let error = finish_linux_network(
            Ok(()),
            async { anyhow::bail!("NAT cleanup failed") },
            async { Ok(()) },
        )
        .await
        .unwrap_err();

        assert_eq!(error.to_string(), "NAT cleanup failed");
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test(start_paused = true)]
    async fn a_stuck_nat_cleanup_does_not_hold_the_bridge_or_the_exit() {
        let events = Events::default();
        let bridge_events = Arc::clone(&events);
        let teardown = finish_linux_network(Ok(()), std::future::pending(), async move {
            record(&bridge_events, "bridge deleted");
            Ok(())
        });
        let error = tokio::time::timeout(NETWORK_TEARDOWN_GRACE * 3, teardown)
            .await
            .expect("the teardown waited for a stuck command")
            .unwrap_err();

        assert!(error.to_string().contains("did not finish"), "{error}");
        assert_eq!(*events.lock().unwrap(), ["bridge deleted"]);
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test(start_paused = true)]
    async fn a_stuck_reclaim_is_given_up() {
        tokio::time::timeout(
            RECLAIM_GRACE * 2,
            reclaim_within_grace(std::future::pending()),
        )
        .await
        .expect("the daemon waited for a stuck reclaim");
    }

    /// The shutdown skips a VM that is still busy; the next start takes back
    /// what it kept, whatever the periodic reclaim is configured to do.
    ///
    /// A suspend that was interrupted before its checkpoint was complete leaves
    /// a stopped VM too.
    ///
    /// This covers the records and the order of the steps; the core tests of
    /// `reclaim_stopped_vms` cover the release in the allocator.
    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn startup_takes_back_the_addresses_of_vms_that_no_longer_run() {
        let temp = tempfile::tempdir().unwrap();
        let state = husker_state::StateStore::open_memory().unwrap();
        for (name, vm_state, address) in [
            (
                "left-behind",
                husker_state::VmLifecycleState::Stopped,
                "172.20.0.2",
            ),
            (
                "half-suspended",
                husker_state::VmLifecycleState::Suspending,
                "172.20.0.3",
            ),
        ] {
            let mut vm = stopped_vm(uuid::Uuid::new_v4(), name);
            vm.state = vm_state;
            state.insert_vm(&vm).unwrap();
            state.update_vm_guest_ip(vm.id, address).unwrap();
        }
        let runtime = temp.path().join("run");
        let core = husker_core::HuskerCore::new(
            husker_vmm::firecracker::FirecrackerBackend::new(
                std::path::PathBuf::from("firecracker"),
                &runtime,
                Arc::new(husker_vmm::cgroup::CgroupSupervisor::disabled()),
            ),
            state,
            husker_net::IpAllocator::new(std::net::Ipv4Addr::new(172, 20, 0, 0), 24),
            husker_storage::StorageConfig {
                data_dir: temp.path().join("data"),
                state_dir: temp.path().join("state"),
            },
            "husker-test".into(),
            vec![],
            runtime,
        );

        recover_host_ownership(&core).await.unwrap();

        for name in ["left-behind", "half-suspended"] {
            let vm = core.get_vm(name).unwrap();
            assert_eq!(vm.state, "stopped", "{name}");
            assert!(vm.guest_ip.is_none(), "{name}");
        }
    }

    #[cfg(feature = "linux-net")]
    #[tokio::test]
    async fn nat_setup_failure_releases_the_created_bridge() {
        let network = FailingNatNetwork::default();
        let config = LinuxHostNetworkConfig {
            bridge_name: "husker-test".into(),
            gateway_ip: std::net::Ipv4Addr::new(172, 20, 0, 1),
            prefix_len: 24,
            bridge_subnet: "172.20.0.0/24".into(),
            host_interface: "eth0".into(),
            isolation: None,
        };
        let error = run_linux_network(&network, &config, async { Ok(()) })
            .await
            .unwrap_err();

        assert!(error.to_string().contains("initializing nftables"));
        assert!(
            !network
                .bridge_present
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        assert!(
            network
                .nat_cleanup_attempted
                .load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    /// A config file that sets no API key must hand the daemon the policy
    /// husker-api applies on its own, so the two cannot drift apart.
    #[test]
    fn an_unset_config_yields_the_api_policy_defaults() {
        let config: Config = toml::from_str("").unwrap();
        let auth = DaemonAuth {
            api_token: None,
            metrics_token: None,
        };
        let runtime =
            DaemonRuntimeConfig::from_config(&config, auth, "127.0.0.1:0".parse().unwrap());
        assert_eq!(runtime.api_policy, husker_api::ApiPolicy::default());
    }
}

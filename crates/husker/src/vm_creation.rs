//! VM acquisition planning shared by `husker run` and `husker job`.
//!
//! Parsing produces a [`VmCreationIntent`]. Planning resolves profiles, local
//! files, defaults, and source-specific conflicts into one executable
//! [`VmCreationPlan`]. Keeping those decisions here prevents the two commands
//! from quietly developing different VM creation semantics.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::cli::OutputFormat;
use crate::config::{Config, Profile, ProfileOrigin, merge_profiles};
use crate::daemon_client::{DaemonClient, ProfilesOutcome};

/// The VM options supplied by a command before profile resolution.
#[derive(Debug, Default)]
pub(crate) struct VmRequestArgs {
    pub rootfs: Option<PathBuf>,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub cpus: Option<u32>,
    pub memory: Option<u32>,
    pub vmm: Option<String>,
    pub cloud_image: Option<PathBuf>,
    pub macos_image: Option<String>,
    pub disk_size: Option<String>,
    pub ssh_key: Vec<PathBuf>,
    pub env: Vec<String>,
    pub balloon: bool,
    pub idle: bool,
    pub idle_timeout_secs: Option<u64>,
    pub suspend_ttl_secs: Option<u64>,
    pub auto_resume: Option<bool>,
    pub volume: Option<String>,
    pub mount: Vec<String>,
    pub network: Option<String>,
}

/// Everything needed to decide how a command obtains its VM.
#[derive(Debug)]
pub(crate) struct VmCreationIntent {
    pub name: String,
    pub pool: Option<String>,
    pub profile: Option<String>,
    pub args: VmRequestArgs,
    pub userdata: Option<PathBuf>,
    /// Command-specific flags that cannot be applied to a checked-out VM.
    pub extra_pool_conflicts: Vec<&'static str>,
}

/// A diagnostic produced while resolving an intent. Variants retain meaning;
/// rendering policy is kept out of the planning decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VmCreationDiagnostic {
    CloudImage(PathBuf),
    MacOsImage(String),
    DirectBoot {
        kernel: Option<PathBuf>,
        rootfs: Option<PathBuf>,
        initrd: Option<PathBuf>,
    },
}

impl VmCreationDiagnostic {
    pub(crate) fn report(&self, output: OutputFormat) {
        match self {
            Self::CloudImage(path) if output == OutputFormat::Text => {
                eprintln!("Using: cloud-image={}", path.display());
            }
            Self::MacOsImage(image) if output == OutputFormat::Text => {
                eprintln!("Using: macos-image={image}");
            }
            Self::DirectBoot {
                kernel,
                rootfs,
                initrd,
            } if output == OutputFormat::Text => {
                let display = |path: &Option<PathBuf>| {
                    path.as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "(daemon default)".to_string())
                };
                eprintln!(
                    "Using: kernel={} rootfs={} initrd={}",
                    display(kernel),
                    display(rootfs),
                    display(initrd)
                );
            }
            Self::CloudImage(_) | Self::MacOsImage(_) | Self::DirectBoot { .. } => {}
        }
    }
}

/// The single acquisition request produced by planning.
#[derive(Debug)]
enum PlannedRequest {
    Create(Box<husker_core::CreateVmRequest>),
    PoolCheckout {
        pool: String,
        request: husker_api::CheckoutPoolRequest,
    },
}

/// A validated, fully resolved VM acquisition awaiting local prerequisites.
#[derive(Debug)]
pub(crate) struct VmCreationPlan {
    request: PlannedRequest,
    diagnostics: Vec<VmCreationDiagnostic>,
    local_firecracker_preflight: bool,
}

impl VmCreationPlan {
    pub(crate) fn report_diagnostics(&self, output: OutputFormat) {
        for diagnostic in &self.diagnostics {
            diagnostic.report(output);
        }
    }

    /// Perform local prerequisites and consume the unresolved plan. The
    /// resulting type is the only one that exposes daemon execution, making it
    /// impossible for a caller to accidentally skip preparation.
    pub(crate) async fn prepare(self, config: &Config) -> Result<PreparedVmCreationPlan> {
        #[cfg(all(target_os = "linux", feature = "linux-net"))]
        if self.local_firecracker_preflight {
            crate::daemon::ensure_firecracker(config).await?;
        }

        #[cfg(not(all(target_os = "linux", feature = "linux-net")))]
        let _ = (config, self.local_firecracker_preflight);

        Ok(PreparedVmCreationPlan {
            request: self.request,
        })
    }
}

/// A creation plan whose local prerequisites have succeeded.
#[derive(Debug)]
pub(crate) struct PreparedVmCreationPlan {
    request: PlannedRequest,
}

impl PreparedVmCreationPlan {
    pub(crate) async fn execute(&self, daemon: &DaemonClient) -> Result<reqwest::Response> {
        match &self.request {
            PlannedRequest::Create(body) => daemon.send(daemon.post("/v1/vms").json(body)).await,
            PlannedRequest::PoolCheckout { pool, request } => {
                daemon
                    .send(
                        daemon
                            .post(format!("/v1/pools/{pool}/checkout"))
                            .json(request),
                    )
                    .await
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn create_for_test(body: serde_json::Value) -> Self {
        let request = serde_json::from_value(body).expect("test VM request must match the API");
        Self {
            request: PlannedRequest::Create(Box::new(request)),
        }
    }
}

/// Resolve one CLI intent. Pool checkout deliberately skips profile and file
/// I/O because those inputs are invalid for a pool and should fail as a single,
/// deterministic conflict report.
pub(crate) async fn plan_vm_creation(
    daemon: &DaemonClient,
    config: &Config,
    intent: VmCreationIntent,
    local_target: bool,
) -> Result<VmCreationPlan> {
    if let Some(pool) = intent.pool {
        let conflicts = pool_conflicting_flags(
            &intent.args,
            intent.profile.is_some(),
            intent.userdata.is_some(),
            &intent.extra_pool_conflicts,
        );
        anyhow::ensure!(
            conflicts.is_empty(),
            "--pool cannot be combined with {} (pool '{pool}' defines the VM); pass only \
             --name and command-specific execution flags",
            conflicts.join(", ")
        );
        return Ok(VmCreationPlan {
            request: PlannedRequest::PoolCheckout {
                pool,
                request: husker_api::CheckoutPoolRequest {
                    vm_name: Some(intent.name),
                },
            },
            diagnostics: Vec::new(),
            local_firecracker_preflight: false,
        });
    }

    // Only fetch daemon profiles when `--profile` was explicitly requested;
    // `build_vm_request` ignores the profile map otherwise, saving an HTTP
    // round-trip on every `run` and `job` without `--profile`.
    let daemon_profiles = if intent.profile.is_some() {
        fetch_daemon_profiles(daemon).await?.unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };
    let (profiles, origins) = merge_profiles(daemon_profiles, &config.profiles);
    let mut built = build_vm_request(
        &intent.name,
        intent.args,
        intent.profile.as_deref(),
        &profiles,
        &origins,
        config,
    )?;

    if let Some(userdata_path) = intent.userdata {
        let script = std::fs::read_to_string(&userdata_path)
            .with_context(|| format!("reading userdata script {}", userdata_path.display()))?;
        built.body.userdata = Some(script);
    }

    let local_firecracker_preflight =
        local_target && needs_firecracker_preflight(&built.body, config);
    Ok(VmCreationPlan {
        request: PlannedRequest::Create(Box::new(built.body)),
        diagnostics: built.diagnostics,
        local_firecracker_preflight,
    })
}

fn pool_conflicting_flags(
    args: &VmRequestArgs,
    profile: bool,
    userdata: bool,
    extra: &[&'static str],
) -> Vec<&'static str> {
    let mut conflicts = Vec::new();
    for (set, name) in [
        (args.rootfs.is_some(), "--rootfs"),
        (args.kernel.is_some(), "--kernel"),
        (args.initrd.is_some(), "--initrd"),
        (args.cpus.is_some(), "--cpus"),
        (args.memory.is_some(), "--memory"),
        (args.vmm.is_some(), "--vmm"),
        (args.cloud_image.is_some(), "--cloud-image"),
        (args.macos_image.is_some(), "--macos"),
        (args.disk_size.is_some(), "--disk-size"),
        (args.volume.is_some(), "--volume"),
        (!args.mount.is_empty(), "--mount"),
        (args.network.is_some(), "--net"),
        (profile, "--profile"),
        (args.balloon, "--balloon"),
        (!args.ssh_key.is_empty(), "--ssh-key"),
        (!args.env.is_empty(), "--env/--env-file"),
        (userdata, "--userdata"),
        (args.idle, "--idle"),
        (args.idle_timeout_secs.is_some(), "--idle-timeout"),
        (args.suspend_ttl_secs.is_some(), "--suspend-ttl"),
        (args.auto_resume == Some(false), "--no-auto-resume"),
    ] {
        if set {
            conflicts.push(name);
        }
    }
    for flag in extra {
        if !conflicts.contains(flag) {
            conflicts.push(flag);
        }
    }
    conflicts
}

#[derive(Debug)]
pub(crate) struct BuiltVmRequest {
    pub body: husker_core::CreateVmRequest,
    pub diagnostics: Vec<VmCreationDiagnostic>,
}

/// Resolve profiles and local inputs into the daemon's create body without
/// printing or exiting. Exposed within the crate for focused compatibility
/// tests; production callers should use [`plan_vm_creation`].
pub(crate) fn build_vm_request(
    name: &str,
    mut args: VmRequestArgs,
    profile: Option<&str>,
    profiles: &HashMap<String, Profile>,
    origins: &HashMap<String, ProfileOrigin>,
    config: &Config,
) -> Result<BuiltVmRequest> {
    let cli_had_rootfs = args.rootfs.is_some();

    if let Some(profile_name) = profile {
        let Some(profile_value) = profiles.get(profile_name) else {
            let mut names: Vec<&str> = profiles.keys().map(String::as_str).collect();
            names.sort_unstable();
            let available = if names.is_empty() {
                "none defined".to_string()
            } else {
                names.join(", ")
            };
            anyhow::bail!("unknown profile '{profile_name}' (available: {available})");
        };
        apply_profile(&mut args, profile_value);
        if args.macos_image.is_some() {
            // The command line cannot combine these with --macos, so here
            // they came from the profile; they describe a Linux guest and
            // do not apply to a macOS image.
            args.cloud_image = None;
            args.rootfs = None;
            args.kernel = None;
            args.initrd = None;
            args.disk_size = None;
            args.ssh_key.clear();
            args.volume = None;
            args.mount.clear();
            args.vmm = None;
        }
    }

    anyhow::ensure!(
        args.ssh_key.is_empty() || args.cloud_image.is_some(),
        "--ssh-key requires --cloud-image"
    );

    let env_pairs: Vec<(String, String)> = args
        .env
        .iter()
        .filter_map(|value| {
            value
                .split_once('=')
                .map(|(key, value)| (key.to_string(), value.to_string()))
        })
        .collect();
    let mut diagnostics = Vec::new();

    let effective_disk_size_input = args.disk_size.clone().or_else(|| {
        args.cloud_image
            .is_some()
            .then(|| config.default_disk_size.clone())
            .flatten()
    });
    let effective_disk_size = if let Some(ref size) = effective_disk_size_input {
        let source = if args.disk_size.is_some() {
            "--disk-size"
        } else {
            "config default_disk_size"
        };
        let bytes =
            husker::parse_disk_size(size).map_err(|error| anyhow::anyhow!("{source}: {error}"))?;
        Some(bytes)
    } else {
        None
    };

    let mut body = husker_core::CreateVmRequest {
        name: name.to_string(),
        vcpu_count: args.cpus,
        mem_size_mib: args.memory,
        env: env_pairs,
        vmm: args.vmm,
        disk_size: effective_disk_size,
        balloon: args.balloon,
        volume: args.volume,
        network: args.network,
        mounts: args.mount,
        idle: args.idle.then_some(true),
        idle_timeout_secs: args.idle_timeout_secs,
        suspend_ttl_secs: args.suspend_ttl_secs,
        auto_resume: args.auto_resume,
        ..husker_core::CreateVmRequest::default()
    };

    if let Some(image) = args.macos_image {
        // The daemon resolves a path, so send it absolute; a bare name never
        // contains `/` and is sent as is.
        let image = if image.contains('/') {
            std::path::absolute(&image)
                .with_context(|| format!("resolving macOS image path {image}"))?
                .to_string_lossy()
                .into_owned()
        } else {
            image
        };
        diagnostics.push(VmCreationDiagnostic::MacOsImage(image.clone()));
        body.macos_image = Some(image);
    } else if let Some(cloud_image) = args.cloud_image {
        body.cloud_image = Some(cloud_image.to_string_lossy().into_owned());
        if !args.ssh_key.is_empty() {
            let mut keys = Vec::new();
            for path in &args.ssh_key {
                let content = std::fs::read_to_string(path)
                    .with_context(|| format!("reading SSH public key {}", path.display()))?;
                let parsed = husker::parse_ssh_public_keys(&content)
                    .map_err(|error| anyhow::anyhow!("--ssh-key {}: {error}", path.display()))?;
                keys.extend(parsed);
            }
            body.ssh_authorized_keys = keys;
        }
        diagnostics.push(VmCreationDiagnostic::CloudImage(cloud_image));
    } else {
        let profile_rootfs_from_daemon = !cli_had_rootfs
            && profile
                .map(|name| origins.get(name) == Some(&ProfileOrigin::Daemon))
                .unwrap_or(false);
        let rootfs = args.rootfs.map(|path| {
            if profile_rootfs_from_daemon {
                path
            } else {
                husker::resolve_rootfs_arg(path, &config.data_dir)
            }
        });
        let kernel = args.kernel;
        let initrd = args.initrd;

        // A boot image the request leaves out is the daemon's to supply from
        // its own host, so whether the default exists is the daemon's verdict,
        // carried back in its error; the client's filesystem says nothing
        // about it, not even for a daemon on the same machine.
        diagnostics.push(VmCreationDiagnostic::DirectBoot {
            kernel: kernel.clone(),
            rootfs: rootfs.clone(),
            initrd: initrd.clone(),
        });
        if let Some(path) = rootfs {
            body.rootfs_path = Some(path);
        }
        if let Some(path) = kernel {
            body.kernel_path = Some(path);
        }
        if let Some(path) = initrd {
            body.initrd_path = Some(path);
        }
    }

    Ok(BuiltVmRequest { body, diagnostics })
}

/// Fill unset fields from a profile. Explicit command-line values win; list
/// fields use the profile only when the command line supplied none.
pub(crate) fn apply_profile(args: &mut VmRequestArgs, profile: &Profile) {
    args.cloud_image = args
        .cloud_image
        .take()
        .or_else(|| profile.cloud_image.clone());
    args.rootfs = args.rootfs.take().or_else(|| profile.rootfs.clone());
    args.kernel = args.kernel.take().or_else(|| profile.kernel.clone());
    args.initrd = args.initrd.take().or_else(|| profile.initrd.clone());
    args.cpus = args.cpus.or(profile.cpus);
    args.memory = args.memory.or(profile.memory);
    args.disk_size = args.disk_size.take().or_else(|| profile.disk_size.clone());
    args.vmm = args.vmm.take().or_else(|| profile.vmm.clone());
    if args.ssh_key.is_empty() {
        args.ssh_key = profile
            .ssh_keys
            .iter()
            .map(|key| crate::expand_tilde(key))
            .collect();
    }
    if args.env.is_empty() {
        args.env = profile.env.clone();
    }
    if !args.balloon {
        args.balloon = profile.balloon.unwrap_or(false);
    }
    args.idle_timeout_secs = args.idle_timeout_secs.or(profile.idle_timeout_secs);
    args.suspend_ttl_secs = args.suspend_ttl_secs.or(profile.suspend_ttl_secs);
    args.auto_resume = args.auto_resume.or(profile.auto_resume);
    args.volume = args.volume.take().or_else(|| profile.volume.clone());
    if args.mount.is_empty() {
        args.mount = profile.mounts.clone();
    }
    args.network = args.network.take().or_else(|| profile.network.clone());
}

pub(crate) fn profile_to_daemon(profile: &Profile) -> husker_core::DaemonProfile {
    husker_core::DaemonProfile {
        cloud_image: profile.cloud_image.as_deref().map(path_string),
        rootfs: profile.rootfs.as_deref().map(path_string),
        kernel: profile.kernel.as_deref().map(path_string),
        initrd: profile.initrd.as_deref().map(path_string),
        cpus: profile.cpus,
        memory: profile.memory,
        disk_size: profile.disk_size.clone(),
        vmm: profile.vmm.clone(),
        env: profile.env.clone(),
        balloon: profile.balloon,
        idle_timeout_secs: profile.idle_timeout_secs,
        suspend_ttl_secs: profile.suspend_ttl_secs,
        auto_resume: profile.auto_resume,
        volume: profile.volume.clone(),
        mounts: profile.mounts.clone(),
        network: profile.network.clone(),
    }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

pub(crate) fn daemon_to_profile(profile: husker_core::DaemonProfile) -> Profile {
    Profile {
        cloud_image: profile.cloud_image.map(PathBuf::from),
        rootfs: profile.rootfs.map(PathBuf::from),
        kernel: profile.kernel.map(PathBuf::from),
        initrd: profile.initrd.map(PathBuf::from),
        cpus: profile.cpus,
        memory: profile.memory,
        disk_size: profile.disk_size,
        ssh_keys: Vec::new(),
        vmm: profile.vmm,
        env: profile.env,
        balloon: profile.balloon,
        idle_timeout_secs: profile.idle_timeout_secs,
        suspend_ttl_secs: profile.suspend_ttl_secs,
        auto_resume: profile.auto_resume,
        volume: profile.volume,
        mounts: profile.mounts,
        network: profile.network,
    }
}

/// Fetch daemon profiles, falling back only when the daemon/endpoint is absent.
/// Authentication and server failures are actionable and remain errors.
pub(crate) async fn fetch_daemon_profiles(
    daemon: &DaemonClient,
) -> Result<Option<HashMap<String, Profile>>> {
    let profiles = match daemon.profiles().await? {
        ProfilesOutcome::Available(response) => response.profiles,
        ProfilesOutcome::Unavailable => return Ok(None),
    };
    Ok(Some(
        profiles
            .into_iter()
            .map(|(name, profile)| (name, daemon_to_profile(profile)))
            .collect(),
    ))
}

/// A request bound for Firecracker is checked against the local binary before
/// it is sent. A request naming another backend, or one the daemon will reject
/// as unknown, skips the check so the daemon's own error is the one the user
/// sees.
#[cfg(all(target_os = "linux", feature = "linux-net"))]
fn needs_firecracker_preflight(body: &husker_core::CreateVmRequest, config: &Config) -> bool {
    let firecracker_bound = match body.vmm.as_deref() {
        None => config.vmm == husker_vmm::VmmKind::Firecracker,
        Some(vmm) => matches!(
            vmm.parse::<husker_vmm::VmmKind>(),
            Ok(husker_vmm::VmmKind::Firecracker)
        ),
    };
    // Host mounts never reach Firecracker: the daemon picks QEMU for them, or
    // rejects a request that asks for both.
    body.cloud_image.is_none()
        && body.macos_image.is_none()
        && body.mounts.is_empty()
        && firecracker_bound
}

#[cfg(not(all(target_os = "linux", feature = "linux-net")))]
fn needs_firecracker_preflight(_body: &husker_core::CreateVmRequest, _config: &Config) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_os = "linux", feature = "linux-net"))]
    #[test]
    fn firecracker_preflight_only_for_firecracker_bound_requests() {
        let mut config = Config::default();
        let mut request = husker_core::CreateVmRequest {
            name: "vm".into(),
            ..Default::default()
        };
        assert!(needs_firecracker_preflight(&request, &config));

        config.vmm = husker_vmm::VmmKind::Qemu;
        assert!(
            !needs_firecracker_preflight(&request, &config),
            "the configured backend serves a request that names none"
        );
        config.vmm = husker_vmm::VmmKind::Firecracker;
        request.mounts = vec!["/host:/guest".into()];
        assert!(
            !needs_firecracker_preflight(&request, &config),
            "the daemon gives a VM with host mounts to QEMU"
        );

        request.vmm = Some("firecracker".into());
        assert!(
            !needs_firecracker_preflight(&request, &config),
            "the daemon rejects host mounts on Firecracker with its own error"
        );
        request.mounts.clear();
        assert!(needs_firecracker_preflight(&request, &config));

        request.vmm = Some("qemu".into());
        assert!(!needs_firecracker_preflight(&request, &config));

        request.vmm = Some("kvm".into());
        assert!(
            !needs_firecracker_preflight(&request, &config),
            "an alias the daemon accepts routes the same way as its canonical name"
        );

        request.vmm = Some("xen".into());
        assert!(
            !needs_firecracker_preflight(&request, &config),
            "an unknown backend is the daemon's error to report, not a missing Firecracker"
        );

        request.vmm = None;
        request.cloud_image = Some("/img.qcow2".into());
        assert!(!needs_firecracker_preflight(&request, &config));

        // The daemon rejects a macOS guest on Linux with its own error,
        // which a missing Firecracker must not mask.
        request.cloud_image = None;
        request.macos_image = Some("sonoma".into());
        assert!(!needs_firecracker_preflight(&request, &config));
    }

    #[test]
    fn pool_conflicts_report_every_creation_input_in_stable_order() {
        let args = VmRequestArgs {
            rootfs: Some("rootfs".into()),
            memory: Some(512),
            mount: vec!["/host:/guest".into()],
            env: vec!["A=b".into()],
            ..VmRequestArgs::default()
        };
        assert_eq!(
            pool_conflicting_flags(&args, true, true, &["--dns", "--add-host"]),
            vec![
                "--rootfs",
                "--memory",
                "--mount",
                "--profile",
                "--env/--env-file",
                "--userdata",
                "--dns",
                "--add-host"
            ]
        );
    }

    /// The daemon fills a boot image the request leaves out and reports a
    /// missing default itself, so the client's own default paths, present or
    /// not, add nothing to the request or its diagnostics.
    #[test]
    fn missing_client_side_defaults_leave_the_boot_images_to_the_daemon() {
        let config = Config {
            default_kernel: "/definitely/missing/kernel".into(),
            default_rootfs: "/definitely/missing/rootfs".into(),
            ..Config::default()
        };
        let built = build_vm_request(
            "vm",
            VmRequestArgs::default(),
            None,
            &HashMap::new(),
            &HashMap::new(),
            &config,
        )
        .unwrap();
        assert_eq!(
            built.diagnostics,
            vec![VmCreationDiagnostic::DirectBoot {
                kernel: None,
                rootfs: None,
                initrd: None
            }]
        );
        assert_eq!(built.body.kernel_path, None);
        assert_eq!(built.body.rootfs_path, None);
    }

    #[test]
    fn a_profile_does_not_carry_linux_guest_settings_into_a_macos_vm() {
        let profile = Profile {
            cloud_image: Some("/img.qcow2".into()),
            rootfs: Some("/rootfs.ext4".into()),
            kernel: Some("/vmlinux".into()),
            initrd: Some("/initrd".into()),
            cpus: Some(6),
            memory: Some(12288),
            disk_size: Some("20G".into()),
            ssh_keys: vec!["/missing/key.pub".into()],
            vmm: Some("qemu".into()),
            volume: Some("data".into()),
            mounts: vec!["/host:/guest".into()],
            ..Profile::default()
        };
        let profiles = HashMap::from([("dev".to_string(), profile)]);
        let config = Config {
            default_disk_size: Some("30G".into()),
            ..Config::default()
        };
        let built = build_vm_request(
            "mac1",
            VmRequestArgs {
                macos_image: Some("sequoia".into()),
                ..VmRequestArgs::default()
            },
            Some("dev"),
            &profiles,
            &HashMap::new(),
            &config,
        )
        .unwrap();
        let body = built.body;
        assert_eq!(body.macos_image.as_deref(), Some("sequoia"));
        assert_eq!((body.vcpu_count, body.mem_size_mib), (Some(6), Some(12288)));
        assert_eq!(body.disk_size, None);
        assert_eq!(body.cloud_image, None);
        assert_eq!(body.rootfs_path, None);
        assert_eq!(body.kernel_path, None);
        assert_eq!(body.initrd_path, None);
        assert!(body.ssh_authorized_keys.is_empty());
        assert_eq!(body.volume, None);
        assert!(body.mounts.is_empty());
        assert_eq!(body.vmm, None);
    }

    #[test]
    fn unknown_profile_is_a_recoverable_planning_error() {
        let error = build_vm_request(
            "vm",
            VmRequestArgs::default(),
            Some("missing"),
            &HashMap::new(),
            &HashMap::new(),
            &Config::default(),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown profile 'missing' (available: none defined)"
        );
    }

    #[tokio::test]
    async fn pool_intent_plans_checkout_without_contacting_daemon() {
        let daemon = DaemonClient::new("http://127.0.0.1:1", None);
        let plan = plan_vm_creation(
            &daemon,
            &Config::default(),
            VmCreationIntent {
                name: "job-x".into(),
                pool: Some("warm".into()),
                profile: None,
                args: VmRequestArgs::default(),
                userdata: None,
                extra_pool_conflicts: Vec::new(),
            },
            true,
        )
        .await
        .unwrap();

        let PlannedRequest::PoolCheckout { pool, request } = plan.request else {
            panic!("pool intent must produce a checkout request")
        };
        assert_eq!(pool, "warm");
        assert_eq!(request.vm_name.as_deref(), Some("job-x"));
    }

    #[tokio::test]
    async fn pool_conflicts_fail_before_contacting_daemon() {
        let daemon = DaemonClient::new("http://127.0.0.1:1", None);
        let error = plan_vm_creation(
            &daemon,
            &Config::default(),
            VmCreationIntent {
                name: "job-x".into(),
                pool: Some("warm".into()),
                profile: None,
                args: VmRequestArgs {
                    mount: vec!["/host:/guest".into()],
                    ..VmRequestArgs::default()
                },
                userdata: None,
                extra_pool_conflicts: Vec::new(),
            },
            true,
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("--mount"));
        assert!(error.to_string().contains("pool 'warm'"));
    }
}

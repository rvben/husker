use anyhow::Result;
use tracing::info;

fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();

    info!("husker-agent starting");

    // The factory image performs its strict offline mount setup in /sbin/init.
    // Reuse only PID-1 child supervision: OCI networking, shares and volume
    // discovery must never run on this path.
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.iter().any(|arg| arg == "--factory-supervisor") {
        anyhow::ensure!(
            arguments.len() == 1,
            "factory supervisor accepts no extra arguments"
        );
        #[cfg(target_os = "linux")]
        return husker_agent::supervisor::run_factory();
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("factory supervisor requires a Linux guest PID 1; refusing host execution");
    }

    // Guest init/supervisor mode: when booted as PID 1 with the husker.init=1
    // marker (set by import-oci images), the agent becomes a minimal init - it
    // performs mounts/network/device setup and then supervises itself as a
    // restartable child, never returning. As PID 1 of a VM without the marker
    // that nothing set up (the kernel ran it directly, or no /dev/null), it
    // ends the guest (see `StartupRole::UnpreparedInit`). Otherwise (started by
    // an init system or an init wrapper, the supervisor's own child, or PID 1
    // outside a husker VM) it serves requests.
    #[cfg(target_os = "linux")]
    {
        let is_pid1 = std::process::id() == 1;
        // As PID 1 nothing is mounted yet, so /proc/cmdline is unreadable until we
        // mount /proc. Do it first (idempotent with the supervisor's own mounts)
        // so supervisor mode can actually be detected.
        if is_pid1 {
            husker_agent::supervisor::mount_proc();
        }
        // Evidence that cannot be read stays absent (an empty cmdline, an
        // unknown namespace or executable), and absent evidence never ends the
        // guest (see `startup_role`).
        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let pid_namespace = std::fs::read_link("/proc/self/ns/pid").ok();
        let own_executable = std::fs::canonicalize("/proc/self/exe").ok();
        let kernel_log = if is_pid1 {
            husker_agent::supervisor::read_kernel_log().unwrap_or_default()
        } else {
            String::new()
        };
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let kernel_init = husker_agent::kernel_log_init(&kernel_log)
            .filter(|init| husker_agent::root_is_device(&mountinfo, init.root_device))
            .and_then(|init| std::fs::canonicalize(init.path).ok());
        let evidence = husker_agent::StartupEvidence {
            is_pid1,
            kernel_cmdline: &cmdline,
            pid_namespace_link: pid_namespace.as_deref().and_then(std::path::Path::to_str),
            kernel_ran_agent: kernel_init.is_some() && kernel_init == own_executable,
            dev_null_missing: std::fs::metadata("/dev/null")
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            unix_socket: std::env::var("HUSKER_AGENT_SOCKET").is_ok(),
        };
        match husker_agent::startup_role(&evidence) {
            husker_agent::StartupRole::Supervisor => husker_agent::supervisor::run(&cmdline),
            husker_agent::StartupRole::UnpreparedInit => {
                tracing::error!("{}", husker_agent::unprepared_init_message());
                husker_agent::supervisor::end_guest_now(&cmdline);
            }
            husker_agent::StartupRole::Server => {}
        }
    }

    husker_agent::serve::run_agent()
}

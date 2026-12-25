//! Runs the script `husker setup storage` generates, without root.
//!
//! The commands that need root, a loop device or a service manager are replaced
//! by stubs on `PATH`, and `fallocate` fails, so the script stops at the
//! loopback step. Everything before that step is real: the daemon lock, the
//! config edit made through the husker binary, and the state move.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const DB: &[u8] = b"state database";

struct Host {
    root: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        Self::with_prefix("husker")
    }

    /// A host whose every path contains `prefix`.
    fn with_prefix(prefix: &str) -> Self {
        let host = Host {
            root: tempfile::Builder::new().prefix(prefix).tempdir().unwrap(),
        };
        std::fs::create_dir_all(host.data_dir()).unwrap();
        std::fs::create_dir_all(host.path("home")).unwrap();
        std::fs::create_dir_all(host.path("bin")).unwrap();
        std::fs::write(host.data_dir().join("husker.db"), DB).unwrap();
        // A file where the reflink probe expects a directory: the probe fails
        // and setup plans a migration whatever filesystem this runs on.
        std::fs::write(host.data_dir().join("images"), b"").unwrap();
        for (name, body) in [
            ("id", "echo 0"),
            ("flock", "exit 0"),
            ("mountpoint", "exit 1"),
            ("systemctl", "exit 1"),
            ("curl", "exit 7"),
            ("mkfs.xfs", "exit 1"),
            ("rsync", "exit 1"),
            ("fallocate", "echo 'stub: stop here' >&2; exit 1"),
        ] {
            let path = host.path("bin").join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        host
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn data_dir(&self) -> PathBuf {
        self.path("data")
    }

    /// A config naming this host's data dir, followed by `rest`.
    fn write_config(&self, rest: &str) -> PathBuf {
        let config = self.path("config.toml");
        let data_dir = self.data_dir();
        std::fs::write(&config, format!("data_dir = {data_dir:?}\n{rest}")).unwrap();
        config
    }

    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut path = self.path("bin").into_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        let mut command = Command::new(program);
        command.env("PATH", path).env("HOME", self.path("home"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("HUSKER_") {
                command.env_remove(name);
            }
        }
        command
    }

    fn generate(&self, config: &Path, extra: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_husker"))
            .arg("--config")
            .arg(config)
            .args(["setup", "storage", "--out"])
            .arg(self.path("out"))
            .args(extra)
            .output()
            .unwrap()
    }

    fn script(&self) -> PathBuf {
        self.path("out").join("husker-setup-storage.sh")
    }

    /// Run the generated script. `None` when this machine has no bash that can
    /// run it: the script needs 4.1 and macOS ships 3.2.
    fn run_script(&self) -> Option<Output> {
        self.run_script_with_env(&[])
    }

    fn run_script_with_env(&self, env: &[(&str, &str)]) -> Option<Output> {
        let supported = Command::new("bash")
            .args(["-c", "exec {fd}>/dev/null"])
            .output()
            .is_ok_and(|probe| probe.status.success());
        if !supported {
            if cfg!(target_os = "linux") {
                panic!("the migration script needs bash 4.1 or newer");
            }
            eprintln!("skipping: bash on PATH is older than 4.1");
            return None;
        }
        Some(
            self.command("bash")
                .envs(env.iter().copied())
                .arg(self.script())
                .output()
                .unwrap(),
        )
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse(config: &Path) -> toml::Table {
    let text = std::fs::read_to_string(config).unwrap();
    text.parse()
        .unwrap_or_else(|e| panic!("config is no longer valid TOML: {e}\n{text}"))
}

#[test]
fn the_script_records_both_keys_in_the_named_config_and_moves_the_state() {
    let host = Host::new();
    // The last top-level key has no newline after it to append to.
    let config = host.write_config("dns_servers = [\"192.0.2.1\"]");
    // A discoverable config that --config must take precedence over.
    let home_config = host.path("home/.config/husker/config.toml");
    std::fs::create_dir_all(home_config.parent().unwrap()).unwrap();
    std::fs::write(&home_config, "# untouched\n").unwrap();
    let before = parse(&config);

    let generated = host.generate(&config, &[]);
    assert!(generated.status.success(), "{}", stderr(&generated));
    let Some(ran) = host.run_script() else { return };
    assert!(
        stderr(&ran).contains("stub: stop here"),
        "the script must reach the loopback step: {}",
        stderr(&ran)
    );

    let state_dir = host.path("data-state");
    let mut expected = before;
    expected.insert("state_dir".into(), state_dir.to_str().unwrap().into());
    expected.insert("storage_volume".into(), true.into());
    assert_eq!(parse(&config), expected);
    assert_eq!(
        std::fs::read_to_string(&home_config).unwrap(),
        "# untouched\n"
    );
    assert_eq!(std::fs::read(state_dir.join("husker.db")).unwrap(), DB);
    assert!(!host.data_dir().join("husker.db").exists());
}

#[test]
fn the_script_moves_nothing_when_the_config_gained_another_state_dir() {
    let host = Host::new();
    let config = host.write_config("");
    let generated = host.generate(&config, &[]);
    assert!(generated.status.success(), "{}", stderr(&generated));
    host.write_config("state_dir = \"/elsewhere\"\n");
    let before = std::fs::read(&config).unwrap();

    let Some(ran) = host.run_script() else { return };
    assert!(!ran.status.success());
    assert!(stderr(&ran).contains("/elsewhere"), "{}", stderr(&ran));
    assert!(
        !stderr(&ran).contains("stub: stop here"),
        "the script went on after the refusal: {}",
        stderr(&ran)
    );
    assert_eq!(std::fs::read(&config).unwrap(), before);
    assert_eq!(
        std::fs::read(host.data_dir().join("husker.db")).unwrap(),
        DB
    );
}

#[test]
fn a_state_dir_that_contradicts_the_config_is_refused_before_a_script_exists() {
    let host = Host::new();
    let config = host.write_config("state_dir = \"/elsewhere\"\n");
    let generated = host.generate(&config, &["--state-dir", "/new"]);
    assert!(!generated.status.success());
    assert!(
        stderr(&generated).contains("/elsewhere"),
        "{}",
        stderr(&generated)
    );
    assert!(!host.script().exists());
}

#[test]
fn an_unusable_config_is_refused_rather_than_replaced_by_defaults() {
    let host = Host::new();
    let config = host.write_config("broken = = \n");
    let generated = host.generate(&config, &[]);
    assert!(!generated.status.success());
    assert!(!host.script().exists());

    let generated = host.generate(&host.path("absent.toml"), &[]);
    assert!(!generated.status.success());
    assert!(!host.script().exists());
}

#[test]
fn a_leftover_database_is_ignored_when_the_configured_state_dir_has_one() {
    let host = Host::new();
    let state_dir = host.path("split");
    let config = host.write_config(&format!("state_dir = {state_dir:?}\n"));
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(state_dir.join("husker.db"), b"live").unwrap();
    std::fs::write(host.data_dir().join("husker.db-wal"), b"stale").unwrap();

    let generated = host.generate(&config, &[]);
    assert!(generated.status.success(), "{}", stderr(&generated));
    let Some(ran) = host.run_script() else { return };
    assert!(stderr(&ran).contains("stub: stop here"), "{}", stderr(&ran));
    assert_eq!(std::fs::read(state_dir.join("husker.db")).unwrap(), b"live");
    assert!(!state_dir.join("husker.db-wal").exists());
}

#[test]
fn a_wal_separated_from_its_database_stops_the_script() {
    // Whether the config names the state dir, and whether a copy of the
    // database is still in the data dir.
    for (configured, copy_remains) in [(true, false), (false, false), (false, true)] {
        let host = Host::new();
        let state_dir = host.path("data-state");
        let config = host.write_config(&if configured {
            format!("state_dir = {state_dir:?}\n")
        } else {
            String::new()
        });
        let before = std::fs::read(&config).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(state_dir.join("husker.db"), DB).unwrap();
        if !copy_remains {
            std::fs::remove_file(host.data_dir().join("husker.db")).unwrap();
        }
        std::fs::write(host.data_dir().join("husker.db-wal"), b"committed").unwrap();

        let generated = host.generate(&config, &[]);
        assert!(generated.status.success(), "{}", stderr(&generated));
        let Some(ran) = host.run_script() else { return };
        assert!(
            stderr(&ran).contains("may hold transactions missing"),
            "configured={configured} copy_remains={copy_remains}: {}",
            stderr(&ran)
        );
        assert_eq!(std::fs::read(&config).unwrap(), before);
        assert_eq!(
            std::fs::read(host.data_dir().join("husker.db-wal")).unwrap(),
            b"committed"
        );
    }
}

#[test]
fn a_leftover_database_is_not_imported_into_a_configured_state_dir() {
    let host = Host::new();
    let state_dir = host.path("split");
    let config = host.write_config(&format!("state_dir = {state_dir:?}\n"));
    let before = std::fs::read(&config).unwrap();

    let generated = host.generate(&config, &[]);
    assert!(generated.status.success(), "{}", stderr(&generated));
    let Some(ran) = host.run_script() else { return };
    assert!(
        stderr(&ran).contains("which has no database"),
        "{}",
        stderr(&ran)
    );
    assert!(!state_dir.join("husker.db").exists());
    assert_eq!(
        std::fs::read(host.data_dir().join("husker.db")).unwrap(),
        DB
    );
    assert_eq!(std::fs::read(&config).unwrap(), before);
}

#[test]
fn a_different_database_in_an_unconfigured_state_dir_stops_the_script() {
    let host = Host::new();
    let config = host.write_config("");
    let before = std::fs::read(&config).unwrap();
    let state_dir = host.path("data-state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(state_dir.join("husker.db"), b"old").unwrap();

    let generated = host.generate(&config, &[]);
    assert!(generated.status.success(), "{}", stderr(&generated));
    let Some(ran) = host.run_script() else { return };
    assert!(stderr(&ran).contains("is not a copy"), "{}", stderr(&ran));
    assert_eq!(std::fs::read(&config).unwrap(), before);
    assert_eq!(std::fs::read(state_dir.join("husker.db")).unwrap(), b"old");
}

#[test]
fn an_interrupted_state_move_is_completed_by_the_next_run() {
    // What the state dir holds when the previous run stopped partway: before
    // the database was in place, and after it was but the originals remained.
    for landed in [false, true] {
        let host = Host::new();
        let config = host.write_config("");
        let generated = host.generate(&config, &[]);
        assert!(generated.status.success(), "{}", stderr(&generated));
        std::fs::write(host.data_dir().join("husker.db-wal"), b"complete wal").unwrap();
        let state_dir = host.path("data-state");
        std::fs::create_dir_all(&state_dir).unwrap();
        if landed {
            std::fs::write(state_dir.join("husker.db"), DB).unwrap();
            std::fs::write(state_dir.join("husker.db-wal"), b"complete wal").unwrap();
        } else {
            std::fs::write(state_dir.join("husker.db.incoming"), b"state").unwrap();
            std::fs::write(state_dir.join("husker.db-wal"), b"compl").unwrap();
        }

        let Some(ran) = host.run_script() else { return };
        assert!(stderr(&ran).contains("stub: stop here"), "{}", stderr(&ran));
        assert_eq!(std::fs::read(state_dir.join("husker.db")).unwrap(), DB);
        assert_eq!(
            std::fs::read(state_dir.join("husker.db-wal")).unwrap(),
            b"complete wal"
        );
        assert!(!state_dir.join("husker.db.incoming").exists());
    }
}

#[test]
fn paths_reach_the_script_as_written() {
    let host = Host::with_prefix("a $UNSET `b` \"c\" 'd' {{HUSKER_BIN}} ");
    let config = host.write_config("");
    let generated = host.generate(&config, &[]);
    assert!(generated.status.success(), "{}", stderr(&generated));
    let Some(ran) = host.run_script() else { return };
    assert!(stderr(&ran).contains("stub: stop here"), "{}", stderr(&ran));
    let state_dir = host.path("data-state");
    assert_eq!(
        parse(&config)["state_dir"].as_str(),
        Some(state_dir.to_str().unwrap())
    );
    assert_eq!(std::fs::read(state_dir.join("husker.db")).unwrap(), DB);
}

#[test]
fn the_script_edits_the_local_config_whatever_daemon_the_shell_targets() {
    for (name, value) in [
        ("HUSKER_API_URL", "https://daemon.example"),
        ("HUSKER_CONTEXT", "elsewhere"),
    ] {
        let host = Host::new();
        let config = host.write_config("");
        let generated = host.generate(&config, &[]);
        assert!(generated.status.success(), "{}", stderr(&generated));
        let Some(ran) = host.run_script_with_env(&[(name, value)]) else {
            return;
        };
        assert!(
            stderr(&ran).contains("stub: stop here"),
            "{name}: {}",
            stderr(&ran)
        );
        assert!(parse(&config).contains_key("state_dir"), "{name}");
    }
}

#[test]
fn storage_config_refuses_a_remote_daemon() {
    let host = Host::new();
    let config = host.write_config("");
    let before = std::fs::read(&config).unwrap();
    for (url, accepted) in [
        ("https://daemon.example", false),
        ("http://127.0.0.1:7777", true),
    ] {
        let ran = host
            .command(env!("CARGO_BIN_EXE_husker"))
            .args(["--api-url", url, "--config"])
            .arg(&config)
            .args(["setup", "storage-config", "--state-dir", "/state"])
            .output()
            .unwrap();
        assert_eq!(ran.status.success(), accepted, "{url}: {}", stderr(&ran));
        assert_eq!(std::fs::read(&config).unwrap() != before, accepted, "{url}");
    }
}

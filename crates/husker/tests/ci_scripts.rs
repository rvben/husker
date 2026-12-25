//! Checks on the shell scripts that gate and deploy husker. The gates that run
//! them need a KVM host, so a fault in the script itself would otherwise only
//! show up there, looking like a fault in the daemon.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate lives two levels below the repository root")
        .to_path_buf()
}

fn files_under(dir: &Path, extension: &str, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("read directory entry").path();
        if path.is_dir() {
            files_under(&path, extension, found);
        } else if path.extension().is_some_and(|found| found == extension) {
            found.push(path);
        }
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The quoted markers of every `assert_log_order "${LOG}" "marker" ...` call.
fn asserted_log_markers(script: &str) -> Vec<String> {
    let mut markers = Vec::new();
    let mut in_call = false;
    for line in script.lines() {
        if line.starts_with("assert_log_order ") {
            in_call = true;
        } else if in_call {
            let marker = line.trim().trim_end_matches('\\').trim_end();
            markers.push(marker.trim_matches('"').to_string());
        }
        in_call = in_call && line.ends_with('\\');
    }
    markers
}

#[test]
fn shutdown_drill_waits_for_messages_the_daemon_logs() {
    let root = repo_root();
    let markers = asserted_log_markers(&read(&root.join("scripts/ci/linux_shutdown_drill.sh")));
    assert!(
        markers.iter().any(|m| m == "drained VMs on shutdown"),
        "the markers were not parsed out of the drill: {markers:?}"
    );

    let mut sources = Vec::new();
    for entry in fs::read_dir(root.join("crates")).expect("read crates") {
        let src = entry.expect("read crate entry").path().join("src");
        if src.is_dir() {
            files_under(&src, "rs", &mut sources);
        }
    }
    let sources: Vec<String> = sources.iter().map(|path| read(path)).collect();
    let unknown: Vec<&String> = markers
        .iter()
        .filter(|marker| !sources.iter().any(|source| source.contains(*marker)))
        .collect();
    assert!(
        unknown.is_empty(),
        "linux_shutdown_drill.sh waits for messages no crate logs: {unknown:?}"
    );
}

/// Pipes into `grep -q` that run in a guest's own `sh`, which has no pipefail.
const GUEST_PIPES: &[(&str, &str)] = &[
    ("general_e2e.sh", r#"ip route | grep -q "^default via ""#),
    ("general_e2e.sh", "nft list ruleset | grep -q DOCKER"),
    (
        "general_e2e.sh",
        r#"as_rootless "docker info --format {{.SecurityOptions}}" | grep -q "name=rootless""#,
    ),
    (
        "oci_boot_e2e.sh",
        r#"ip -4 route 2>/dev/null | grep -q "^default""#,
    ),
    ("pool_e2e.sh", "ip -4 addr show eth0 | grep -qw ${ip}"),
    (
        "suspend_fork_e2e.sh",
        "ip -4 addr show eth0 | grep -qw ${FORK_IP}",
    ),
];

/// Whether a pipe on this line feeds a `grep` that stops at its first match.
fn pipes_into_quiet_grep(line: &str) -> bool {
    line.split('|').skip(1).any(|command| {
        let mut words = command.split_whitespace();
        words.next() == Some("grep")
            && words
                .take_while(|word| word.starts_with('-'))
                .any(|flag| flag == "--quiet" || (!flag.starts_with("--") && flag.contains('q')))
    })
}

/// `grep -q` exits at its first match. A writer that is still printing is then
/// ended by SIGPIPE, and pipefail reports the match as a failure, now and then.
#[test]
fn pipefail_scripts_do_not_pipe_into_quiet_grep() {
    let mut scripts = Vec::new();
    files_under(&repo_root().join("scripts"), "sh", &mut scripts);
    let mut used = vec![false; GUEST_PIPES.len()];
    let mut offenders = Vec::new();
    for path in &scripts {
        let script = read(path);
        if !script.contains("pipefail") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy();
        for (index, line) in script.lines().enumerate() {
            if line.trim_start().starts_with('#') || !pipes_into_quiet_grep(line) {
                continue;
            }
            match GUEST_PIPES
                .iter()
                .position(|(file, pipe)| *file == name && line.contains(pipe))
            {
                Some(guest) => used[guest] = true,
                None => offenders.push(format!("{name}:{}: {}", index + 1, line.trim())),
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "capture the output first, then `grep -q ... <<<\"$output\"`:\n{}",
        offenders.join("\n")
    );
    let stale: Vec<_> = GUEST_PIPES
        .iter()
        .zip(&used)
        .filter_map(|(pipe, used)| (!used).then_some(pipe))
        .collect();
    assert!(stale.is_empty(), "guest pipes no longer in use: {stale:?}");
}

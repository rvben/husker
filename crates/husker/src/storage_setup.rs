//! Generator for the one-time `husker setup storage` migration.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Filesystem for the reflink-capable loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupFs {
    Xfs,
    Btrfs,
}

impl SetupFs {
    fn name(self) -> &'static str {
        match self {
            SetupFs::Xfs => "xfs",
            SetupFs::Btrfs => "btrfs",
        }
    }
}

/// How the loopback mount is persisted across reboot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupPersist {
    Systemd,
    Fstab,
}

/// A fully resolved migration plan. Pure data; the render functions turn it
/// into the operator-run artifacts.
#[derive(Debug, Clone)]
pub struct StorageSetupPlan {
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub image_path: PathBuf,
    pub size: String,
    pub fs: SetupFs,
    pub persist: SetupPersist,
    pub thin: bool,
    pub config_file: PathBuf,
    pub api_addr: String,
    /// The husker binary the script calls to edit the config.
    pub husker_bin: PathBuf,
    /// The config already keeps its state in `state_dir`, so a rollback leaves
    /// the database and that setting where they are.
    pub state_dir_configured: bool,
}

/// systemd `.mount` unit body. The unit FILENAME is computed by the generated
/// script at run time via `systemd-escape -p --suffix=mount <data_dir>` (the
/// only correct name for the mountpoint), so we render only the content here.
pub fn render_systemd_mount_unit(plan: &StorageSetupPlan) -> String {
    format!(
        "[Unit]\n\
         Description=husker storage volume ({data})\n\n\
         [Mount]\n\
         What={image}\n\
         Where={data}\n\
         Type={fs}\n\
         Options=loop\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        data = plan.data_dir.display(),
        image = plan.image_path.display(),
        fs = plan.fs.name(),
    )
}

const SCRIPT_TEMPLATE: &str = include_str!("templates/setup-storage.sh.tmpl");

/// `value` as a single-quoted shell word, so a path with `$`, a quote or a
/// space in it reaches the script unchanged.
fn sh_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Replace each `{{TOKEN}}` in `template` with its value. Values are not searched
/// for tokens, so a path that looks like one stays as it is.
fn expand_template(template: &str, value: impl Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((before, after)) = rest.split_once("{{") {
        let (token, tail) = after
            .split_once("}}")
            .expect("every token in the template is closed");
        out.push_str(before);
        out.push_str(&value(token));
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// Render the operator-run migration bash script from the plan.
pub fn render_migration_script(plan: &StorageSetupPlan) -> String {
    let alloc_line = if plan.thin {
        // Thin: sparse image. ENOSPC inside the volume becomes an XFS I/O error
        // on the backing fs, not a clean guest ENOSPC - hence the warning.
        "log \"WARNING: --thin loopback is sparse; if the backing fs fills, \
             the volume can hit I/O errors, not clean ENOSPC\"; truncate -s \"$SIZE\" \"$IMAGE_PATH\""
            .to_string()
    } else {
        "fallocate -l \"$SIZE\" \"$IMAGE_PATH\"".to_string()
    };
    // Render only the chosen mkfs so a btrfs script never mentions mkfs.xfs.
    let mkfs_line = match plan.fs {
        SetupFs::Xfs => "mkfs.xfs -q -m reflink=1 \"$IMAGE_PATH\"",
        SetupFs::Btrfs => "mkfs.btrfs -q \"$IMAGE_PATH\"",
    };
    let rollback_state = if plan.state_dir_configured {
        "remove storage_volume from $CONFIG_FILE"
    } else {
        // A run that was interrupted and repeated can leave the originals in the
        // backup. Their WAL must not end up next to the newer database.
        "rm -f ${DATA_DIR}/husker.db-wal ${DATA_DIR}/husker.db-shm; \
         mv ${STATE_DIR}/husker.db ${DATA_DIR}/husker.db; \
         mv ${STATE_DIR}/husker.db-wal ${DATA_DIR}/husker.db-wal 2>/dev/null; \
         mv ${STATE_DIR}/husker.db-shm ${DATA_DIR}/husker.db-shm 2>/dev/null; \
         remove state_dir and storage_volume from $CONFIG_FILE"
    };
    let path = |p: &Path| sh_literal(&p.display().to_string());
    expand_template(SCRIPT_TEMPLATE, |token| match token {
        "DATA_DIR" => path(&plan.data_dir),
        "STATE_DIR" => path(&plan.state_dir),
        "IMAGE_PATH" => path(&plan.image_path),
        "SIZE" => sh_literal(&plan.size),
        "FS" => plan.fs.name().to_string(),
        "STATE_DIR_CONFIGURED" => if plan.state_dir_configured {
            "yes"
        } else {
            "no"
        }
        .to_string(),
        "CONFIG_FILE" => path(&plan.config_file),
        "API_ADDR" => sh_literal(&plan.api_addr),
        "HUSKER_BIN" => path(&plan.husker_bin),
        "ROLLBACK_STATE" => rollback_state.to_string(),
        "PERSIST" => match plan.persist {
            SetupPersist::Systemd => "systemd",
            SetupPersist::Fstab => "fstab",
        }
        .to_string(),
        "ALLOC_LINE" => alloc_line.clone(),
        "MKFS_LINE" => mkfs_line.to_string(),
        "FSTAB_LINE" => sh_literal(&render_fstab_line(plan)),
        "SYSTEMD_UNIT" => render_systemd_mount_unit(plan).trim_end().to_string(),
        other => unreachable!("unknown token {other} in the setup-storage template"),
    })
}

/// `/etc/fstab` line equivalent. `nofail` so a missing image never blocks boot
/// (the daemon mount guard catches an unmounted volume instead).
pub fn render_fstab_line(plan: &StorageSetupPlan) -> String {
    format!(
        "{image} {data} {fs} loop,nofail 0 0",
        image = plan.image_path.display(),
        data = plan.data_dir.display(),
        fs = plan.fs.name(),
    )
}

/// Caller-supplied options (from the CLI flags).
#[derive(Debug, Clone)]
pub struct StorageSetupOptions {
    pub state_dir: Option<PathBuf>,
    pub image_path: Option<PathBuf>,
    pub size: Option<String>,
    pub fs: SetupFs,
    pub persist: SetupPersist,
    pub thin: bool,
}

/// Host facts gathered by the caller (injected so the builder stays pure).
#[derive(Debug, Clone)]
pub struct StorageSetupHostFacts {
    pub reflink: husker_storage::ReflinkStatus,
    pub free_bytes: u64,
    pub bulk_usage_bytes: u64,
    pub mkfs_available: bool,
    pub rsync_available: bool,
    pub is_local_context: bool,
    /// `state_dir` as the daemon's config sets it, if it does.
    pub configured_state_dir: Option<PathBuf>,
    /// Absolute path of the running husker binary.
    pub husker_bin: PathBuf,
}

/// Result of planning: a no-op (already reflink) or a validated plan.
#[derive(Debug)]
pub enum SetupOutcome {
    AlreadyReflink,
    Plan(StorageSetupPlan),
}

/// Why a plan could not be built. Maps to a process exit code.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("setup storage runs on the daemon host; ssh to it and run there")]
    RemoteContext,
    #[error("required tool not found on PATH: {0}")]
    MissingTool(String),
    #[error("insufficient space: need >= {needed} bytes free, have {have}")]
    InsufficientSpace { needed: u64, have: u64 },
    #[error("{0} must not live under the data dir (the mount would hide it)")]
    PathUnderDataDir(PathBuf),
    #[error(
        "the config already keeps husker's state in {configured}, not {requested}; \
         omit --state-dir to keep it there, or move the state and update state_dir first"
    )]
    StateDirConfigured {
        configured: PathBuf,
        requested: PathBuf,
    },
    #[error("invalid --size value: {0}")]
    InvalidSize(String),
    #[error("--size {have} bytes is below the {fs} minimum of {min} bytes")]
    SizeTooSmall {
        fs: &'static str,
        have: u64,
        min: u64,
    },
}

impl SetupError {
    pub fn exit_code(&self) -> i32 {
        // All generate-time refusals are GENERAL(1); the daemon-running CONFLICT
        // is enforced by the generated script at run time, not here.
        1
    }
}

/// Margin (bytes) required on top of the current bulk usage, since the
/// migration transiently holds the original bulk plus the loopback copy.
const SPACE_MARGIN_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn human_size(bytes: u64) -> String {
    let gib = bytes.div_ceil(1024 * 1024 * 1024).max(1);
    format!("{gib}G")
}

/// Parse a size like "512M", "2G", "300m", or a plain byte count into bytes.
/// Binary suffixes (K/M/G/T = *1024^n). Returns None on malformed input.
fn parse_size_bytes(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'k' | 'K' => (&s[..s.len() - 1], 1024u64),
        'm' | 'M' => (&s[..s.len() - 1], 1024u64 * 1024),
        'g' | 'G' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        't' | 'T' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        '0'..='9' => (s, 1u64),
        _ => return None,
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mult)
}

/// Minimum loopback size the filesystem can be created on.
fn fs_min_bytes(fs: SetupFs) -> u64 {
    match fs {
        SetupFs::Xfs => 300 * 1024 * 1024, // mkfs.xfs: "must be larger than 300MB"
        SetupFs::Btrfs => 128 * 1024 * 1024, // btrfs minimum is ~109 MiB; round up
    }
}

/// Build a validated migration plan from config + flags + injected host facts.
pub fn build_storage_setup_plan(
    data_dir: &Path,
    config_file: &Path,
    api_addr: &str,
    opts: StorageSetupOptions,
    facts: &StorageSetupHostFacts,
) -> Result<SetupOutcome, SetupError> {
    if !facts.is_local_context {
        return Err(SetupError::RemoteContext);
    }
    if matches!(facts.reflink, husker_storage::ReflinkStatus::Supported) {
        return Ok(SetupOutcome::AlreadyReflink);
    }
    if !facts.mkfs_available {
        return Err(SetupError::MissingTool(match opts.fs {
            SetupFs::Xfs => "mkfs.xfs".into(),
            SetupFs::Btrfs => "mkfs.btrfs".into(),
        }));
    }
    if !facts.rsync_available {
        return Err(SetupError::MissingTool("rsync".into()));
    }

    let state_dir = match (opts.state_dir, &facts.configured_state_dir) {
        (Some(requested), Some(configured)) if requested != *configured => {
            return Err(SetupError::StateDirConfigured {
                configured: configured.clone(),
                requested,
            });
        }
        (Some(requested), _) => requested,
        (None, Some(configured)) => configured.clone(),
        (None, None) => sibling(data_dir, "-state"),
    };
    let image_path = opts.image_path.unwrap_or_else(|| sibling(data_dir, ".img"));
    if state_dir.starts_with(data_dir) {
        return Err(SetupError::PathUnderDataDir(state_dir));
    }
    if image_path.starts_with(data_dir) {
        return Err(SetupError::PathUnderDataDir(image_path));
    }

    let needed = facts.bulk_usage_bytes + SPACE_MARGIN_BYTES;
    if facts.free_bytes < needed {
        return Err(SetupError::InsufficientSpace {
            needed,
            have: facts.free_bytes,
        });
    }
    // Resolve the loopback size in bytes: explicit --size (parsed) or the
    // default (current bulk + margin). Reject anything below the fs minimum so
    // the operator gets a clear error instead of a cryptic mkfs failure.
    let size_bytes = match &opts.size {
        Some(s) => parse_size_bytes(s).ok_or_else(|| SetupError::InvalidSize(s.clone()))?,
        None => needed,
    };
    let min = fs_min_bytes(opts.fs);
    if size_bytes < min {
        return Err(SetupError::SizeTooSmall {
            fs: opts.fs.name(),
            have: size_bytes,
            min,
        });
    }
    let size = opts.size.clone().unwrap_or_else(|| human_size(needed));

    Ok(SetupOutcome::Plan(StorageSetupPlan {
        data_dir: data_dir.to_path_buf(),
        state_dir,
        image_path,
        size,
        fs: opts.fs,
        persist: opts.persist,
        thin: opts.thin,
        config_file: config_file.to_path_buf(),
        api_addr: api_addr.to_string(),
        husker_bin: facts.husker_bin.clone(),
        state_dir_configured: facts.configured_state_dir.is_some(),
    }))
}

/// Why the storage settings could not be recorded. The config file is unchanged
/// in every case.
#[derive(Debug, thiserror::Error)]
pub enum StorageConfigError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{} is not a regular file", .0.display())]
    NotAFile(PathBuf),
    #[error("{} is not valid TOML: {source}", path.display())]
    InvalidToml {
        path: PathBuf,
        source: toml_edit::TomlError,
    },
    #[error("state_dir in {} is not a string", .0.display())]
    StateDirNotAString(PathBuf),
    #[error("state_dir {} is not valid UTF-8", .0.display())]
    StateDirNotUtf8(PathBuf),
    #[error(
        "{} already sets state_dir to {configured}, not {}",
        path.display(),
        requested.display()
    )]
    StateDirConfigured {
        path: PathBuf,
        configured: String,
        requested: PathBuf,
    },
}

/// Set `state_dir` and `storage_volume = true` at the top level of
/// `config_file`, creating the file if it does not exist.
///
/// The rest of the document, comments included, is preserved. The new content
/// replaces the file in one rename and carries over its owner and mode, so an
/// interrupted run leaves either the old config or the new one. A symlinked
/// config stays a symlink and its target is replaced.
///
/// A config that already sets a different `state_dir` is refused: the daemon's
/// live database is there, not where the migration would look for it.
pub fn record_storage_config(
    config_file: &Path,
    state_dir: &Path,
) -> Result<(), StorageConfigError> {
    let io = |source| StorageConfigError::Io {
        path: config_file.to_path_buf(),
        source,
    };
    let requested = state_dir
        .to_str()
        .ok_or_else(|| StorageConfigError::StateDirNotUtf8(state_dir.to_path_buf()))?;

    let mut text = String::new();
    // A symlink whose target is missing is an error, not a config to create:
    // creating one would replace the link.
    let existing = match std::fs::symlink_metadata(config_file) {
        Ok(_) => {
            let target = config_file.canonicalize().map_err(io)?;
            if !target.is_file() {
                return Err(StorageConfigError::NotAFile(target));
            }
            let mut file = std::fs::File::open(&target).map_err(io)?;
            file.read_to_string(&mut text).map_err(io)?;
            Some((target, file.metadata().map_err(io)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(io(e)),
    };

    let mut document: toml_edit::DocumentMut =
        text.parse()
            .map_err(|source| StorageConfigError::InvalidToml {
                path: config_file.to_path_buf(),
                source,
            })?;
    match document.get("state_dir") {
        None => document["state_dir"] = toml_edit::value(requested),
        Some(item) => {
            let configured = item
                .as_str()
                .ok_or_else(|| StorageConfigError::StateDirNotAString(config_file.to_path_buf()))?;
            if Path::new(configured) != state_dir {
                return Err(StorageConfigError::StateDirConfigured {
                    path: config_file.to_path_buf(),
                    configured: configured.to_string(),
                    requested: state_dir.to_path_buf(),
                });
            }
        }
    }
    if document.get("storage_volume").and_then(|v| v.as_bool()) != Some(true) {
        document["storage_volume"] = toml_edit::value(true);
    }
    let updated = document.to_string();
    if updated == text {
        return Ok(());
    }
    match existing {
        Some((target, metadata)) => replace_file(&target, &updated, Some(&metadata)),
        None => replace_file(config_file, &updated, None),
    }
    .map_err(io)
}

/// Replace `path` with `content` in one rename, keeping the owner and mode in
/// `original`. A file that did not exist is created world-readable, since it
/// holds only what the caller put in it.
fn replace_file(
    path: &Path,
    content: &str,
    original: Option<&std::fs::Metadata>,
) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(content.as_bytes())?;
    let mode = match original {
        Some(original) => {
            let created = staged.as_file().metadata()?;
            if (created.uid(), created.gid()) != (original.uid(), original.gid()) {
                std::os::unix::fs::fchown(
                    staged.as_file(),
                    Some(original.uid()),
                    Some(original.gid()),
                )?;
            }
            original.mode() & 0o7777
        }
        None => 0o644,
    };
    // After the ownership change, which may clear mode bits.
    staged
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(mode))?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    std::fs::File::open(parent)?.sync_all()
}

/// `<dir><suffix>` as a sibling path (e.g. `/var/lib/husker` + `-state`).
fn sibling(dir: &Path, suffix: &str) -> PathBuf {
    let mut s = dir.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_plan() -> StorageSetupPlan {
        StorageSetupPlan {
            data_dir: PathBuf::from("/var/lib/husker"),
            state_dir: PathBuf::from("/var/lib/husker-state"),
            image_path: PathBuf::from("/var/lib/husker.img"),
            size: "50G".into(),
            fs: SetupFs::Xfs,
            persist: SetupPersist::Systemd,
            thin: false,
            config_file: PathBuf::from("/etc/husker/config.toml"),
            api_addr: "127.0.0.1:7777".into(),
            husker_bin: PathBuf::from("/usr/local/bin/husker"),
            state_dir_configured: false,
        }
    }

    #[test]
    fn systemd_mount_unit_has_loop_and_paths() {
        let u = render_systemd_mount_unit(&sample_plan());
        assert!(u.contains("What=/var/lib/husker.img"));
        assert!(u.contains("Where=/var/lib/husker"));
        assert!(u.contains("Type=xfs"));
        assert!(u.contains("Options=loop"));
        assert!(u.contains("[Mount]"));
    }

    #[test]
    fn fstab_line_is_loop_mount() {
        let line = render_fstab_line(&sample_plan());
        assert_eq!(
            line,
            "/var/lib/husker.img /var/lib/husker xfs loop,nofail 0 0"
        );
    }

    #[test]
    fn migration_script_substitutes_and_orders_correctly() {
        let s = render_migration_script(&sample_plan());
        // tokens substituted
        assert!(s.contains("DATA_DIR='/var/lib/husker'"));
        assert!(s.contains("STATE_DIR='/var/lib/husker-state'"));
        assert!(s.contains("IMAGE_PATH='/var/lib/husker.img'"));
        assert!(!s.contains("{{"), "unsubstituted token remains");
        // safety-critical content
        assert!(s.contains("set -euo pipefail"));
        assert!(s.contains("rsync -aHAXS --numeric-ids"));
        assert!(s.contains("mkfs.xfs"));
        assert!(s.contains("systemd-escape -p --suffix=mount"));
        assert!(s.contains(".pre-reflink.bak"));
        assert!(s.contains(".husker-storage-volume")); // sentinel
        // ORDER: config write must precede the state relocate, which must precede
        // the destructive `mv` of the data dir.
        let cfg = s.find("STEP 2: write config").expect("step 2 present");
        let reloc = s.find("STEP 3: relocate state").expect("step 3 present");
        let swap = s.find("STEP 7: swap").expect("step 7 present");
        assert!(
            cfg < reloc && reloc < swap,
            "destructive steps out of order"
        );
        // preallocated by default (not thin)
        assert!(s.contains("fallocate -l"));
    }

    #[test]
    fn migration_script_thin_uses_truncate_and_warns() {
        let mut plan = sample_plan();
        plan.thin = true;
        let s = render_migration_script(&plan);
        assert!(s.contains("truncate -s"));
        assert!(s.to_lowercase().contains("thin"));
    }

    #[test]
    fn migration_script_verify_is_failure_safe() {
        let s = render_migration_script(&sample_plan());
        // The verify must capture output (so a failing rsync is caught), not pipe
        // into grep (which conflates "rsync failed" with "no differences").
        assert!(
            s.contains("VERIFY_OUT="),
            "verify must capture rsync output"
        );
        assert!(
            !s.contains("--checksum \"${DATA_DIR}/\" \"${STAGING}/\" | grep"),
            "verify must not pipe rsync into grep"
        );
    }

    #[test]
    fn migration_script_fstab_target_is_overridable() {
        let s = render_migration_script(&sample_plan());
        assert!(
            s.contains("HUSKER_FSTAB_FILE"),
            "fstab target must honor HUSKER_FSTAB_FILE so tests do not touch the real /etc/fstab"
        );
    }

    #[test]
    fn migration_script_btrfs_uses_mkfs_btrfs() {
        let mut plan = sample_plan();
        plan.fs = SetupFs::Btrfs;
        let s = render_migration_script(&plan);
        assert!(s.contains("mkfs.btrfs"));
        assert!(!s.contains("mkfs.xfs"));
    }

    #[test]
    fn migration_script_rollback_restores_the_db() {
        let s = render_migration_script(&sample_plan());
        let rollback = s
            .lines()
            .find(|l| l.contains("ROLLBACK"))
            .expect("rollback line present");
        // STEP 3 moves the DB to state_dir, so the rollback MUST move it back.
        let commands = rollback
            .split_once("mv $BACKUP $DATA_DIR; ")
            .and_then(|(_, rest)| rest.split_once("; remove state_dir"))
            .expect("the commands that restore the state")
            .0;
        let dir = tempfile::tempdir().unwrap();
        let (data, state) = (dir.path().join("data"), dir.path().join("state"));
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join("husker.db"), "current").unwrap();
        // Left in the backup by a run that was interrupted and repeated.
        for name in ["husker.db", "husker.db-wal", "husker.db-shm"] {
            std::fs::write(data.join(name), "old").unwrap();
        }
        std::process::Command::new("sh")
            .args(["-c", commands])
            .env("DATA_DIR", &data)
            .env("STATE_DIR", &state)
            .status()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(data.join("husker.db")).unwrap(),
            "current"
        );
        assert!(!data.join("husker.db-wal").exists());
        assert!(!data.join("husker.db-shm").exists());
    }

    #[test]
    fn migration_script_rollback_keeps_a_state_dir_the_config_already_had() {
        let mut plan = sample_plan();
        plan.state_dir_configured = true;
        let s = render_migration_script(&plan);
        let rollback = s
            .lines()
            .find(|l| l.contains("ROLLBACK"))
            .expect("rollback line present");
        assert!(!rollback.contains("husker.db"), "{rollback}");
        assert!(!rollback.contains("state_dir"), "{rollback}");
        assert!(rollback.contains("storage_volume"), "{rollback}");
    }
}

#[cfg(test)]
mod build_tests {
    use super::*;
    use husker_storage::ReflinkStatus;

    fn facts() -> StorageSetupHostFacts {
        StorageSetupHostFacts {
            reflink: ReflinkStatus::FullCopy,
            free_bytes: 100 * 1024 * 1024 * 1024,
            bulk_usage_bytes: 5 * 1024 * 1024 * 1024,
            mkfs_available: true,
            rsync_available: true,
            is_local_context: true,
            configured_state_dir: None,
            husker_bin: PathBuf::from("/usr/local/bin/husker"),
        }
    }
    fn opts() -> StorageSetupOptions {
        StorageSetupOptions {
            state_dir: None,
            image_path: None,
            size: None,
            fs: SetupFs::Xfs,
            persist: SetupPersist::Systemd,
            thin: false,
        }
    }
    fn build(o: StorageSetupOptions, f: StorageSetupHostFacts) -> Result<SetupOutcome, SetupError> {
        build_storage_setup_plan(
            std::path::Path::new("/var/lib/husker"),
            std::path::Path::new("/etc/husker/config.toml"),
            "127.0.0.1:7777",
            o,
            &f,
        )
    }

    #[test]
    fn default_plan_uses_sibling_state_and_image() {
        let SetupOutcome::Plan(p) = build(opts(), facts()).unwrap() else {
            panic!("expected a plan");
        };
        assert_eq!(
            p.state_dir,
            std::path::PathBuf::from("/var/lib/husker-state")
        );
        assert_eq!(
            p.image_path,
            std::path::PathBuf::from("/var/lib/husker.img")
        );
        assert!(!p.thin);
        assert_eq!(p.size, "7G");
    }

    #[test]
    fn a_configured_state_dir_is_the_default() {
        let mut f = facts();
        f.configured_state_dir = Some(PathBuf::from("/srv/state"));
        let SetupOutcome::Plan(p) = build(opts(), f).unwrap() else {
            panic!("expected a plan");
        };
        assert_eq!(p.state_dir, PathBuf::from("/srv/state"));
        assert!(p.state_dir_configured);
    }

    #[test]
    fn a_state_dir_other_than_the_configured_one_is_refused() {
        let mut f = facts();
        f.configured_state_dir = Some(PathBuf::from("/srv/state"));
        let mut o = opts();
        o.state_dir = Some(PathBuf::from("/srv/other"));
        assert!(matches!(
            build(o.clone(), f.clone()).unwrap_err(),
            SetupError::StateDirConfigured { .. }
        ));
        // The same directory spelled with a trailing slash is not a conflict.
        o.state_dir = Some(PathBuf::from("/srv/state/"));
        assert!(build(o, f).is_ok());
    }

    #[test]
    fn already_reflink_is_a_noop() {
        let mut f = facts();
        f.reflink = ReflinkStatus::Supported;
        assert!(matches!(
            build(opts(), f).unwrap(),
            SetupOutcome::AlreadyReflink
        ));
    }

    #[test]
    fn non_local_context_refused() {
        let mut f = facts();
        f.is_local_context = false;
        let e = build(opts(), f).unwrap_err();
        assert!(matches!(e, SetupError::RemoteContext));
        assert_eq!(e.exit_code(), 1);
    }

    #[test]
    fn missing_tools_refused() {
        let mut f = facts();
        f.mkfs_available = false;
        assert!(matches!(
            build(opts(), f).unwrap_err(),
            SetupError::MissingTool(_)
        ));
    }

    #[test]
    fn insufficient_space_refused() {
        let mut f = facts();
        f.free_bytes = 1024 * 1024 * 1024; // 1 GiB, less than bulk + margin
        assert!(matches!(
            build(opts(), f).unwrap_err(),
            SetupError::InsufficientSpace { .. }
        ));
    }

    #[test]
    fn state_dir_under_data_dir_refused() {
        let mut o = opts();
        o.state_dir = Some(std::path::PathBuf::from("/var/lib/husker/state"));
        assert!(matches!(
            build(o, facts()).unwrap_err(),
            SetupError::PathUnderDataDir(_)
        ));
    }

    #[test]
    fn image_path_under_data_dir_refused() {
        let mut o = opts();
        o.image_path = Some(std::path::PathBuf::from("/var/lib/husker/vol.img"));
        assert!(matches!(
            build(o, facts()).unwrap_err(),
            SetupError::PathUnderDataDir(_)
        ));
    }

    #[test]
    fn rsync_missing_refused() {
        let mut f = facts();
        f.rsync_available = false;
        assert!(
            matches!(build(opts(), f).unwrap_err(), SetupError::MissingTool(t) if t == "rsync")
        );
    }

    #[test]
    fn explicit_size_below_xfs_min_refused() {
        let mut o = opts();
        o.size = Some("100M".into());
        assert!(matches!(
            build(o, facts()).unwrap_err(),
            SetupError::SizeTooSmall { .. }
        ));
    }

    #[test]
    fn invalid_size_refused() {
        let mut o = opts();
        o.size = Some("banana".into());
        assert!(matches!(
            build(o, facts()).unwrap_err(),
            SetupError::InvalidSize(_)
        ));
    }

    #[test]
    fn valid_explicit_size_accepted() {
        let mut o = opts();
        o.size = Some("2G".into());
        let SetupOutcome::Plan(p) = build(o, facts()).unwrap() else {
            panic!("expected plan")
        };
        assert_eq!(p.size, "2G");
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const STATE: &str = "/var/lib/husker-state";

    fn config(content: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, content).unwrap();
        (dir, path)
    }

    /// Record into `content`, check that exactly the two root keys changed, and
    /// return the resulting text.
    fn recorded(content: &str) -> String {
        let (_dir, path) = config(content);
        record_storage_config(&path, Path::new(STATE)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut expected: toml::Table = content.parse().unwrap();
        expected.insert("state_dir".into(), STATE.into());
        expected.insert("storage_volume".into(), true.into());
        assert_eq!(text.parse::<toml::Table>().unwrap(), expected, "{text}");
        text
    }

    #[test]
    fn keys_are_added_to_an_empty_file() {
        recorded("");
    }

    #[test]
    fn a_missing_final_newline_does_not_join_two_keys() {
        recorded("data_dir = \"/d\"");
    }

    #[test]
    fn keys_go_above_tables_and_comments_survive() {
        let text = recorded(
            "# top\ndata_dir = \"/d\" # why\n\n  # about demo\n  [profiles.demo]\nrootfs = \"x\"\n",
        );
        assert!(text.starts_with("# top\ndata_dir = \"/d\" # why\n"));
        assert!(text.ends_with("\n  # about demo\n  [profiles.demo]\nrootfs = \"x\"\n"));
    }

    #[test]
    fn a_table_header_inside_a_string_is_text() {
        recorded(
            "motd = \"\"\"\n[app]\nstate_dir = 1\n\"\"\"\n\n[profiles.demo]\nrootfs = \"x\"\n",
        );
    }

    #[test]
    fn a_state_dir_inside_a_table_is_not_the_top_level_one() {
        recorded("[profiles.demo]\nstate_dir = \"/profile\"\nstorage_volume = false\n");
    }

    #[test]
    fn existing_keys_are_recognised_however_they_are_written() {
        let text = recorded("  \"state_dir\" = '/var/lib/husker-state'\n");
        assert_eq!(text.matches("state_dir").count(), 1);
    }

    #[test]
    fn a_disabled_storage_volume_is_enabled() {
        recorded("storage_volume = false\n");
    }

    #[test]
    fn recording_twice_changes_nothing() {
        let once = recorded("data_dir = \"/d\"\n");
        assert_eq!(recorded(&once), once);
    }

    #[test]
    fn a_different_state_dir_is_refused_and_the_file_kept() {
        let content = "state_dir = \"/old\"\n";
        let (_dir, path) = config(content);
        let error = record_storage_config(&path, Path::new(STATE)).unwrap_err();
        assert!(matches!(
            error,
            StorageConfigError::StateDirConfigured { .. }
        ));
        assert!(error.to_string().contains("/old"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    #[test]
    fn invalid_toml_is_refused_and_the_file_kept() {
        let content = "data_dir = = 1\n";
        let (_dir, path) = config(content);
        assert!(matches!(
            record_storage_config(&path, Path::new(STATE)).unwrap_err(),
            StorageConfigError::InvalidToml { .. }
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    #[test]
    fn a_path_is_escaped_for_toml() {
        let (_dir, path) = config("");
        let state = Path::new("/srv/a \"quoted\" \\ dir");
        record_storage_config(&path, state).unwrap();
        let table: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        assert_eq!(table["state_dir"].as_str(), state.to_str());
    }

    #[test]
    fn the_file_is_replaced_whole_with_its_mode() {
        use std::os::unix::fs::MetadataExt;
        let (dir, path) = config("data_dir = \"/d\"\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::metadata(&path).unwrap();
        record_storage_config(&path, Path::new(STATE)).unwrap();
        let after = std::fs::metadata(&path).unwrap();
        assert_ne!(before.ino(), after.ino(), "the file was rewritten in place");
        assert_eq!(after.mode(), before.mode());
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_symlinked_config_stays_a_symlink() {
        let (dir, target) = config("data_dir = \"/d\"\n");
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink("config.toml", &link).unwrap();
        record_storage_config(&link, Path::new(STATE)).unwrap();
        assert!(link.is_symlink());
        assert!(
            std::fs::read_to_string(&target)
                .unwrap()
                .contains("storage_volume = true")
        );
    }

    #[test]
    fn a_link_at_a_predictable_temporary_name_is_not_followed() {
        let (dir, path) = config("[a]\n");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("config.toml.husker-tmp")).unwrap();
        record_storage_config(&path, Path::new(STATE)).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[test]
    fn a_missing_config_is_created_but_a_broken_link_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("husker/config.toml");
        record_storage_config(&path, Path::new(STATE)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let link = dir.path().join("broken.toml");
        std::os::unix::fs::symlink("absent", &link).unwrap();
        assert!(matches!(
            record_storage_config(&link, Path::new(STATE)).unwrap_err(),
            StorageConfigError::Io { .. }
        ));
        assert!(link.is_symlink());
    }
}

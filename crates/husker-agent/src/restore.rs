//! Guest restoration hooks. These run only inside the VM, never on the host.
use husker_agent_proto::RestoreGuestRequest;

fn validate(request: &RestoreGuestRequest) -> Result<(), String> {
    if request.unix_time_secs < 0 || request.unix_time_nanos >= 1_000_000_000 {
        return Err("invalid restore wall clock".into());
    }
    Ok(())
}

/// The RFC 1123 label a VM name becomes inside the guest: names may carry `_`
/// and `.`, which a hostname cannot, so those turn into `-`, the label is cut
/// to 63 bytes and trimmed of leading and trailing hyphens. A name with no
/// alphanumeric character at all (`___`) falls back to `husker`.
#[cfg(any(test, target_os = "linux"))]
fn hostname_label(name: &str) -> String {
    let label: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    let label = label.trim_matches('-');
    if label.is_empty() {
        "husker".to_owned()
    } else {
        label.to_owned()
    }
}

#[cfg(target_os = "linux")]
fn apply_hostname(name: &str) -> Result<(), String> {
    let label = hostname_label(name);
    // SAFETY: the pointer and length describe a live, initialized buffer that
    // sethostname copies before returning.
    if unsafe { libc::sethostname(label.as_ptr().cast(), label.len()) } != 0 {
        return Err(format!(
            "set guest hostname: {}",
            std::io::Error::last_os_error()
        ));
    }
    // Keeps the name across a reboot of the fork. The kernel hostname is what
    // matters now, so a read-only /etc is not an error.
    let _ = std::fs::write("/etc/hostname", format!("{label}\n"));
    Ok(())
}

#[cfg(any(test, target_os = "linux"))]
fn bound_vmgenid(driver: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(driver) else {
        return false;
    };
    let Ok(expected) = driver.canonicalize() else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .path()
            .join("driver")
            .canonicalize()
            .is_ok_and(|bound| bound == expected)
    })
}

pub(crate) fn reconcile(request: &RestoreGuestRequest) -> Result<(), String> {
    validate(request)?;
    #[cfg(target_os = "linux")]
    {
        if request.require_vmgenid
            && !bound_vmgenid(std::path::Path::new("/sys/bus/platform/drivers/vmgenid"))
        {
            return Err("fork requires a bound VMGenID guest driver; rebuild the guest kernel with CONFIG_VMGENID=y".into());
        }
        let time = libc::timespec {
            tv_sec: request.unix_time_secs,
            tv_nsec: request.unix_time_nanos.into(),
        };
        // SAFETY: time is a live, validated timespec; only this guest's realtime
        // clock changes. Monotonic deadlines and guest timers are untouched.
        if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &time) } != 0 {
            return Err(format!(
                "reconcile guest wall clock: {}",
                std::io::Error::last_os_error()
            ));
        }
        if let Some(name) = &request.hostname {
            apply_hostname(name)?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    Err("restore hooks are only supported in Linux guests".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_clocks_without_mutating_the_host() {
        for (unix_time_secs, unix_time_nanos) in [(-1, 0), (1, 1_000_000_000)] {
            assert!(
                validate(&RestoreGuestRequest {
                    unix_time_secs,
                    unix_time_nanos,
                    require_vmgenid: false,
                    hostname: None,
                })
                .is_err()
            );
        }
    }
    #[test]
    fn vm_names_become_valid_hostname_labels() {
        for (name, label) in [
            ("web-1", "web-1"),
            ("my_pool.7", "my-pool-7"),
            ("-edge_", "edge"),
            ("___", "husker"),
            ("", "husker"),
        ] {
            assert_eq!(hostname_label(name), label, "{name:?}");
        }
        let long = "a".repeat(100);
        assert_eq!(hostname_label(&long).len(), 63);
    }
    #[test]
    fn registered_driver_without_a_bound_device_is_insufficient() {
        let temp = tempfile::tempdir().unwrap();
        let driver = temp.path().join("driver");
        let device = temp.path().join("device");
        std::fs::create_dir(&driver).unwrap();
        std::fs::create_dir(&device).unwrap();
        assert!(!bound_vmgenid(&driver));
        std::os::unix::fs::symlink(&device, driver.join("vmgenid.0")).unwrap();
        assert!(!bound_vmgenid(&driver));
        std::os::unix::fs::symlink(&driver, device.join("driver")).unwrap();
        assert!(bound_vmgenid(&driver));
    }
}

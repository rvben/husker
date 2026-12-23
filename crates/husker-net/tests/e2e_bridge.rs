//! E2E tests for bridge networking on real Linux.
//!
//! These tests create actual kernel resources (bridges, TAPs, nftables rules)
//! and must be run as root on Linux. They are ignored by default — run with:
//!
//!   cargo test -p husker-net --test e2e_bridge -- --ignored --test-threads=1
//!
//! `--test-threads=1` is required because tests share kernel state.
//!
//! Each test cleans up after itself, and names its bridges and TAPs after the
//! test process id (`run_name`), so neither a stray thread nor a concurrent run
//! of the suite on the same host can clobber another test's kernel state.
//!
//! All addresses are RFC 5737 documentation ranges (192.0.2.0/24 = TEST-NET-1,
//! 198.51.100.0/24 = TEST-NET-2, 203.0.113.0/24 = TEST-NET-3), which never route
//! on a real network. There are only three such /24s but four bridge-creating
//! tests, so `full_lifecycle_bridge_tap_nat` reuses TEST-NET-1: safe because the
//! suite is serial and every test deletes its own bridge before creating it, so
//! the two TEST-NET-1 bridges of one run never coexist. Two concurrent runs can
//! hold same-subnet bridges at once, which the kernel allows: each bridge is a
//! separate L2 segment and the tests never route between them.

use std::net::Ipv4Addr;
use std::process::Command;

/// A bridge or TAP name unique to this test process, so two runs of the suite
/// on one host never touch each other's kernel state. `tag` is at most four
/// characters, which keeps the name within the 15-character interface limit
/// for any Linux pid (at most seven digits).
fn run_name(tag: &str) -> String {
    let name = format!("hk{}{tag}", std::process::id());
    assert!(
        tag.len() <= 4 && name.len() <= 15,
        "{name} exceeds the interface name limit"
    );
    name
}

fn cmd_output(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{cmd} failed to execute: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    format!("{stdout}{stderr}")
}

fn interface_exists(name: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", name])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn interface_has_address(name: &str, addr: &str) -> bool {
    let output = cmd_output("ip", &["addr", "show", name]);
    output.contains(addr)
}

fn interface_has_master(tap: &str, bridge: &str) -> bool {
    let output = cmd_output("ip", &["link", "show", tap]);
    output.contains(&format!("master {bridge}"))
}

fn ip_forward_enabled() -> bool {
    let output = cmd_output("sysctl", &["net.ipv4.ip_forward"]);
    output.contains("= 1")
}

fn nft_table_exists(bridge: &str) -> bool {
    let table = husker_net::nft_table_for_bridge(bridge);
    Command::new("nft")
        .args(["list", "table", "ip", &table])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn nft_table_output(bridge: &str) -> String {
    let table = husker_net::nft_table_for_bridge(bridge);
    cmd_output("nft", &["list", "table", "ip", &table])
}

fn nft_egress_table_output(bridge: &str) -> String {
    let table = format!("{}_egress", husker_net::nft_table_for_bridge(bridge));
    cmd_output("nft", &["list", "table", "bridge", &table])
}

// ── Bridge lifecycle ─────────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn bridge_create_and_delete() {
    let bridge = &run_name("t0");

    // Clean up from any prior failed run
    let _ = husker_net::delete_bridge(bridge).await;

    // Create bridge
    husker_net::create_bridge(bridge, Ipv4Addr::new(192, 0, 2, 1), 24)
        .await
        .expect("create_bridge should succeed");

    // Verify: interface exists, is up, has correct address
    assert!(interface_exists(bridge), "bridge interface should exist");
    assert!(
        interface_has_address(bridge, "192.0.2.1/24"),
        "bridge should have gateway address"
    );

    // Verify bridge type
    let output = cmd_output("ip", &["-d", "link", "show", bridge]);
    assert!(
        output.contains("bridge"),
        "interface should be bridge type: {output}"
    );

    // Delete bridge
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge should succeed");

    assert!(
        !interface_exists(bridge),
        "bridge should not exist after delete"
    );
}

// ── TAP lifecycle ────────────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn tap_create_and_delete() {
    let tap = &run_name("t1");

    // Clean up from any prior failed run
    let _ = husker_net::delete_tap(tap).await;

    husker_net::create_tap(tap)
        .await
        .expect("create_tap should succeed");

    assert!(interface_exists(tap), "TAP should exist after creation");

    // Verify it's a tap device
    let output = cmd_output("ip", &["-d", "link", "show", tap]);
    assert!(
        output.contains("tun"),
        "should be a TUN/TAP device: {output}"
    );

    husker_net::delete_tap(tap)
        .await
        .expect("delete_tap should succeed");

    assert!(!interface_exists(tap), "TAP should not exist after delete");
}

// ── TAP attached to bridge ───────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn tap_attaches_to_bridge() {
    let bridge = &run_name("t2");
    let tap = &run_name("t3");

    // Clean up from any prior failed run
    let _ = husker_net::delete_tap(tap).await;
    let _ = husker_net::delete_bridge(bridge).await;

    // Create bridge and TAP
    husker_net::create_bridge(bridge, Ipv4Addr::new(198, 51, 100, 1), 24)
        .await
        .expect("create_bridge");
    husker_net::create_tap(tap).await.expect("create_tap");

    // Attach TAP to bridge
    husker_net::attach_to_bridge(tap, bridge)
        .await
        .expect("attach_to_bridge");

    assert!(
        interface_has_master(tap, bridge),
        "TAP should be a slave of the bridge"
    );

    // Verify deleting TAP removes it from bridge
    husker_net::delete_tap(tap).await.expect("delete_tap");
    assert!(!interface_exists(tap), "TAP should be gone");

    // Bridge should still exist
    assert!(
        interface_exists(bridge),
        "bridge should survive TAP deletion"
    );

    // Cleanup
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge");
}

// ── Multiple TAPs on one bridge ──────────────────────────────────────

#[tokio::test]
#[ignore]
async fn multiple_taps_on_bridge() {
    let bridge = &run_name("t4");
    let taps = [run_name("t5"), run_name("t6"), run_name("t7")];

    // Cleanup
    for tap in &taps {
        let _ = husker_net::delete_tap(tap).await;
    }
    let _ = husker_net::delete_bridge(bridge).await;

    husker_net::create_bridge(bridge, Ipv4Addr::new(203, 0, 113, 1), 24)
        .await
        .expect("create_bridge");

    for tap in &taps {
        husker_net::create_tap(tap).await.expect("create_tap");
        husker_net::attach_to_bridge(tap, bridge)
            .await
            .expect("attach_to_bridge");
    }

    // All TAPs should be bridge slaves
    for tap in &taps {
        assert!(
            interface_has_master(tap, bridge),
            "{tap} should be slave of {bridge}"
        );
    }

    // Delete middle TAP — others should remain attached
    husker_net::delete_tap(&taps[1]).await.expect("delete_tap");
    assert!(interface_has_master(&taps[0], bridge));
    assert!(!interface_exists(&taps[1]));
    assert!(interface_has_master(&taps[2], bridge));

    // Cleanup
    husker_net::delete_tap(&taps[0]).await.expect("delete_tap");
    husker_net::delete_tap(&taps[2]).await.expect("delete_tap");
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge");
}

// ── nftables rules ───────────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn nftables_init_and_cleanup() {
    let bridge = &run_name("n0");

    // Clean up from prior runs
    let _ = husker_net::cleanup_nat(bridge).await;

    // Initialize NAT with test bridge
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat should succeed");

    assert!(
        nft_table_exists(bridge),
        "husker nftables table should exist"
    );
    assert!(ip_forward_enabled(), "init_nat should enable IP forwarding");

    let output = nft_table_output(bridge);
    assert!(
        output.contains("masquerade"),
        "should have masquerade rule: {output}"
    );
    assert!(
        output.contains("husker:bridge-masq"),
        "masquerade rule should have bridge-masq comment"
    );
    assert!(
        output.contains("husker:bridge-fwd-out"),
        "should have forward-out rule"
    );
    assert!(
        output.contains("husker:bridge-fwd-in"),
        "should have forward-in rule"
    );

    // Verify chain types
    assert!(
        output.contains("type nat hook postrouting"),
        "postrouting chain should exist"
    );
    assert!(
        output.contains("type filter hook forward"),
        "forward chain should exist"
    );
    assert!(
        output.contains("type nat hook prerouting"),
        "prerouting chain should exist"
    );

    // Cleanup
    husker_net::cleanup_nat(bridge).await.expect("cleanup_nat");
    assert!(
        !nft_table_exists(bridge),
        "husker table should be gone after cleanup"
    );
}

#[tokio::test]
#[ignore]
async fn guest_bridge_has_no_ipv6_stack_and_drops_ipv6_frames() {
    let bridge = &run_name("v0");
    let _ = husker_net::cleanup_nat(bridge).await;
    let _ = husker_net::delete_bridge(bridge).await;
    husker_net::create_bridge(bridge, Ipv4Addr::new(192, 0, 2, 1), 24)
        .await
        .expect("create_bridge");
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat");

    let disabled = cmd_output("sysctl", &[&format!("net.ipv6.conf.{bridge}.disable_ipv6")]);
    let addrs = cmd_output("ip", &["-6", "addr", "show", bridge]);
    let rules = nft_egress_table_output(bridge);

    husker_net::cleanup_nat(bridge).await.expect("cleanup_nat");
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge");

    // A kernel without IPv6 has no per-interface key, and there is nothing to
    // disable on it.
    if std::path::Path::new("/proc/sys/net/ipv6").exists() {
        assert!(disabled.contains("= 1"), "bridge keeps IPv6: {disabled}");
    }
    assert!(!addrs.contains("fe80"), "bridge has a link-local: {addrs}");
    assert!(
        rules.contains("hook prerouting priority -400")
            && rules.contains(&format!(
                "ibrname \"{bridge}\" ether type ip6 counter packets 0 bytes 0 drop"
            )),
        "missing IPv6 guard: {rules}"
    );
}

/// A kernel resource the probe created and therefore owns.
enum Owned {
    Netns(String),
    Link(String),
}

/// Two network namespaces stand in for two guests: each is a veth pair whose
/// host end is a port of the bridge, which is what a TAP is to the bridge.
///
/// Names carry the test process id so a leftover from another run can never be
/// adopted, and a resource is registered for cleanup only after its creation
/// succeeded, so a failed setup never deletes something this probe did not make.
struct VlanProbe {
    namespaces: [String; 2],
    owned: Vec<Owned>,
}

/// Runs `args` and returns its combined output, or the output as an error when
/// the command exits non-zero.
fn run_ok(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd} failed to execute: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!("{cmd} {args:?} failed ({}): {text}", out.status))
    }
}

/// The effective `(tx-vlan-offload, rx-vlan-offload)` state of `dev`, read
/// from `ethtool -k` inside `ns` when one is given.
fn vlan_offload_state(ns: Option<&str>, dev: &str) -> Result<(String, String), String> {
    let out = match ns {
        Some(ns) => run_ok("ip", &["netns", "exec", ns, "ethtool", "-k", dev])?,
        None => run_ok("ethtool", &["-k", dev])?,
    };
    let field = |name: &str| {
        out.lines()
            .find_map(|l| l.trim().strip_prefix(name))
            .map(|v| v.split_whitespace().next().unwrap_or("").to_string())
            .ok_or_else(|| format!("no {name} in ethtool -k {dev}: {out}"))
    };
    Ok((field("tx-vlan-offload:")?, field("rx-vlan-offload:")?))
}

impl VlanProbe {
    /// Builds the two guests. `tx_rx_vlan_offload` false makes a guest write
    /// the tag into the frame, as a virtio-net guest without VLAN offload does.
    /// The requested state is read back and a mismatch is an error, so a
    /// rejected setting can never make two iterations test the same mode.
    fn new(bridge: &str, tx_rx_vlan_offload: bool) -> Result<Self, String> {
        let pid = std::process::id();
        let mut probe = Self {
            namespaces: [format!("hkvl{pid}a"), format!("hkvl{pid}b")],
            owned: Vec::new(),
        };
        let want = if tx_rx_vlan_offload { "on" } else { "off" };
        for i in 0..2 {
            let ns = probe.namespaces[i].clone();
            let port = format!("hkvl{pid}p{i}");
            let peer = format!("hkvl{pid}g{i}");
            let last = 10 + i;
            run_ok("ip", &["netns", "add", &ns])?;
            probe.owned.push(Owned::Netns(ns.clone()));
            run_ok(
                "ip",
                &["link", "add", &port, "type", "veth", "peer", "name", &peer],
            )?;
            probe.owned.push(Owned::Link(port.clone()));
            run_ok("ip", &["link", "set", &peer, "netns", &ns])?;
            run_ok("ip", &["link", "set", &port, "master", bridge, "up"])?;
            run_ok("ip", &["-n", &ns, "link", "set", &peer, "up"])?;
            run_ok(
                "ip",
                &[
                    "-n", &ns, "link", "add", "link", &peer, "name", "vl", "type", "vlan", "id",
                    "100",
                ],
            )?;
            run_ok("ip", &["-n", &ns, "link", "set", "vl", "up"])?;
            run_ok("ethtool", &["-K", &port, "txvlan", want, "rxvlan", want])?;
            run_ok(
                "ip",
                &[
                    "netns", "exec", &ns, "ethtool", "-K", &peer, "txvlan", want, "rxvlan", want,
                ],
            )?;
            for (what, state) in [
                (port.as_str(), vlan_offload_state(None, &port)?),
                (peer.as_str(), vlan_offload_state(Some(&ns), &peer)?),
            ] {
                if state != (want.to_string(), want.to_string()) {
                    return Err(format!(
                        "{what} has tx/rx vlan offload {state:?}, wanted {want}"
                    ));
                }
            }
            for (dev, addr) in [
                (peer.as_str(), format!("192.0.2.{last}/24")),
                ("vl", format!("198.51.100.{last}/24")),
            ] {
                run_ok("ip", &["-n", &ns, "addr", "add", &addr, "dev", dev])?;
            }
        }
        // Let the bridge ports leave the learning/listening state.
        std::thread::sleep(std::time::Duration::from_secs(3));
        Ok(probe)
    }

    /// How many of three pings from guest A to `target` were answered. A ping
    /// that fails for any reason other than loss, or prints no summary, is an
    /// error rather than zero replies.
    fn replies(&self, target: &str) -> Result<u32, String> {
        let out = Command::new("ip")
            .args(["netns", "exec", &self.namespaces[0]])
            .args(["ping", "-c", "3", "-W", "1", "-q", target])
            .output()
            .map_err(|e| format!("ping failed to execute: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        // Exit 0 means a reply arrived, 1 means none did; anything else is an error.
        if !matches!(out.status.code(), Some(0 | 1)) {
            return Err(format!(
                "ping {target} failed ({}): {text}{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        text.lines()
            .find(|l| l.contains("packets transmitted"))
            .and_then(|l| l.split(", ").find_map(|f| f.strip_suffix(" received")))
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| format!("no ping summary for {target}: {text}"))
    }
}

impl Drop for VlanProbe {
    fn drop(&mut self) {
        for owned in self.owned.iter().rev() {
            match owned {
                Owned::Netns(ns) => {
                    let _ = cmd_output("ip", &["netns", "del", ns]);
                }
                Owned::Link(link) => {
                    let _ = cmd_output("ip", &["link", "del", link]);
                }
            }
        }
    }
}

/// Packets the bridge's VLAN guard rule has dropped so far.
fn vlan_guard_packets(bridge: &str) -> Result<u64, String> {
    let rules = nft_egress_table_output(bridge);
    rules
        .lines()
        .find(|l| l.contains("ether type { 8021q, 8021ad } counter packets"))
        .and_then(|l| l.split("counter packets ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("no VLAN guard counter: {rules}"))
}

/// One probe iteration: plain IPv4 must be answered 3/3, tagged IPv4 0/3, and
/// the VLAN guard counter must rise while the tagged pings run.
fn vlan_iteration(bridge: &str, offload: bool) -> Result<(), String> {
    let probe = VlanProbe::new(bridge, offload)?;
    let plain = probe.replies("192.0.2.11")?;
    let before = vlan_guard_packets(bridge)?;
    let tagged = probe.replies("198.51.100.11")?;
    let after = vlan_guard_packets(bridge)?;
    if plain != 3 {
        return Err(format!(
            "plain IPv4 got {plain}/3 replies (offload={offload})"
        ));
    }
    if tagged != 0 {
        return Err(format!(
            "VLAN-tagged IPv4 got {tagged}/3 replies across the bridge (offload={offload})"
        ));
    }
    if after <= before {
        return Err(format!(
            "VLAN guard counter did not rise ({before} -> {after}) (offload={offload})"
        ));
    }
    Ok(())
}

#[tokio::test]
#[ignore]
async fn guest_vlan_tagged_frames_are_dropped_while_plain_ipv4_forwards() {
    let bridge = &run_name("v1");
    let _ = husker_net::cleanup_nat(bridge).await;
    let _ = husker_net::delete_bridge(bridge).await;
    husker_net::create_bridge(bridge, Ipv4Addr::new(192, 0, 2, 1), 24)
        .await
        .expect("create_bridge");
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat");
    let _ = cmd_output("modprobe", &["8021q"]);

    // Offloaded tags and inline tags take different paths through the bridge.
    let results: Vec<Result<(), String>> = [true, false]
        .into_iter()
        .map(|offload| vlan_iteration(bridge, offload))
        .collect();

    husker_net::cleanup_nat(bridge).await.expect("cleanup_nat");
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge");

    for result in results {
        if let Err(e) = result {
            panic!("{e}");
        }
    }
}

#[tokio::test]
#[ignore]
async fn per_vm_egress_policy_installs_and_removes_real_nft_rules() {
    let bridge = &run_name("e0");
    let tap = &run_name("e1");
    let _ = husker_net::cleanup_nat(bridge).await;
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat should create the bridge-family policy table");

    husker_net::apply_egress_policy(
        tap,
        bridge,
        Ipv4Addr::new(192, 0, 2, 1),
        &[Ipv4Addr::new(192, 0, 2, 53)],
        &[husker_net::EgressRule {
            destination: Ipv4Addr::new(203, 0, 113, 8),
            protocol: husker_net::EgressProtocol::Tcp,
            port: 443,
        }],
    )
    .await
    .expect("policy should install atomically");
    let observe = |port| async move {
        husker_net::observe_egress(
            tap,
            bridge,
            Ipv4Addr::new(192, 0, 2, 1),
            &[Ipv4Addr::new(192, 0, 2, 53)],
            &[husker_net::EgressRule {
                destination: Ipv4Addr::new(203, 0, 113, 8),
                protocol: husker_net::EgressProtocol::Tcp,
                port,
            }],
        )
        .await
    };
    let sample = observe(443).await.expect("live policy must match");
    assert_eq!(sample.denied_packets, 0);
    assert!(
        observe(8443).await.is_err(),
        "different allow rule must not verify"
    );

    let output = nft_egress_table_output(bridge);
    assert!(
        output.contains("hook input"),
        "missing input hook: {output}"
    );
    assert!(
        output.contains("hook forward"),
        "missing forward hook: {output}"
    );
    assert!(
        output.contains(&format!("iifname \"{tap}\"")),
        "policy is not TAP-keyed: {output}"
    );
    // nft lists the statement with the `meta` keyword on both sides of the
    // assignment: `meta mark set meta mark | 0x80000000 accept`.
    assert!(
        output.contains("203.0.113.8 tcp dport 443")
            && output.contains("meta mark set meta mark | 0x80000000 accept"),
        "missing allow rule: {output}"
    );
    assert!(
        output.contains(&format!("husker-egress:{tap}:default-deny")),
        "missing deny rule: {output}"
    );

    husker_net::remove_egress_policy(tap, bridge)
        .await
        .expect("policy removal should succeed");
    assert!(
        observe(443).await.is_err(),
        "missing rules are not zero denials"
    );
    let output = nft_egress_table_output(bridge);
    assert!(
        !output.contains(&format!("husker-egress:{tap}:")),
        "owned rules survived removal: {output}"
    );

    husker_net::cleanup_nat(bridge)
        .await
        .expect("cleanup should remove both nftables tables");
}

/// Namespaces and links one test owns, removed in reverse order on drop so a
/// failed assertion still leaves the host clean.
struct OwnedNet(Vec<Owned>);

impl Drop for OwnedNet {
    fn drop(&mut self) {
        for owned in self.0.iter().rev() {
            match owned {
                Owned::Netns(ns) => {
                    let _ = cmd_output("ip", &["netns", "del", ns]);
                }
                Owned::Link(link) => {
                    let _ = cmd_output("ip", &["link", "del", link]);
                }
            }
        }
    }
}

/// Adds a namespace guest at `addr` whose veth host end `port` is a bridge
/// port, the role a TAP plays for a real guest.
fn add_guest(
    owned: &mut OwnedNet,
    bridge: &str,
    ns: &str,
    port: &str,
    addr: &str,
) -> Result<(), String> {
    let peer = format!("{port}g");
    run_ok("ip", &["netns", "add", ns])?;
    owned.0.push(Owned::Netns(ns.to_string()));
    run_ok(
        "ip",
        &["link", "add", port, "type", "veth", "peer", "name", &peer],
    )?;
    owned.0.push(Owned::Link(port.to_string()));
    run_ok("ip", &["link", "set", &peer, "netns", ns])?;
    run_ok("ip", &["link", "set", port, "master", bridge, "up"])?;
    run_ok("ip", &["-n", ns, "link", "set", &peer, "up"])?;
    run_ok("ip", &["-n", ns, "addr", "add", addr, "dev", &peer])?;
    Ok(())
}

/// The neighbour entry for `ip` as `ip neigh` prints it (empty when none),
/// read inside `ns` when one is given.
fn neighbour(ns: Option<&str>, dev: &str, ip: &str) -> String {
    match ns {
        Some(ns) => cmd_output("ip", &["-n", ns, "neigh", "show", ip, "dev", dev]),
        None => cmd_output("ip", &["neigh", "show", ip, "dev", dev]),
    }
}

/// Resolves `target` from the host (or from `ns`) by sending one ping and
/// returns the resulting neighbour entry. The ping's own outcome is ignored:
/// a deny-all policy drops the echo reply, but ARP resolution happens first.
fn resolve(ns: Option<&str>, dev: &str, target: &str) -> String {
    let flush = ["neigh", "flush", "to", target, "dev", dev];
    let ping = ["ping", "-c", "1", "-W", "1", "-q", target];
    match ns {
        Some(ns) => {
            let _ = cmd_output("ip", &[&["-n", ns][..], &flush[..]].concat());
            let _ = cmd_output("ip", &[&["netns", "exec", ns][..], &ping[..]].concat());
        }
        None => {
            let _ = cmd_output("ip", &flush);
            let _ = cmd_output(ping[0], &ping[1..]);
        }
    }
    neighbour(ns, dev, target)
}

/// A guest under a deny-all egress policy must still answer the host's ARP
/// probes, or the host's neighbour entry for it fails once it goes stale and
/// return traffic for its allowed connections stalls. Its replies to another
/// guest must stay blocked.
async fn arp_policy_iteration(bridge: &str) -> Result<(), String> {
    let pid = std::process::id();
    let (ns_a, ns_b) = (format!("hkar{pid}a"), format!("hkar{pid}b"));
    let (port_a, port_b) = (format!("hkar{pid}p0"), format!("hkar{pid}p1"));
    let mut owned = OwnedNet(Vec::new());
    add_guest(&mut owned, bridge, &ns_a, &port_a, "192.0.2.10/24")?;
    add_guest(&mut owned, bridge, &ns_b, &port_b, "192.0.2.11/24")?;
    husker_net::apply_egress_policy(&port_a, bridge, Ipv4Addr::new(192, 0, 2, 1), &[], &[])
        .await
        .map_err(|e| format!("apply_egress_policy: {e}"))?;
    // Let the bridge ports leave the learning/listening state.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    let before = husker_net::observe_egress(&port_a, bridge, Ipv4Addr::new(192, 0, 2, 1), &[], &[])
        .await
        .map_err(|e| e.to_string())?;
    let host_view = resolve(None, bridge, "192.0.2.10");
    let peer_view = resolve(Some(&ns_b), &format!("{port_b}g"), "192.0.2.10");
    let after = husker_net::observe_egress(&port_a, bridge, Ipv4Addr::new(192, 0, 2, 1), &[], &[])
        .await
        .map_err(|e| e.to_string())?;
    if before.generation != after.generation || after.denied_packets <= before.denied_packets {
        return Err(format!(
            "expected the guest drop counter to increase: {before:?} {after:?}"
        ));
    }
    husker_net::remove_egress_policy(&port_a, bridge)
        .await
        .map_err(|e| format!("remove_egress_policy: {e}"))?;
    if !host_view.contains("lladdr") {
        return Err(format!(
            "host could not resolve the policed guest: {host_view:?}"
        ));
    }
    if peer_view.contains("lladdr") {
        return Err(format!(
            "a sibling guest resolved the policed guest: {peer_view:?}"
        ));
    }
    Ok(())
}

#[tokio::test]
#[ignore]
async fn egress_policy_admits_arp_replies_to_the_gateway_only() {
    let bridge = &run_name("a0");
    let _ = husker_net::cleanup_nat(bridge).await;
    let _ = husker_net::delete_bridge(bridge).await;
    husker_net::create_bridge(bridge, Ipv4Addr::new(192, 0, 2, 1), 24)
        .await
        .expect("create_bridge");
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat");

    let result = arp_policy_iteration(bridge).await;

    husker_net::cleanup_nat(bridge).await.expect("cleanup_nat");
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge");
    if let Err(e) = result {
        panic!("{e}");
    }
}

// ── Port forwarding ──────────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn port_forward_add_and_remove() {
    let bridge = &run_name("p0");
    let (tap1, tap2) = (run_name("p1"), run_name("p2"));
    let _ = husker_net::cleanup_nat(bridge).await;

    // Init NAT first (creates the table and chains)
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat");

    // Add a port forward
    husker_net::add_port_forward(8080, Ipv4Addr::new(192, 0, 2, 2), 80, &tap1, bridge)
        .await
        .expect("add_port_forward");

    let output = nft_table_output(bridge);
    assert!(output.contains("dnat"), "should have DNAT rule: {output}");
    assert!(
        output.contains(&format!("husker-pf:{tap1}:8080")),
        "DNAT should have comment tag"
    );

    // Add a second port forward
    husker_net::add_port_forward(9090, Ipv4Addr::new(192, 0, 2, 3), 443, &tap2, bridge)
        .await
        .expect("add_port_forward 2");

    // Remove first port forward
    husker_net::remove_port_forward(8080, &tap1, bridge)
        .await
        .expect("remove_port_forward");

    let output = nft_table_output(bridge);
    assert!(
        !output.contains(&format!("husker-pf:{tap1}:8080")),
        "first port forward should be removed"
    );
    assert!(
        output.contains(&format!("husker-pf:{tap2}:9090")),
        "second port forward should remain"
    );

    // Remove all port forwards for the second TAP
    husker_net::remove_all_port_forwards(&tap2, bridge)
        .await
        .expect("remove_all_port_forwards");

    let output = nft_table_output(bridge);
    assert!(
        !output.contains(&format!("husker-pf:{tap2}")),
        "all port forwards of the second TAP should be removed"
    );

    // Cleanup
    husker_net::cleanup_nat(bridge).await.expect("cleanup_nat");
}

// ── Full lifecycle simulation ────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn full_lifecycle_bridge_tap_nat() {
    let bridge = &run_name("l8");
    let (tap1, tap2) = (&run_name("l9"), &run_name("la"));

    // Cleanup from prior runs
    let _ = husker_net::cleanup_nat(bridge).await;
    let _ = husker_net::delete_tap(tap1).await;
    let _ = husker_net::delete_tap(tap2).await;
    let _ = husker_net::delete_bridge(bridge).await;

    // 1. Create allocator
    let alloc = husker_net::IpAllocator::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let gateway = alloc.gateway();
    let prefix_len = alloc.prefix_len();
    assert_eq!(gateway, Ipv4Addr::new(192, 0, 2, 1));

    // 2. Create bridge
    husker_net::create_bridge(bridge, gateway, prefix_len)
        .await
        .expect("create_bridge");
    assert!(interface_exists(bridge));
    assert!(interface_has_address(bridge, "192.0.2.1/24"));

    // 3. Init NAT
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat");

    // 4. Simulate creating VM 1
    let vm1_ip = alloc.allocate().expect("allocate vm1");
    assert_eq!(vm1_ip, Ipv4Addr::new(192, 0, 2, 2));

    husker_net::create_tap(tap1).await.expect("create_tap vm1");
    husker_net::attach_to_bridge(tap1, bridge)
        .await
        .expect("attach vm1");

    // Verify kernel args would be correct
    let netmask = husker_net::prefix_len_to_netmask(prefix_len);
    let kernel_ip = format!("ip={vm1_ip}::{gateway}:{netmask}::eth0:off");
    assert_eq!(kernel_ip, "ip=192.0.2.2::192.0.2.1:255.255.255.0::eth0:off");

    // 5. Simulate creating VM 2
    let vm2_ip = alloc.allocate().expect("allocate vm2");
    assert_eq!(vm2_ip, Ipv4Addr::new(192, 0, 2, 3));

    husker_net::create_tap(tap2).await.expect("create_tap vm2");
    husker_net::attach_to_bridge(tap2, bridge)
        .await
        .expect("attach vm2");

    // Both TAPs attached
    assert!(interface_has_master(tap1, bridge));
    assert!(interface_has_master(tap2, bridge));

    // 6. Add port forwards
    husker_net::add_port_forward(2222, vm1_ip, 22, tap1, bridge)
        .await
        .expect("add pf vm1");
    husker_net::add_port_forward(2223, vm2_ip, 22, tap2, bridge)
        .await
        .expect("add pf vm2");

    let nft_out = nft_table_output(bridge);
    assert!(nft_out.contains(&format!("husker-pf:{tap1}:2222")));
    assert!(nft_out.contains(&format!("husker-pf:{tap2}:2223")));

    // 7. Destroy VM 1
    husker_net::remove_all_port_forwards(tap1, bridge)
        .await
        .expect("remove pf vm1");
    husker_net::delete_tap(tap1).await.expect("delete tap vm1");
    alloc.release(vm1_ip).expect("release vm1 ip");

    // VM 2 still intact
    assert!(interface_has_master(tap2, bridge));
    let nft_out = nft_table_output(bridge);
    assert!(!nft_out.contains(&format!("husker-pf:{tap1}:2222")));
    assert!(nft_out.contains(&format!("husker-pf:{tap2}:2223")));

    // 8. Allocate new VM — should reuse VM 1's IP
    let vm3_ip = alloc.allocate().expect("allocate vm3");
    assert_eq!(vm3_ip, vm1_ip, "should reuse released IP");

    // 9. Destroy VM 2 and cleanup
    husker_net::remove_all_port_forwards(tap2, bridge)
        .await
        .expect("remove pf vm2");
    husker_net::delete_tap(tap2).await.expect("delete tap vm2");
    alloc.release(vm2_ip).expect("release vm2 ip");
    alloc.release(vm3_ip).expect("release vm3 ip");

    // 10. Daemon shutdown
    husker_net::cleanup_nat(bridge).await.expect("cleanup_nat");
    husker_net::delete_bridge(bridge)
        .await
        .expect("delete_bridge");

    // Everything should be clean
    assert!(!interface_exists(bridge));
    assert!(!interface_exists(tap1));
    assert!(!interface_exists(tap2));
    assert!(!nft_table_exists(bridge));
}

// ── init_nat idempotency ─────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn init_nat_is_idempotent() {
    let bridge = &run_name("i0");
    let _ = husker_net::cleanup_nat(bridge).await;

    // First init
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("first init_nat");

    // Second init (should not error — deletes and recreates)
    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("second init_nat should also succeed");

    // Should still have exactly the right rules (no duplicates)
    let output = nft_table_output(bridge);
    let masq_count = output.matches("husker:bridge-masq").count();
    assert_eq!(
        masq_count, 1,
        "should have exactly one masquerade rule, got {masq_count}"
    );

    husker_net::cleanup_nat(bridge).await.expect("cleanup");
}

// ── two-daemon coexistence ───────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn two_bridges_do_not_clobber_each_others_nat() {
    let bridge_a = &run_name("c0");
    let bridge_b = &run_name("c1");
    let (tap_a, tap_b) = (run_name("ca"), run_name("cb"));
    let _ = husker_net::cleanup_nat(bridge_a).await;
    let _ = husker_net::cleanup_nat(bridge_b).await;

    husker_net::init_nat(bridge_a, "198.51.100.0/24", "eth0", None)
        .await
        .expect("init_nat A");
    husker_net::init_nat(bridge_b, "203.0.113.0/24", "eth0", None)
        .await
        .expect("init_nat B");

    husker_net::add_port_forward(18080, Ipv4Addr::new(198, 51, 100, 2), 80, &tap_a, bridge_a)
        .await
        .expect("pf A");
    husker_net::add_port_forward(18081, Ipv4Addr::new(203, 0, 113, 2), 80, &tap_b, bridge_b)
        .await
        .expect("pf B");

    assert!(nft_table_exists(bridge_a), "table A missing");
    assert!(nft_table_exists(bridge_b), "table B missing");
    assert!(
        nft_table_output(bridge_a).contains("18080"),
        "A lost its DNAT"
    );
    assert!(
        nft_table_output(bridge_b).contains("18081"),
        "B lost its DNAT"
    );

    husker_net::cleanup_nat(bridge_a).await.expect("cleanup A");
    assert!(!nft_table_exists(bridge_a), "table A should be gone");
    assert!(nft_table_exists(bridge_b), "table B must survive A cleanup");
    assert!(
        nft_table_output(bridge_b).contains("18081"),
        "B's DNAT must survive"
    );

    husker_net::cleanup_nat(bridge_b).await.expect("cleanup B");
}

// ── guest isolation ──────────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn isolation_installs_deny_carveout_and_host_guard_in_order() {
    let bridge = &run_name("s0");
    let subnet = "192.0.2.0/24";
    let _ = husker_net::cleanup_nat(bridge).await;

    // A private resolver (inside the deny set) must earn a carve-out; a public
    // one must not.
    let policy = husker_net::IsolationPolicy {
        resolvers: vec!["10.0.0.53".parse().unwrap(), "1.1.1.1".parse().unwrap()],
    };
    husker_net::init_nat(bridge, subnet, "eth0", Some(&policy))
        .await
        .expect("init_nat with isolation");

    let output = nft_table_output(bridge);

    // The isolation rules are present.
    assert!(
        output.contains("husker:isolation-deny-private"),
        "deny-private rule missing: {output}"
    );
    assert!(
        output.contains("husker:isolation-dns") && output.contains("10.0.0.53"),
        "private resolver DNS carve-out missing: {output}"
    );
    assert!(
        !output.contains("1.1.1.1"),
        "public resolver must not get a carve-out: {output}"
    );
    assert!(
        output.contains("husker:isolation-host-guard"),
        "host-guard input rule missing: {output}"
    );
    // The high-bit match has two renderings of the same rule: newer nft uses
    // prefix notation (`0x00000000/1` is mask 0x80000000, so `!= 0x00000000/1`
    // means "high bit set"), nft 1.0.9 (Ubuntu 24.04) prints the mask
    // explicitly. Both keep the clear-and-accept statement verbatim.
    assert!(
        output.contains("husker:isolation-explicit-egress")
            && (output.contains("meta mark != 0x00000000/1")
                || output.contains("meta mark & 0x80000000 != 0x00000000"))
            && output.contains("meta mark set meta mark & 0x7fffffff accept"),
        "explicit per-VM egress carve-out missing: {output}"
    );
    assert!(
        output.contains("type filter hook input"),
        "isolation must add an input chain: {output}"
    );

    // Ordering within the forward chain: the DNS carve-out and the deny must
    // both appear before the broad bridge accept, or they are dead rules.
    let dns_at = output.find("husker:isolation-dns").expect("dns rule");
    let deny_at = output
        .find("husker:isolation-deny-private")
        .expect("deny rule");
    let accept_at = output.find("husker:bridge-fwd-out").expect("accept rule");
    assert!(
        dns_at < deny_at && deny_at < accept_at,
        "order must be dns < deny < accept; got dns={dns_at} deny={deny_at} accept={accept_at}\n{output}"
    );

    // cleanup_nat removes the whole table, isolation rules included.
    husker_net::cleanup_nat(bridge).await.expect("cleanup");
    assert!(
        !nft_table_exists(bridge),
        "table should be gone after cleanup"
    );
}

/// Isolation off (the upstream default) must not add any deny/guard rules.
#[tokio::test]
#[ignore]
async fn no_isolation_leaves_forward_open() {
    let bridge = &run_name("s1");
    let _ = husker_net::cleanup_nat(bridge).await;

    husker_net::init_nat(bridge, "192.0.2.0/24", "eth0", None)
        .await
        .expect("init_nat without isolation");

    let output = nft_table_output(bridge);
    assert!(
        !output.contains("isolation"),
        "no isolation rules expected: {output}"
    );
    assert!(
        !output.contains("type filter hook input"),
        "no input chain without isolation: {output}"
    );

    husker_net::cleanup_nat(bridge).await.expect("cleanup");
}

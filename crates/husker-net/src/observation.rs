//! Read both live bridge chains in one nft snapshot.
use super::{
    EgressRule, NetError, egress_comment_prefix, egress_table_for_bridge, run_cmd,
    validate_interface_name,
};
use serde_json::{Value, json};
use std::net::Ipv4Addr;

#[derive(Debug)]
pub struct EgressObservation {
    pub generation: String,
    pub denied_packets: u64,
}

pub async fn observe_egress(
    tap: &str,
    bridge: &str,
    gateway: Ipv4Addr,
    resolvers: &[Ipv4Addr],
    rules: &[EgressRule],
) -> Result<EgressObservation, NetError> {
    validate_interface_name(tap)?;
    validate_interface_name(bridge)?;
    let table = egress_table_for_bridge(bridge);
    let output = run_cmd("nft", &["-j", "list", "table", "bridge", &table]).await?;
    let snapshot: Value = serde_json::from_str(&output).map_err(std::io::Error::other)?;
    verify(&snapshot, tap, gateway, resolvers, rules).ok_or_else(|| NetError::CommandFailed {
        cmd: "verify VM egress".into(),
        message: "live TAP rules or counters unavailable or inconsistent".into(),
    })
}

fn payload(protocol: &str, field: &str, right: Value) -> Value {
    json!({"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":field}},"right":right}})
}

fn verify(
    snapshot: &Value,
    tap: &str,
    gateway: Ipv4Addr,
    resolvers: &[Ipv4Addr],
    rules: &[EgressRule],
) -> Option<EgressObservation> {
    let entries = snapshot.get("nftables")?.as_array()?;
    let prefix = egress_comment_prefix(tap);
    let interface = json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":tap}});
    let mut expected = Vec::new();
    for op in ["request", "reply"] {
        expected.push(vec![
            payload("arp", "operation", json!(op)),
            payload("arp", "daddr ip", json!(gateway)),
            json!({"accept":null}),
        ]);
    }
    for resolver in resolvers {
        for proto in ["udp", "tcp"] {
            expected.push(vec![
                payload("ip", "daddr", json!(resolver)),
                payload(proto, "dport", json!(53)),
                json!({"accept":null}),
            ]);
        }
    }
    for rule in rules {
        let mark = json!({"meta":{"key":"mark"}});
        expected.push(vec![
            payload("ip", "daddr", json!(rule.destination)),
            payload(rule.protocol.nft_name(), "dport", json!(rule.port)),
            json!({"mangle":{"key":mark,"value":{"|":[mark,0x8000_0000u32]}}}),
            json!({"accept":null}),
        ]);
    }
    let mut generation = None;
    let mut denied = 0u64;
    for chain in ["input", "forward"] {
        if !entries.iter().any(|e| {
            e["chain"]["name"] == chain
                && e["chain"]["hook"] == chain
                && e["chain"]["type"] == "filter"
        }) {
            return None;
        }
        // The managed chains contain only per-interface rules. Ignore
        // another TAP only when its first match explicitly selects it.
        let mut rows = entries.iter().filter_map(|e| e.get("rule")).filter(|r| {
            if r["chain"] != chain {
                return false;
            }
            let first = &r["expr"][0]["match"];
            let other_tap = first["op"] == "=="
                && first["left"] == interface["match"]["left"]
                && first["right"]
                    .as_str()
                    .is_some_and(|dev| dev != tap && !dev.contains('*'));
            !other_tap
                || r["comment"]
                    .as_str()
                    .is_some_and(|s| s.starts_with(&prefix))
        });
        for allow in &expected {
            let expr = rows.next()?.get("expr")?.as_array()?;
            if expr.first()? != &interface || &expr[1..] != allow {
                return None;
            }
        }
        let drop = rows.next()?;
        let expr = drop.get("expr")?.as_array()?;
        if expr.len() != 3
            || expr[0] != interface
            || expr[2] != json!({"drop":null})
            || rows.next().is_some()
        {
            return None;
        }
        let id = drop["comment"]
            .as_str()?
            .strip_prefix(&prefix)?
            .strip_prefix("default-deny:")?;
        if id.is_empty()
            || !id.bytes().all(|b| b.is_ascii_digit())
            || generation
                .replace(id)
                .is_some_and(|previous| previous != id)
        {
            return None;
        }
        denied = denied.checked_add(expr[1]["counter"]["packets"].as_u64()?)?;
    }
    Some(EgressObservation {
        generation: generation?.to_owned(),
        denied_packets: denied,
    })
}

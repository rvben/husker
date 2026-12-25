#[cfg(feature = "linux-net")]
use std::collections::BTreeSet;
#[cfg(feature = "linux-net")]
use std::net::IpAddr;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

#[cfg(feature = "linux-net")]
use crate::{CoreError, EgressRuleRequest};

#[cfg(feature = "linux-net")]
const MAX_REQUESTED_EGRESS_RULES: usize = 32;
#[cfg(feature = "linux-net")]
const MAX_RESOLVED_EGRESS_RULES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ResolvedEgressRule {
    /// Time the daemon captured the pin. Legacy policies have no timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub destination: Ipv4Addr,
    pub protocol: String,
    pub port: u16,
}

/// Persisted rules are security state: never reinterpret an unknown protocol
/// or silently discard malformed destinations when rebuilding the firewall.
#[cfg(any(test, feature = "linux-net"))]
pub(crate) fn parse_persisted_rules(
    value: &str,
) -> Result<Vec<ResolvedEgressRule>, crate::CoreError> {
    let corrupt = |message: String| {
        crate::CoreError::State(husker_state::StateError::CorruptData {
            column: "vms.egress_policy",
            message,
        })
    };
    let rules: Vec<ResolvedEgressRule> =
        serde_json::from_str(value).map_err(|error| corrupt(error.to_string()))?;
    if rules.len() > 128
        || rules.iter().any(|rule| {
            !matches!(rule.protocol.as_str(), "tcp" | "udp")
                || rule.port == 0
                || rule.destination.is_unspecified()
                || rule.destination.is_multicast()
                || rule.destination == Ipv4Addr::BROADCAST
        })
    {
        return Err(corrupt("invalid persisted egress rule".into()));
    }
    Ok(rules)
}

/// The nftables form of resolved rules. Both the request resolver and the
/// persisted-rule parser admit only `tcp` and `udp`, so no other protocol
/// reaches this conversion.
#[cfg(feature = "linux-net")]
pub(crate) fn net_rules(rules: &[ResolvedEgressRule]) -> Vec<husker_net::EgressRule> {
    rules
        .iter()
        .map(|rule| husker_net::EgressRule {
            destination: rule.destination,
            protocol: if rule.protocol == "tcp" {
                husker_net::EgressProtocol::Tcp
            } else {
                husker_net::EgressProtocol::Udp
            },
            port: rule.port,
        })
        .collect()
}

/// A live, generation-bound snapshot of the filtered network on one VM.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EgressReport {
    pub vm_id: String,
    pub enforcement: String,
    pub rules: Vec<ResolvedEgressRule>,
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<String>))]
    pub dns_resolvers: Vec<Ipv4Addr>,
    pub observed_at: String,
    pub generation: String,
    pub denied_packets: u64,
}

impl<B: husker_vmm::VmmBackend + 'static> crate::HuskerCore<B> {
    pub async fn egress_report(&self, name: &str) -> Result<EgressReport, crate::CoreError> {
        let _guard = self.vm_name_lock(name).lock_owned().await;
        let vm = self.lookup_vm(name)?;
        #[cfg(feature = "linux-net")]
        if let (Some(tap), Some(policy)) = (vm.tap_device.as_deref(), vm.egress_policy.as_deref())
            && vm.state == crate::VmLifecycleState::Running
        {
            let rules = parse_persisted_rules(policy)?;
            let dns_resolvers = self.egress_resolvers();
            let observed_at = crate::format_timestamp(jiff::Timestamp::now());
            let observation = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                husker_net::observe_egress(
                    tap,
                    &self.bridge_name,
                    self.ip_allocator.gateway(),
                    &dns_resolvers,
                    &net_rules(&rules),
                ),
            )
            .await
            .map_err(|_| CoreError::Io("egress observation timed out".into()))??;
            return Ok(EgressReport {
                vm_id: vm.id.to_string(),
                enforcement: "pinned_ipv4".into(),
                rules,
                dns_resolvers,
                observed_at,
                generation: observation.generation,
                denied_packets: observation.denied_packets,
            });
        }
        Err(crate::CoreError::InvalidState {
            name: name.to_owned(),
            actual: format!("{} {}", vm.state, vm.network),
            expected: "a running VM with filtered networking".into(),
        })
    }
}

#[cfg(test)]
mod persisted_tests {
    use super::*;

    #[test]
    fn rejects_corrupt_security_state_and_preserves_deny_all() {
        assert!(parse_persisted_rules("[]").unwrap().is_empty());
        for value in [
            "null",
            "{}",
            r#"[{"destination":"203.0.113.8","protocol":"sctp","port":443}]"#,
            r#"[{"destination":"0.0.0.0","protocol":"tcp","port":443}]"#,
            r#"[{"destination":"203.0.113.8","protocol":"tcp","port":0}]"#,
        ] {
            assert!(parse_persisted_rules(value).is_err(), "accepted {value}");
        }
    }
}

#[cfg(feature = "linux-net")]
pub(crate) async fn resolve_egress_rules(
    requested: &[EgressRuleRequest],
) -> Result<Vec<ResolvedEgressRule>, CoreError> {
    if requested.len() > MAX_REQUESTED_EGRESS_RULES {
        return Err(CoreError::InvalidArgument(format!(
            "egress accepts at most {MAX_REQUESTED_EGRESS_RULES} destination rules"
        )));
    }

    let mut resolved = BTreeSet::new();
    let captured = crate::format_timestamp(jiff::Timestamp::now());
    for (index, rule) in requested.iter().enumerate() {
        let path = format!("egress[{index}]");
        let host = validate_host(&rule.host)
            .map_err(|message| CoreError::InvalidArgument(format!("{path}.host {message}")))?;
        if rule.port == 0 {
            return Err(CoreError::InvalidArgument(format!(
                "{path}.port must be between 1 and 65535"
            )));
        }
        let protocol = rule.protocol.to_ascii_lowercase();
        if protocol != "tcp" && protocol != "udp" {
            return Err(CoreError::InvalidArgument(format!(
                "{path}.protocol must be tcp or udp"
            )));
        }

        let (addresses, hostname) = if let Ok(ip) = host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(ip) => (vec![ip], None),
                IpAddr::V6(_) => {
                    return Err(CoreError::InvalidArgument(format!(
                        "{path}.host must resolve to IPv4; IPv6 egress is not supported"
                    )));
                }
            }
        } else {
            let lookup = tokio::net::lookup_host((host.as_str(), rule.port))
                .await
                .map_err(|error| {
                    CoreError::InvalidArgument(format!(
                        "{path}.host could not be resolved: {error}"
                    ))
                })?;
            let addresses = lookup
                .filter_map(|address| match address.ip() {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            (addresses, Some(host.clone()))
        };
        if addresses.is_empty() {
            return Err(CoreError::InvalidArgument(format!(
                "{path}.host resolved to no IPv4 addresses"
            )));
        }
        for destination in addresses {
            if destination.is_unspecified()
                || destination.is_multicast()
                || destination == Ipv4Addr::BROADCAST
            {
                return Err(CoreError::InvalidArgument(format!(
                    "{path}.host resolved to non-unicast address {destination}"
                )));
            }
            resolved.insert(ResolvedEgressRule {
                resolved_at: Some(captured.clone()),
                host: hostname.clone(),
                destination,
                protocol: protocol.clone(),
                port: rule.port,
            });
            if resolved.len() > MAX_RESOLVED_EGRESS_RULES {
                return Err(CoreError::InvalidArgument(format!(
                    "egress resolves to more than {MAX_RESOLVED_EGRESS_RULES} concrete destinations"
                )));
            }
        }
    }
    Ok(resolved.into_iter().collect())
}

#[cfg(feature = "linux-net")]
fn validate_host(value: &str) -> Result<String, &'static str> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() {
        return Err("is required");
    }
    if value.len() > 253 {
        return Err("must be at most 253 bytes");
    }
    if value.contains("://") || value.contains('/') || value.contains('*') {
        return Err("must be a hostname or IP address without a scheme, path, or wildcard");
    }
    if value.chars().any(|character| {
        character.is_control() || character.is_whitespace() || !character.is_ascii()
    }) {
        return Err("must contain only printable ASCII hostname characters");
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(value.to_string());
    }
    if value.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err("is not a valid DNS hostname");
    }
    Ok(value.to_ascii_lowercase())
}

#[cfg(all(test, feature = "linux-net"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_and_deduplicates_literal_destinations() {
        let resolved = resolve_egress_rules(&[
            EgressRuleRequest {
                host: "203.0.113.8".into(),
                port: 443,
                protocol: "tcp".into(),
            },
            EgressRuleRequest {
                host: "203.0.113.8".into(),
                port: 443,
                protocol: "TCP".into(),
            },
        ])
        .await
        .unwrap();

        assert_eq!(resolved.len(), 1);
        assert!(resolved[0].resolved_at.is_some());
        assert_eq!(
            parse_persisted_rules(&serde_json::to_string(&resolved).unwrap()).unwrap(),
            resolved
        );
        assert_eq!(
            resolved[0].destination,
            "203.0.113.8".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(resolved[0].protocol, "tcp");
        assert_eq!(resolved[0].host, None);
    }

    #[tokio::test]
    async fn preserves_normalized_hostname_with_every_resolved_destination() {
        let resolved = resolve_egress_rules(&[EgressRuleRequest {
            host: "LOCALHOST.".into(),
            port: 443,
            protocol: "tcp".into(),
        }])
        .await
        .unwrap();

        assert!(!resolved.is_empty());
        assert!(resolved.iter().all(|rule| {
            rule.host.as_deref() == Some("localhost")
                && rule.destination.is_loopback()
                && rule.protocol == "tcp"
                && rule.port == 443
        }));
    }

    #[test]
    fn persisted_rules_without_a_hostname_remain_compatible() {
        let rule: ResolvedEgressRule = serde_json::from_value(serde_json::json!({
            "destination": "203.0.113.8",
            "protocol": "tcp",
            "port": 443
        }))
        .unwrap();

        assert_eq!(rule.host, None);
    }

    #[tokio::test]
    async fn rejects_urls_wildcards_and_unsupported_protocols() {
        for host in ["https://example.com", "*.example.com", "example.com/path"] {
            let error = resolve_egress_rules(&[EgressRuleRequest {
                host: host.into(),
                port: 443,
                protocol: "tcp".into(),
            }])
            .await
            .unwrap_err();
            assert!(error.to_string().contains("hostname or IP address"));
        }
        let error = resolve_egress_rules(&[EgressRuleRequest {
            host: "203.0.113.8".into(),
            port: 53,
            protocol: "sctp".into(),
        }])
        .await
        .unwrap_err();
        assert!(error.to_string().contains("must be tcp or udp"));
    }

    #[tokio::test]
    async fn rejects_non_unicast_and_zero_port() {
        for host in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            let error = resolve_egress_rules(&[EgressRuleRequest {
                host: host.into(),
                port: 443,
                protocol: "tcp".into(),
            }])
            .await
            .unwrap_err();
            assert!(error.to_string().contains("non-unicast"));
        }
        let error = resolve_egress_rules(&[EgressRuleRequest {
            host: "203.0.113.8".into(),
            port: 0,
            protocol: "tcp".into(),
        }])
        .await
        .unwrap_err();
        assert!(error.to_string().contains("between 1 and 65535"));
    }
}

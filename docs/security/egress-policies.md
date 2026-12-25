# Per-VM egress policies

Linux API clients can give one VM a narrow outbound network boundary. A policy
is opt-in and default-deny: traffic not needed for the configured gateway and
DNS resolvers, or not named by an allow rule, is dropped.

```json
{
  "name": "werkt-run-01",
  "rootfs_path": "python:3.13-alpine",
  "network": "filtered",
  "egress": [
    { "host": "api.github.com", "port": 443, "protocol": "tcp" },
    { "host": "ntfy.example.net", "port": 443, "protocol": "tcp" }
  ]
}
```

`filtered` and a non-empty `egress` list must appear together. Do not send the
rules with `network: nat`: Husker rejects that combination. The separate wire
value also makes the capability fail closed against older daemons, which do not
recognize `filtered`.

## Enforcement model

- Hostnames resolve before VM resources are allocated. Only their current IPv4
  answers are installed; DNS changes do not widen a running VM's access.
- Rules match the kernel-provided ingress TAP, not a guest-controlled source IP.
- Each allow entry is an exact IPv4 destination, TCP or UDP protocol, and port.
- DNS is admitted only to the daemon's configured IPv4 resolvers on port 53.
- ARP is admitted only for the configured gateway. Other layer-2 traffic and
  IPv6 are denied. The husker bridge also drops all guest IPv6 frames and all
  VLAN-tagged frames for every guest, filtered or not, and carries no host IPv6
  address.
- Input and forwarding rules are replaced atomically in nftables before guest
  boot. The concrete policy is persisted and reconciled at daemon startup.
- Forked VMs inherit the source VM's pinned policy. A source without a policy
  can be forked with `filtered` rules of its own or with `none`; a source with
  one cannot be given a different policy at fork time.

The request accepts at most 32 entries and at most 128 resolved concrete rules.
Wildcards, URLs, CIDRs, port zero, IPv6-only destinations, and non-unicast IPv4
addresses are rejected. Use `network: "none"` when a job needs no network.

## Limits

This is destination filtering, not application-layer authorization. An allowed
server can still proxy traffic or change behavior, and TLS identity remains the
guest application's responsibility. DNS answers are intentionally pinned for
the VM lifetime, so long-running guests may need recreation after an upstream
address change. The feature requires Linux host networking; Apple VZ cannot
enforce it and rejects the request.

## Inspect a running filter

Use `GET /v1/vms/{name}/egress` on a Linux worker. The existing VM
`network` field describes the underlying attachment. A filtered VM uses
NAT and carries a separate policy.

A successful response binds `vm_id` and `enforcement: "pinned_ipv4"` to
the saved `rules`, `dns_resolvers` and a host observation. The worker reads
both bridge chains from one nftables snapshot, checks the TAP, gateway,
resolver and destination rules in order, and requires a final counted drop
in each chain. The response describes those managed chains only. Other
routing and host firewall rules can still prevent a connection.

Each rule includes its IPv4 destination, transport and port. A DNS pin also
includes the original hostname. `resolved_at` records when resolution
started and stays with inherited pins across restarts and forks. Older pins
lack this field. `observed_at` records when the worker sampled the firewall.

`denied_packets` sums both default-drop packet counters. Retries count
separately. This excludes drops by other guards, including the bridge IPv6
guard. Compare two samples only if `vm_id` and `generation` match and the
counter has not decreased. Reinstalling a filter creates a new generation.

The route returns 404 for a missing VM and 409 without a running filtered
VM. A failed firewall read or an inconsistent rule set returns an error.
Consumers must treat such a sample as unavailable.

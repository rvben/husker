# Performance Baselines and SLOs

## Baseline test

- Test: `cargo test -p husker-api --test perf_baseline -- --nocapture`
- Hardware-backed test: `runtime_performance_baseline` in
  `crates/husker/tests/e2e.rs`; it runs nightly through the isolated privileged
  E2E workflow.
- Current sample (microseconds):
  - health p95: 89
  - health p99: 121
  - list p95: 61
  - list p99: 121

## CI SLO thresholds

- health p95 <= 75,000 us
- health p99 <= 125,000 us
- list p95 <= 75,000 us
- list p99 <= 125,000 us

These thresholds are intentionally conservative for hosted CI stability and intended to catch large regressions.

## Runtime SLO thresholds

The hardware-backed baseline boots a real Firecracker guest and covers the
entire lifecycle, agent, WebSocket, PTY, serial-capture, and HTTP paths:

- cold create through agent readiness < 30 s
- exec p95 over 10 samples < 5 s
- streamed exec produces bytes before the command exits
- interactive shell prompt < 5 s
- serial-log response containing a 64 KiB guest payload < 5 s
- VM destroy < 10 s

These are broad regression ceilings for shared runners. The test prints the
observed values on every run so trends can be tightened separately without
turning normal host variance into flakes.

## Boot latency

Measure guest-side, not wall-clock. `husker job <img> -- cat /proc/uptime` reports
how long the guest had been running when the command executed; the remainder of the
wall clock is transport, rootfs clone, VMM setup and teardown. Wall clock over a
remote (SSH) transport varies by a second or more between runs on an idle host, so
**wall clock cannot detect a regression of this size; guest uptime can** (it holds
to about +/-0.04s across reps).

Reference sample, an Intel N100 host (16GB, NVMe, XFS data dir, Firecracker),
`--cpus 2 --memory 2048`, median of 5:

| | guest uptime at exec | kernel to `/init` | userspace |
|---|---|---|---|
| 0.4.36 (before probe suppression) | 1.83s | ~1.05s | ~0.77s |
| with `LEGACY_PROBE_SUPPRESSION` | **0.60s** | ~0.56s | ~0.14s |

Rootfs size does not affect boot: 0.32GB and 2.21GB images both land within noise
of each other, because the data dir is reflink-capable and clones are O(1). Do not
"optimise" clone cost without re-measuring on the target filesystem.

Regression guards: `direct_kernel_base_args_suppresses_legacy_hardware_probes`
(husker-core) and `default_boot_args_suppress_legacy_hardware_probes` (husker-vmm).
Both fail if the suppression tokens are dropped from a cmdline builder.

## Pool checkout to first application response

Run `HUSKER_RUN_POOL_E2E=1 make test-pool-e2e-gated` on a Linux KVM host.
The guest starts a request/reply service after a four-second delay. Each trial
ends its latency measurement when the service replies to that trial's unique
request. Throughput includes VM teardown and excludes one-time template creation.

A November 2026 run used the gate's debug build of Husker, Firecracker 1.16.0,
four AMD Ryzen 5 2400G host vCPUs, 5.8 GiB of host RAM and ext4 storage. Each guest used one vCPU and 128 MiB.
The pool ran a service round trip before capture and after each restore.

| Concurrent requests | Trials per mode | Cold p95 | Pool p95 | Cold jobs/min | Pool jobs/min |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 3 | 8.57 s | 0.62 s | 7.6 | 74.1 |
| 2 | 6 | 9.46 s | 1.29 s | 12.8 | 82.2 |

All 18 requests succeeded. There were three batches per setting, so the reported
nearest-rank p95 is the slowest observation in each group. At concurrency two,
host-wide full I/O stall time totaled 3.71 s over the cold run and 0.54 s over
the pool run. Available memory stayed above 2.9 GiB across all four runs.
The gate prints raw first-response times, errors, storage headroom and pressure
counters so other hosts and workloads can be compared on their own terms.

## Runtime observability

- `/v1/metrics` exposes:
  - request/error/rate-limit counters
  - exec/file/shell counters
  - VM gauges and API uptime

## Expansion backlog

- Automate the boot-latency sample above (currently measured by hand).
- Extend the short pool concurrency benchmark to sustained load on larger hosts.
- Investigate the remaining ~0.56s of kernel boot: the guest kernel still compiles
  in `CONFIG_SERIO_I8042`, `e100`, `e1000`, `e1000e`, `sky2`, `agpgart` and 9p,
  none of which a Firecracker guest can use.

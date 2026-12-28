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

## Pool snapshot and read-ahead experiment

Run `make bench-pool` as root on an idle x86-64 Linux KVM host with Firecracker
1.16 or later, Python 3.10+, debugfs, iproute2, nftables and unshare. Use a
disk-backed temporary directory with several GiB free. The target builds the
optimized deploy profile with `husker-vmm/pool-bench`, verifies the pinned
guest images and runs a disposable daemon in private PID, mount and network
namespaces. `make test-pool-bench` checks the measurement helpers separately.

A fresh tracked template can use its first Firecracker `Diff` as a standalone
memory image. Before timing, the harness takes a Diff and two
consecutive Fulls while the same guest remains paused. It reports both sets
of differing offsets. If the Fulls differ on more than one page, or the Diff
differs outside that page or at more bytes than the control, the run stops.
Any difference leaves byte equality unproven. Two simultaneous siblings must
each verify an 8 MiB random tmpfs file against the original checksum and
answer a unique request. Only the named test template enables tracking.
Ordinary builds, retries and captures of restored or forked guests always
use full snapshots. Never overlay a first Diff on an old file.

Four rounds alternate capture order. Each 512 MiB template boots the delayed
request/reply service used by the pool gate. Capture rows report total pool
creation time (including readiness), Firecracker request time, zero-page scan
time, writes charged to the VMM by Linux and final allocated disk bytes.
A Diff skips the scan, so it can retain allocated pages containing only zeros.

For each template, one untimed checkout trains the read-ahead experiment.
The observed cache footprint includes kernel read-ahead. The harness advises
up to 32 MiB of those ranges in file order, in pieces of at most 128 KiB.
It checks residency in an untimed pass. Before each timed batch it verifies
that the snapshot memory file alone is fully cached or fully evicted. The
root disk and system-wide caches are left alone.

Each batch row reports the requested hint bytes, concurrency, initial cache
state and one sample per clone. The clock starts before issuing any advice
and ends at each unique application reply. Name-lock wait includes both
the template and the fresh member name. The harness samples private dirty,
private clean and anonymous memory while all siblings are alive. These
categories overlap. Clean file pages can become shared between siblings.
Compare like widths and cache states, using the last reply for batch latency.
Only use complete runs with 8 captures, 64 timed batches and 96 replies.

### December 2026 measurements

On 2026-12-28 the experiment ran on nested KVM with four Ryzen 5 2400G
vCPUs, 5.8 GiB of RAM, ext4 and Firecracker 1.16.2. The root disk required
a full copy per checkout. The guest used one vCPU. These medians describe
four fresh templates per capture mode.

| Metric | Full with zero-page scan | First Diff |
| --- | ---: | ---: |
| Firecracker capture | 1,711 ms | 177 ms |
| Zero-page scan | 261 ms | Skipped |
| Capture plus scan, measured per trial | 1,922 ms | 177 ms |
| Total pool creation | 10.05 s | 7.98 s |
| VMM writes | 512.0 MiB | 65.4 MiB |
| Final disk allocation | 56.9 MiB | 65.3 MiB |

Both restored siblings verified the payload. The Diff and subsequent Full
differed at three bytes on one page. Two successive Fulls also differed at
three bytes on that page. This leaves the page unresolved. Keep first Diff
experimental. The saved writes came with a larger final allocation.

All 96 timed requests succeeded. The table pools the two capture modes.
Each row compares eight paired batches. Times are median last replies,
including the cost of issuing 32 MiB of hints.

| Snapshot cache | Concurrent requests | No hints | Read-ahead | Faster with hints |
| --- | ---: | ---: | ---: | ---: |
| Cold | 1 | 784 ms | 613 ms | 8 of 8 |
| Cold | 2 | 1,078 ms | 903 ms | 7 of 8 |
| Warm | 1 | 670 ms | 595 ms | 5 of 8 |
| Warm | 2 | 1,270 ms | 1,222 ms | 4 of 8 |

At width two the second warm batch won every pair regardless of hints.
There is no consistent warm-cache benefit here. Across all width-two
batches, the median longer wait for the name locks was 359 ms. Median
private dirty memory per clone ranged from 3.1 to 3.7 MiB across the
settings. Recheck on reflink storage and a representative application
before considering automatic read-ahead.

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

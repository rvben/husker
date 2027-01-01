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

Run `make bench-pool` as root on an idle x86-64 Linux KVM host with
Firecracker 1.16.2, its matching `snapshot-editor`, Python 3.10+, debugfs,
iproute2, nftables and unshare. Set `HUSKER_SNAPSHOT_EDITOR` to the editor's
absolute path if it is outside PATH or has a versioned filename. Set
`TMPDIR` to disk-backed storage on the filesystem being evaluated. The
target builds the optimized deploy profile with `husker-vmm/pool-bench`,
verifies the pinned guest images and runs a disposable daemon in private
PID, mount and network namespaces. Run `make test-pool-bench` to check the
measurement helpers separately.

Before timing, the harness takes the first tracked Diff and two consecutive
Full snapshots while the guest remains paused. Firecracker's
[vsock save path](https://github.com/firecracker-microvm/firecracker/blob/v1.16.2/src/vmm/src/devices/virtio/vsock/device.rs#L458-L466)
consumes one event descriptor per save. The harness decodes the event queue
from each VM state and predicts the reset payload, used index, descriptor ID
and length from the earlier guest memory. It applies those writes to a private
mapping, compares every byte with the next capture and rejects any other
difference. It reports the original changed offsets separately. This check
assumes a contiguous x86 guest below the MMIO gap.

Two concurrent siblings must verify an 8 MiB random tmpfs file against the
original checksum and answer unique requests after a cold restore. Set
`HUSKER_BENCH_STRESS=1` for an additional 1,536 MiB guest with a 256 MiB
payload and three successive pairs of cold restores. The same option adds a
512 MiB guest with a 384 MiB payload. Each restored sibling must report
at most 128 MiB available in `/proc/meminfo`. Allow at least 8 GiB
of temporary disk space for this run. Only the named test template enables
tracking. Ordinary builds, retries and captures of restored or forked guests
always use full snapshots. Never overlay a first Diff on an old file.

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

Both restored siblings verified the payload. Each comparison found three
changed bytes on the same page. The offsets match the vsock used-ring writes
verified on bare metal below. First Diff remains experimental. It reduced
writes but left a larger final allocation.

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
settings.

### Bare-metal checks on 2026-12-28

The same fixture ran on an Intel N100 with four cores, 15.4 GiB of RAM,
Firecracker 1.16.2 and reflink-enabled XFS on a loop device. These are
observations from a shared host. The baseline completed 96 timed requests.
Host I/O varied enough that the four Diff capture times ranged from 169 ms
to 2.60 s. Median writes were 512.0 MiB for Full and 65.4 MiB for Diff.
Final allocations were 57.0 MiB and 65.4 MiB, respectively.

| Snapshot cache | Concurrent requests | No hints | Read-ahead | Faster with hints |
| --- | ---: | ---: | ---: | ---: |
| Cold | 1 | 112 ms | 107 ms | 6 of 8 |
| Cold | 2 | 143 ms | 156 ms | 1 of 8 |
| Warm | 1 | 95 ms | 97 ms | 3 of 8 |
| Warm | 2 | 137 ms | 151 ms | 4 of 8 |

Cache temperature alone is a poor trigger for automatic read-ahead.
Even cold concurrent requests usually took longer with hints. The median
longer lock wait for a pair was about 38 ms on this host.

For both guest sizes, the only differing bytes were the low bytes of the
used index, descriptor ID and four-byte length. Two successive Fulls
advanced to the next slot. In a separate control without vsock, both
comparisons were byte-identical. All six cold restores of the larger
guest verified their checksums. Both 512 MiB siblings holding a 384 MiB
payload verified it with about 58 MiB of guest memory available.

In a separate recovery drill, a 1,536 MiB guest held a 512 MiB random file
in tmpfs. The daemon was killed while Firecracker was writing its first
Diff, before the suspend manifest existed. On restart the slot was gone,
the guest was stopped and resume returned HTTP 409. A new guest with the
same name completed a suspend, resume and command round trip.

### Comparing fork preparation

Two runs alternated the optimized binaries against one persisted 512 MiB
Full template per run. Each of eight blocks ran both binaries, reversing
their order every block. After an untimed pair, each binary handled three
cold pairs and three warm pairs with no hints. The table shows medians of
the longer lock wait and the later application reply in each pair.

| Run | Cache | Lock wait before | Lock wait after | Last reply before | Last reply after | Faster replies after |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Shared | Cold | 61.1 ms | 61.1 ms | 200.3 ms | 202.2 ms | 10 of 24 |
| Shared | Warm | 62.3 ms | 58.0 ms | 194.1 ms | 185.5 ms | 21 of 24 |
| Quieter | Cold | 41.1 ms | 40.5 ms | 149.3 ms | 148.3 ms | 14 of 24 |
| Quieter | Warm | 40.4 ms | 38.9 ms | 143.5 ms | 142.9 ms | 13 of 24 |

The repeat began with no other Firecracker guests. The larger warm gain
did not repeat. Across both cache states in the quieter run, median lock
wait fell from 41.0 to 39.6 ms and the last reply from 147.0 to 146.2 ms.
Expect a small reduction in contention on this filesystem.

Disk cloning overlaps TAP preparation. The source stays locked during
cloning and snapshot load because its disk path can temporarily point at
another fork's clone. Successful forks release it after restoring the
alias and saving recovery state, before vCPU resume. An ambiguous load
retains the lock until the backend confirms cleanup.

### Workload trials

Four rounds per workload alternated cold and warm starts of a single clone,
with and without the same trained hints. Each used a fresh Full template
and one vCPU. The timer covered advice, checkout and execution through a
verified result. The root disk remained under normal Linux caching. These
are small offline tasks, and concurrent disk activity varied.

- Python serialized and parsed 10,000 integers and checked their sum.
- A detached session wrote a Python module and two tests, ran the tests
  and returned a success marker through the session events endpoint. This
  exercises the execution part of a coding session without a model call.
- Cargo built a dependency-free Rust project offline. The guest ran the
  binary and checked its output.
- Firefox opened a local page on an Xvfb desktop. The test read the
  framebuffer until it saw both colors produced by the page's timer.

The following medians measure time to verified completion in milliseconds
on the optimized build. Each cell represents four runs. Firefox used
1,536 MiB of guest RAM and the other workloads used 768 MiB.

| Workload | Cold | Cold with hints | Warm | Warm with hints |
| --- | ---: | ---: | ---: | ---: |
| Python | 356 | 347 | 316 | 325 |
| Detached session | 729 | 770 | 694 | 673 |
| Cargo | 1,154 | 1,235 | 1,077 | 1,094 |
| Firefox launched after checkout | 15,854 | 15,784 | 15,541 | 15,551 |
| Firefox running at capture | 1,226 | 1,237 | 840 | 872 |

Read-ahead lost all four cold Cargo comparisons and three of the four cold
detached sessions. The default checkout path does not issue these hints.

For the second Firefox run the pool readiness command launched Xvfb and
Firefox once, waited for both colors and saved the browser PID and template
MAC. Readiness on a clone checked that the process and framebuffer still
existed. The measured command required a new guest MAC and both colors
from the live display, with no relaunch. All 16 timed clones passed.
Template creation took 10.6 seconds in this run.

For a reusable desktop, prepare an empty profile and a local page before
capture. Keep per-job data and authentication out of the template. The
cold median checkout itself rose from 133 to 282 ms without hints, but
the time to a working page fell from 15.85 to 1.23 seconds. These were
separate runs on a shared host, so the exact difference depends on load
and browser startup behavior.

### Pool memory reclamation

Run `make bench-pool-reclaim` on an idle Linux KVM host with the prerequisites
for `make bench-pool` above. This target uses the ordinary optimized deploy
build, pinned guest images and full snapshots. It does not need
`snapshot-editor`. Each trial starts a private daemon and captures a fresh
512 MiB template. Reporting runs in the order off, on, on, off.

Each of two concurrent checkouts must return its own application reply.
`checkout_us` and `first_response_us` measure from the same batch start.
The host samples proportional set size (PSS) for each Firecracker process
with both siblings alive. The four samples cover the first reply, a
128 MiB random file in guest tmpfs, eight seconds after deletion and a
second allocation of the same size. Both files must pass a checksum check.

Use only a complete run with four batches and eight replies. Each guest's
PSS must grow by at least 64 MiB on the first allocation. With reporting
enabled, it must drop by at least 64 MiB and grow again by at least that
much. A comparable drop in the control invalidates the run. This threshold
checks the mechanism on the test image. It does not predict savings for
other workloads or change host admission.

On 2027-01-01 all eight checkouts passed on a shared nested KVM host
with Firecracker 1.16.2. The table shows median process PSS in MiB across
four guests per setting. The median drop per guest with reporting was
121.6 MiB. Host load varied during the run, so these trials establish
memory reuse only.

| Reporting | First allocation | Eight seconds after deletion | Second allocation |
| --- | ---: | ---: | ---: |
| Off | 148.3 | 148.4 | 150.6 |
| On | 148.3 | 26.6 | 151.9 |

### Sustained pool workload

Run `make -s bench-pool-sustained >trials.jsonl` as root on a drained Linux
KVM host. This exercises the **running daemon** on loopback port 7777.
It needs the systemd journal for `husker.service`, per-VM cgroup limits,
memory and I/O pressure counters, `debugfs`, and the default Alpine image,
kernel and initramfs under `/var/lib/husker`. Keep the host reserved until
the benchmark exits. The largest batch uses four one-vCPU, 512 MiB guests.

Eight rounds alternate increasing and decreasing concurrency (1, 2, 4).
Each checkout has a two-minute lifetime and must answer a unique request
through the service captured in the template. Each child then archives
64 MiB of random data in tmpfs, restores it and checks the SHA-256 digest.
All siblings remain alive for measurements after the reply, with both
copies resident, and eight seconds after unmounting tmpfs. The guest
reports `MemAvailable` and `SReclaimable` from its own `/proc/meminfo`.

Each JSON line records one batch. Checkout and first-reply times start
immediately before submitting each request. Lock waits come from the
daemon journal, matched by child name. Host memory availability is the
minimum **sampled** at stage boundaries. Full memory and I/O stall times
are host-wide pressure counter deltas including cleanup.

## Runtime observability

`/v1/metrics` exposes API uptime, VM counts, request and error counters,
rate limits, and exec, file and shell activity. Linux also exposes the
following gauges for running and paused VMs, labeled by `vm_id`.

| Gauge | Meaning |
| --- | --- |
| `husker_vm_memory_configured_bytes` | Guest RAM configured at creation |
| `husker_vm_vmm_rss_bytes` | Resident VMM pages, counting shared pages in full |
| `husker_vm_vmm_pss_bytes` | Resident VMM pages with shared pages divided among mappings |
| `husker_vm_cgroup_memory_current_bytes` | Total memory charged to the VM's own cgroup |
| `husker_vm_cgroup_inactive_file_bytes` | File pages on the inactive list in that cgroup |
| `husker_vm_cgroup_slab_reclaimable_bytes` | Reclaimable kernel slab in that cgroup |

These are overlapping views. Do not add them together or infer guest
free space from the difference between configured memory and PSS. The
scraper never contacts a guest. An unavailable observation (for example
when per-VM cgroups are disabled) is `NaN`, which also propagates through
a sum. Check completeness before aggregating. A failed inventory read or
two-second sampling timeout sets `husker_vm_memory_scrape_success` to 0
and omits the per-VM gauges for that scrape. A successful scrape with no
live VMs sets it to 1.

## Expansion backlog

- Automate the boot-latency sample above (currently measured by hand).
- Investigate the remaining ~0.56s of kernel boot: the guest kernel still compiles
  in `CONFIG_SERIO_I8042`, `e100`, `e1000`, `e1000e`, `sky2`, `agpgart` and 9p,
  none of which a Firecracker guest can use.

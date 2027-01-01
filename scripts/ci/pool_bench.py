"""Paired pool snapshot and checkout trials on a private Linux KVM daemon."""

import concurrent.futures
import ctypes
import json
import mmap
import os
import re
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import uuid4

from pool_recovery import wait_for
from pool_workload import client, fixture

PAGE = mmap.PAGESIZE
ROUNDS = 4
ADDRESS = "127.0.0.1:17811"


def paired(options, index):
    return options if index % 2 == 0 else options[::-1]


def resident(file):
    """Observe the file cache without faulting pages into the mapping."""
    with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_COPY) as mapping:
        size = len(mapping)
        vector = (ctypes.c_ubyte * ((size + PAGE - 1) // PAGE))()
        address = ctypes.addressof(ctypes.c_char.from_buffer(mapping))
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.mincore(ctypes.c_void_p(address), ctypes.c_size_t(size), vector):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return bytes(vector)


def ranges(vector, budget=32 << 20):
    """Bound readahead and merge adjacent pages observed during training."""
    runs = []
    for index, flags in enumerate(vector):
        if budget < PAGE:
            break
        if flags & 1:
            offset = index * PAGE
            if runs and sum(runs[-1]) == offset and runs[-1][1] < 128 << 10:
                runs[-1][1] += PAGE
            else:
                runs.append([offset, PAGE])
            budget -= PAGE
    if not runs:
        raise RuntimeError("no resident pages after training")
    return runs


def condition(file, warm):
    fd = file.fileno()
    # Reclaim and writeback can race the first pass. Require the exact
    # state before starting the timer, or fail without reporting a sample.
    for _ in range(3):
        if warm:
            with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as mapping:
                _ = mapping[::PAGE]
        else:
            os.fsync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        pages = resident(file)
        count = sum(value & 1 for value in pages)
        if count == (len(pages) if warm else 0):
            return
    raise RuntimeError(
        f"unverified cache state: {count}/{len(pages)} resident, warm={warm}"
    )


def fields(log, message, key, value):
    """Match one completion by identity. Missing metrics invalidate the trial."""
    matches = []
    for line in log.read_text().splitlines():
        if message in line:
            parts = shlex.split(line.split(message, 1)[1])
            row = dict(part.split("=", 1) for part in parts if "=" in part)
            if row.get(key) == value:
                matches.append(row)
    if len(matches) != 1:
        raise RuntimeError(f"expected one {message} for {value}, got {len(matches)}")
    return matches[0]


def memory_kib(pid):
    # A clean file page counts as private until a sibling maps it.
    metrics = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("Private_Clean", "Private_Dirty", "Anonymous", "Pss"):
            amount, unit = value.split()
            if unit != "kB" or not amount.isdecimal():
                raise ValueError(f"invalid memory sample: {line}")
            metrics[key] = int(amount)
    return {
        "pss_kib": metrics["Pss"],
        "private_clean_kib": metrics["Private_Clean"],
        "private_dirty_kib": metrics["Private_Dirty"],
        "anonymous_kib": metrics["Anonymous"],
    }


def advise(file, hints):
    for offset, length in hints:
        os.posix_fadvise(file.fileno(), offset, length, os.POSIX_FADV_WILLNEED)


def check_hints(file, hints):
    # WILLNEED can silently truncate requests. Validate an untimed pass
    # independently, then reset the cache again before each timed batch.
    condition(file, False)
    advise(file, hints)

    def loaded():
        pages = resident(file)
        return all(
            pages[p] & 1
            for offset, length in hints
            for p in range(offset // PAGE, (offset + length) // PAGE)
        )

    wait_for(loaded, "hinted snapshot ranges to become resident")


def trial(api, pool, log, file, width, prefetch, *, verify=False, burst=False):
    """Time through a unique response, keeping siblings alive for memory samples."""
    names = [f"child-{uuid4().hex[:12]}" for _ in range(width)]

    def checkout(name):
        vm = api("POST", f"pools/{pool}/checkout", {"vm_name": name})
        checked_out = time.monotonic_ns() - start
        args = ["/pool-request", name]
        if verify:
            args = [
                "-ec",
                """sh /pool-request "$1"
sha256sum -c /expected >/dev/null
awk '/^MemAvailable:/ {print $2}' /proc/meminfo""",
                "sh",
                name,
            ]
        result = api(
            "POST",
            f"vms/{name}/exec",
            {
                "command": "sh",
                "args": args,
                "timeout_secs": 25,
                "connect_timeout_secs": 15,
            },
        )
        elapsed = time.monotonic_ns() - start
        if result["exit_code"] != 0:
            raise RuntimeError(f"invalid response for {name}: {result}")
        return checked_out // 1000, elapsed // 1000, vm["pid"], result["stdout"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=width) as workers:
        start = time.monotonic_ns()
        if prefetch:
            advise(file, prefetch)
        replies = list(workers.map(checkout, names))
    samples = []
    for name, (checked_out, elapsed, pid, output) in zip(names, replies, strict=True):
        locks = fields(log, "fork name locks acquired", "fork", name)
        samples.append(
            {
                "checkout_us": checked_out,
                "first_response_us": elapsed,
                **memory_kib(pid),
                "lock_wait_us": int(locks["lock_wait_us"]),
            }
        )
        if verify:
            samples[-1]["guest_available_kib"] = int(output.strip())
    if burst:
        measure_burst(api, names, [r[2] for r in replies], samples)
    for name in names:
        api("DELETE", "vms/" + name)
    return samples


def measure_burst(api, names, pids, samples):
    """Keep both siblings alive through allocation, release and reuse."""
    def execute(name, command):
        result = api("POST", f"vms/{name}/exec", {
            "command": "sh", "args": ["-ec", command], "timeout_secs": 25,
        })
        if result["exit_code"] != 0:
            raise RuntimeError(f"memory workload failed for {name}: {result}")

    def sample(key):
        for pid, row in zip(pids, samples, strict=True):
            row[key] = memory_kib(pid)["pss_kib"]

    allocate = """dd if=/dev/urandom of=/burst/data bs=1M count=128
test "$(wc -c </burst/data)" -eq 134217728
sha256sum /burst/data >/expected"""
    release = "sha256sum -c /expected && rm /burst/data"
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(names)) as workers:
        def run(command):
            list(workers.map(lambda name: execute(name, command), names))

        run("mkdir /burst\nmount -t tmpfs -o size=144m tmpfs /burst\n" + allocate)
        sample("burst_pss_kib")
        run(release)
        time.sleep(8)
        sample("idle_pss_kib")
        run(allocate)
        sample("reuse_pss_kib")
        run(release)


def verify_reclaim(samples, reporting):
    """Keep an ignored config key or missing guest driver from passing the trial."""
    for row in samples:
        peak = row["burst_pss_kib"]
        idle = row["idle_pss_kib"]
        if peak - row["pss_kib"] < 64 * 1024:
            raise RuntimeError(f"burst did not grow the working set: {row}")
        if reporting:
            if min(peak, row["reuse_pss_kib"]) - idle < 64 * 1024:
                raise RuntimeError(f"expected reclaim and reuse of at least 64 MiB: {row}")
        elif peak - idle >= 64 * 1024:
            raise RuntimeError(f"unexpected reclaim in control: {row}")


# Only the template initializes the tmpfs. The copy on the private root disk
# holds the expected checksum, never the payload.
VERIFY = """set -e
sh /pool-request ready
if cmp -s /tmp/template-mac /sys/class/net/eth0/address; then
    mkdir /payload
    mount -t tmpfs -o size="$(( $1 + 4 ))m" tmpfs /payload
    dd if=/dev/urandom of=/payload/data bs=1M count="$1"
    test "$(wc -c </payload/data)" -eq "$(( $1 * 1048576 ))"
    sha256sum /payload/data >/expected
fi
sha256sum -c /expected
"""


def event_queue(path):
    """Decode only the pinned Firecracker editor's vsock event queue."""
    editor = os.environ.get("HUSKER_SNAPSHOT_EDITOR", "snapshot-editor")
    state = subprocess.check_output(
        [
            editor,
            "info-vmstate",
            "vm-state",
            "--vmstate-path",
            path.with_name("vmstate"),
        ],
        text=True,
        timeout=10,
    )
    match = re.search(
        r"vsock_device: Some\(.*?device_type: Vsock,.*?queues: \[([^]]+)\]",
        state,
        re.DOTALL,
    )
    queues = re.findall(r"QueueState \{([^}]+)\}", match[1]) if match else []
    if len(queues) != 3 or "ready: true," not in queues[2]:
        raise RuntimeError("expected an active Firecracker vsock event queue")
    return {k: int(v) for k, v in re.findall(r"(\w+): (\d+),", queues[2])}


def reset_writes(file, before, after):
    """Predict one TRANSPORT_RESET from the earlier guest's available descriptor."""

    # The benchmark uses x86 guests below the MMIO gap, so GPA = file offset.
    def read(fmt, offset):
        return struct.unpack(fmt, os.pread(file.fileno(), struct.calcsize(fmt), offset))

    for key in ("size", "desc_table", "avail_ring", "used_ring"):
        if before[key] != after[key]:
            raise RuntimeError("event queue moved")
    for key in ("next_avail", "next_used"):
        if after[key] != (before[key] + 1) % 65536:
            raise RuntimeError("expected one vsock reset per capture")
    size = before["size"]
    avail, used = before["avail_ring"], before["used_ring"]
    if not size or read("<H", used + 2)[0] != before["next_used"]:
        raise RuntimeError("inconsistent used ring")
    if not 0 < (read("<H", avail + 2)[0] - before["next_avail"]) % 65536 <= size:
        raise RuntimeError("missing available event descriptor")
    head = read("<H", avail + 4 + 2 * (before["next_avail"] % size))[0]
    if head >= size:
        raise RuntimeError("invalid event descriptor index")
    address, length, flags = read("<QIH", before["desc_table"] + 16 * head)
    if length != 4 or flags != 2:
        raise RuntimeError("expected a writable four-byte vsock event")
    slot = used + 4 + 8 * (before["next_used"] % size)
    # This fresh Linux guest has never reused a descriptor. Reject unexpected
    # bytes in the earlier image before the reset can overwrite the evidence.
    if read("<I", address)[0] or read("<Q", slot)[0]:
        raise RuntimeError("nonzero unused vsock event or used-ring entry")
    return [
        (used + 2, struct.pack("<H", after["next_used"])),
        (slot, struct.pack("<II", head, length)),
    ]


def compare_memory(memory):
    """Check all bytes, including those on the vsock used-ring page."""
    paths = [
        memory,
        memory.parent / "reference/memory",
        memory.parent / "control/memory",
    ]
    size = memory.stat().st_size
    if not 0 < size < 3 << 30 or any(p.stat().st_size != size for p in paths):
        raise RuntimeError("expected equal snapshot sizes below the x86 MMIO gap")
    queues = [event_queue(path) for path in paths]
    changes = [[], []]
    for i, offsets in enumerate(changes):
        # Patch a private mapping only. No page is excluded from comparison.
        left, right = paths[i : i + 2]
        with left.open("rb") as a, right.open("rb") as b, mmap.mmap(
            a.fileno(), 0, access=mmap.ACCESS_COPY
        ) as expected:
            for offset, value in reset_writes(a, queues[i], queues[i + 1]):
                old = expected[offset : offset + len(value)]
                offsets.extend(
                    offset + j for j, byte in enumerate(old) if byte != value[j]
                )
                expected[offset : offset + len(value)] = value
            for start in range(0, size, 1 << 20):
                block = expected[start : start + (1 << 20)]
                if block != b.read(len(block)):
                    raise RuntimeError(
                        f"unexplained snapshot change in {paths[i + 1]} at block {start}"
                    )
    diff, full = changes
    print(
        json.dumps(
            {
                "compared_bytes": size,
                "diff_vs_full": diff,
                "full_vs_full": full,
                "byte_identical": not diff,
                "vsock_used_ring": queues[0]["used_ring"],
            }
        ),
        flush=True,
    )


def measure(api, data, log, spec, kind, index, *, payload_mib=None, repeats=1):
    name = "bench-" + kind.lower()
    if payload_mib:
        spec = dict(
            spec,
            readiness={
                "argv": ["sh", "-c", VERIFY, "sh", str(payload_mib)],
                "timeout_secs": 45,
            },
        )
    start = time.monotonic_ns()
    template = api("POST", "pools", dict(spec, name=name))
    create_us = (time.monotonic_ns() - start) // 1000
    vm_id = template["template_vm_id"]
    memory = data / "suspend" / vm_id / "memory"
    stats = memory.stat()
    phases = fields(log, "snapshot phases", "id", vm_id)
    if phases["kind"] != kind or stats.st_size != spec["mem_size_mib"] << 20:
        raise RuntimeError(f"unexpected capture: {phases}, {stats.st_size} bytes")
    if payload_mib:
        compare_memory(memory)
        available = []
        with memory.open("rb") as file:
            for _ in range(repeats):
                condition(file, False)
                siblings = trial(api, name, log, file, 2, [], verify=True)
                available.extend(row["guest_available_kib"] for row in siblings)
        if (
            payload_mib * 4 >= spec["mem_size_mib"] * 3
            and max(available) > spec["mem_size_mib"] * 256
        ):
            raise RuntimeError("guest pressure trial left over 25% of memory available")
        print(
            json.dumps(
                {
                    "restored_payload_bytes": payload_mib << 20,
                    "siblings": 2,
                    "repeats": repeats,
                    "guest_available_kib": available,
                }
            ),
            flush=True,
        )
    else:
        label = {"round": index, "kind": kind}
        print(
            json.dumps(
                dict(
                    label,
                    create_us=create_us,
                    allocated_bytes=stats.st_blocks * 512,
                    **{
                        k: int(phases[k])
                        for k in ("capture_us", "scan_us", "write_bytes")
                    },
                )
            ),
            flush=True,
        )
        with memory.open("rb") as file:
            condition(file, False)
            trial(api, name, log, file, 1, [])
            hints = ranges(resident(file))
            check_hints(file, hints)
            for width in (1, 2):
                for warm in paired((False, True), index):
                    for ahead in paired((False, True), index // 2):
                        condition(file, warm)
                        runs = hints if ahead else []
                        samples = trial(api, name, log, file, width, runs)
                        print(
                            json.dumps(
                                dict(
                                    label,
                                    warm=warm,
                                    width=width,
                                    hint_bytes=sum(n for _, n in runs),
                                    samples=samples,
                                )
                            ),
                            flush=True,
                        )
    api("DELETE", "pools/" + name)


def expired(_signum, _frame):
    raise TimeoutError("pool benchmark exceeded its namespace deadline")


def run(binary, images, work):
    if os.getpid() != 1:
        raise RuntimeError("requires private PID, mount and network namespaces")
    # Let the daemon drain and unshare reap the namespace before the parent
    # removes the temporary directory, even if a trial stalls.
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(540)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    spec = {
        "kernel_path": str(images / "kernel-x86_64"),
        "rootfs_path": fixture(images / "rootfs-x86_64.ext4", work),
        "initrd_path": str(images / "initramfs-x86_64.gz"),
        "vcpu_count": 1,
        "mem_size_mib": 512,
        "readiness": {"argv": ["sh", "/pool-request", "ready"], "timeout_secs": 15},
    }
    api = client("http://" + ADDRESS)
    reclaim = os.environ.get("HUSKER_BENCH_RECLAIM") == "1"
    modes = ("off", "on", "on", "off") if reclaim else ("verify", "measure")
    for sequence, mode in enumerate(modes):
        verify = mode == "verify"
        data = work / f"{sequence}-{mode}"
        data.mkdir()
        config = data / "config.toml"
        config.write_text(
            f'data_dir = "{data}"\nstate_dir = "{data}"\nresource_limits = false\n'
            f'firecracker_free_page_reporting = {str(mode == "on").lower()}\n'
            'bridge_subnet = "192.0.2.0/24"\n'
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("HUSKER_")}
        env.update(
            HUSKER_BENCH_DIFF_TEMPLATE="bench-diff",
            RUST_LOG="husker_vmm=info,husker_core=info",
        )
        if verify:
            env["HUSKER_BENCH_COMPARE"] = "1"
        log = data / "daemon.log"
        with log.open("w") as out:
            daemon = subprocess.Popen(
                [binary, "--config", config, "daemon", "--listen", ADDRESS],
                env=env,
                stdout=out,
                stderr=subprocess.STDOUT,
            )

            def healthy(process=daemon):
                if process.poll() is not None:
                    raise RuntimeError("benchmark daemon exited")
                try:
                    return api("GET", "health")
                except OSError:
                    return False

            try:
                wait_for(healthy, "benchmark daemon")
                if reclaim:
                    name = "bench-reclaim"
                    api("POST", "pools", dict(spec, name=name))
                    samples = trial(api, name, log, None, 2, [], burst=True)
                    api("DELETE", "pools/" + name)
                    print(json.dumps({"reporting": mode == "on", "samples": samples}), flush=True)
                    verify_reclaim(samples, mode == "on")
                elif verify:
                    measure(api, data, log, spec, "Diff", 0, payload_mib=8)
                    if os.environ.get("HUSKER_BENCH_STRESS") == "1":
                        measure(
                            api,
                            data,
                            log,
                            dict(spec, mem_size_mib=1536),
                            "Diff",
                            0,
                            payload_mib=256,
                            repeats=3,
                        )
                        measure(api, data, log, spec, "Diff", 0, payload_mib=384)
                else:
                    for index in range(ROUNDS):
                        for kind in paired(("Full", "Diff"), index):
                            measure(api, data, log, spec, kind, index)
            except Exception:
                print("\n".join(log.read_text().splitlines()[-24:]), file=sys.stderr)
                raise
            finally:
                daemon.terminate()
                daemon.wait(timeout=20)


if __name__ == "__main__":
    if len(sys.argv) == 4:
        run(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            images = Path(tmp) / "images"
            subprocess.run(
                ["bash", here / "fetch-guest-images.sh", images],
                check=True,
                timeout=180,
            )
            subprocess.run(
                [
                    "unshare",
                    "--net",
                    "--mount",
                    "--pid",
                    "--fork",
                    "--kill-child",
                    "--mount-proc",
                    sys.executable,
                    __file__,
                    sys.argv[1],
                    images,
                    tmp,
                ],
                check=True,
                timeout=600,
            )

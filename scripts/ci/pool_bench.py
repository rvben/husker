"""Paired pool snapshot and checkout trials on a private Linux KVM daemon."""

import concurrent.futures
import ctypes
import json
import mmap
import os
import shlex
import signal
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
        if key in ("Private_Clean", "Private_Dirty", "Anonymous"):
            metrics[key] = int(value.split()[0])
    return {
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


def trial(api, pool, log, file, width, prefetch, *, verify=False):
    """Time through a unique response, keeping siblings alive for memory samples."""
    names = [f"child-{uuid4().hex[:12]}" for _ in range(width)]

    def checkout(name):
        vm = api("POST", f"pools/{pool}/checkout", {"vm_name": name})
        args = ["/pool-request", name]
        if verify:
            args = ["-c", 'sh /pool-request "$1" && sha256sum -c /expected', "sh", name]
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
        return elapsed // 1000, vm["pid"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=width) as workers:
        start = time.monotonic_ns()
        advise(file, prefetch)
        replies = list(workers.map(checkout, names))
    samples = []
    for name, (elapsed, pid) in zip(names, replies, strict=True):
        locks = fields(log, "fork name locks acquired", "fork", name)
        samples.append(
            {
                "first_response_us": elapsed,
                **memory_kib(pid),
                "lock_wait_us": int(locks["lock_wait_us"]),
            }
        )
    for name in names:
        api("DELETE", "vms/" + name)
    return samples


# Only the template initializes the tmpfs. The copy on the private root disk
# holds the expected checksum, never the payload.
VERIFY = """set -e
sh /pool-request ready
if cmp -s /tmp/template-mac /sys/class/net/eth0/address; then
    mkdir /payload
    mount -t tmpfs -o size=12m tmpfs /payload
    dd if=/dev/urandom of=/payload/data bs=1M count=8
    test "$(wc -c </payload/data)" -eq 8388608
    sha256sum /payload/data >/expected
fi
sha256sum -c /expected
"""


def compare_memory(memory):
    """Report exact equality separately from changes between successive Fulls."""
    reference = memory.parent / "reference/memory"
    control = memory.parent / "control/memory"
    size = memory.stat().st_size
    if not size or reference.stat().st_size != size or control.stat().st_size != size:
        raise RuntimeError("snapshot sizes differ or are empty")
    changes = [[], []]
    with memory.open("rb") as a, reference.open("rb") as b, control.open("rb") as c:
        for start in range(0, size, 1 << 20):
            length = min(1 << 20, size - start)
            first, second, third = (f.read(length) for f in (a, b, c))
            if any(len(block) != length for block in (first, second, third)):
                raise RuntimeError("short read comparing snapshots")
            for offsets, left, right in (
                (changes[0], first, second),
                (changes[1], second, third),
            ):
                if left != right:
                    for i, x in enumerate(left):
                        if x != right[i]:
                            offsets.append(start + i)
                            if len(offsets) > PAGE:
                                raise RuntimeError(
                                    "more than one page of differing bytes"
                                )
    diff, full = changes
    print(
        json.dumps(
            {
                "compared_bytes": size,
                "diff_vs_full": diff,
                "full_vs_full": full,
                "byte_identical": not diff,
            }
        ),
        flush=True,
    )
    # A moving page is inconclusive, never proof of byte equality. Only
    # continue isolated trials if all other pages agree with the reference.
    moving = {i // PAGE for i in full}
    if (
        len(moving) > 1
        or any(i // PAGE not in moving for i in diff)
        or len(diff) > len(full)
    ):
        raise RuntimeError("first Diff differs beyond the Full control")


def measure(api, data, log, spec, kind, index, verify):
    name = "bench-" + kind.lower()
    if verify:
        spec = dict(spec, readiness={"argv": ["sh", "-c", VERIFY], "timeout_secs": 20})
    start = time.monotonic_ns()
    template = api("POST", "pools", dict(spec, name=name))
    create_us = (time.monotonic_ns() - start) // 1000
    vm_id = template["template_vm_id"]
    memory = data / "suspend" / vm_id / "memory"
    stats = memory.stat()
    phases = fields(log, "snapshot phases", "id", vm_id)
    if phases["kind"] != kind or stats.st_size != spec["mem_size_mib"] << 20:
        raise RuntimeError(f"unexpected capture: {phases}, {stats.st_size} bytes")
    if verify:
        compare_memory(memory)
        with memory.open("rb") as file:
            trial(api, name, log, file, 2, [], verify=True)
        print(
            json.dumps({"restored_payload_bytes": 8 << 20, "siblings": 2}), flush=True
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
    for verify in (True, False):
        data = work / ("verify" if verify else "measure")
        data.mkdir()
        config = data / "config.toml"
        config.write_text(
            f'data_dir = "{data}"\nstate_dir = "{data}"\nresource_limits = false\n'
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
                if verify:
                    measure(api, data, log, spec, "Diff", 0, True)
                else:
                    for index in range(ROUNDS):
                        for kind in paired(("Full", "Diff"), index):
                            measure(api, data, log, spec, kind, index, False)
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

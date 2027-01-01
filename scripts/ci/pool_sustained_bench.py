"""Repeated checkout, archive and release trials against an idle local daemon."""

import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Barrier, Lock
from uuid import uuid4

from pool_bench import fields, memory_kib, paired
from pool_workload import client, fixture, host_sample

BASE = "http://127.0.0.1:7777"
DATA = Path("/var/lib/husker")
COUNTERS = (
    "memory_configured",
    "vmm_rss",
    "vmm_pss",
    "cgroup_memory_current",
    "cgroup_inactive_file",
    "cgroup_slab_reclaimable",
)
ARCHIVE = """mkdir /job
mount -t tmpfs -o size=144m tmpfs /job
cd /job
mkdir restored
dd if=/dev/urandom of=data bs=1M count=64
test "$(wc -c <data)" -eq 67108864
sha256sum data >expected
tar cf - data | tar xf - -C restored
cd restored
sha256sum -c ../expected >/dev/null"""
RELEASE = "umount /job"


def counters(text, vm_id):
    if "husker_vm_memory_scrape_success 1" not in text.splitlines():
        raise RuntimeError("no successful memory scrape")
    values = {}
    for key in COUNTERS:
        prefix = f'husker_vm_{key}_bytes{{vm_id="{vm_id}"}} '
        (value,) = [
            line[len(prefix) :] for line in text.splitlines() if line.startswith(prefix)
        ]
        values[key + "_bytes"] = int(value)
    if values["memory_configured_bytes"] != 512 << 20:
        raise RuntimeError("unexpected guest size")
    return values


def execute(api, vm, command, *, measure=True):
    if measure:
        command += "\nawk '/^(MemAvailable|SReclaimable):/ {print}' /proc/meminfo"
    response = api(
        "POST",
        f"vms/{vm['name']}/exec",
        {
            "command": "sh",
            "args": ["-ec", command],
            "timeout_secs": 25,
            "connect_timeout_secs": 15,
        },
    )
    if response["exit_code"] != 0:
        raise RuntimeError(f"workload failed for {vm['name']}: {response}")
    if not measure:
        return None
    readings = dict(
        re.findall(r"^(\w+):\s+(\d+) kB$", response["stdout"], re.MULTILINE)
    )
    return {
        "guest_" + key + "_kib": int(readings[key])
        for key in ("MemAvailable", "SReclaimable")
    }


def batch(api, pool, width):
    start = Barrier(width, timeout=10)
    registration = Lock()
    before = host_sample(DATA)
    samples = [before]
    with ExitStack() as cleanup, ThreadPoolExecutor(max_workers=width) as workers:

        def checkout(name):
            start.wait()
            sent = time.monotonic_ns()
            vm = api(
                "POST",
                f"pools/{pool['name']}/checkout-restricted",
                {
                    "vm_name": name,
                    "expires_after_secs": 120,
                    "expected_template_vm_id": pool["template_vm_id"],
                },
            )
            checked_out = time.monotonic_ns()
            with registration:
                cleanup.callback(api, "DELETE", f"vms/{name}/generation/{vm['id']}")
            execute(api, vm, f"sh /pool-request {name}", measure=False)
            replied = time.monotonic_ns()
            return vm, {
                "name": name,
                "id": vm["id"],
                "checkout_us": (checked_out - sent) // 1000,
                "first_reply_us": (replied - sent) // 1000,
            }

        children = list(
            workers.map(checkout, ["trial-" + uuid4().hex[:16] for _ in range(width)])
        )

        def observe(stage, command="true"):
            guests = workers.map(
                lambda child: execute(api, child[0], command), children
            )
            for (_, row), guest in zip(children, guests, strict=True):
                row[stage] = guest
            samples.append(host_sample(DATA))
            with urllib.request.urlopen(BASE + "/v1/metrics", timeout=5) as response:
                metrics = response.read().decode()
            for vm, row in children:
                row[stage].update(counters(metrics, vm["id"]))
                row[stage]["proc_pss_kib"] = memory_kib(vm["pid"])["pss_kib"]

        observe("ready")
        observe("loaded", ARCHIVE)
        list(
            workers.map(
                lambda child: execute(api, child[0], RELEASE, measure=False), children
            )
        )
        time.sleep(8)
        observe("idle")
    after = host_sample(DATA)
    samples.append(after)
    return {
        "width": width,
        "children": [row for _, row in children],
        "min_sampled_available_kib": min(s["available_kib"] for s in samples),
        **{k: after[k] - before[k] for k in ("memory_stall_us", "io_stall_us")},
    }


@contextmanager
def trial_pool(api, spec):
    # The caller generates a unique name. Never delete on a rejected create
    # (especially a conflict), but cover a lost success response.
    path = "pools/" + spec["name"]
    try:
        pool = api("POST", "pools", spec)
    except urllib.error.HTTPError:
        raise
    except (OSError, ValueError, KeyboardInterrupt):
        try:
            api("DELETE", path)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        raise
    try:
        yield pool
    finally:
        api("DELETE", path)


def measured_batch(api, pool, width, log):
    since = int(time.time())
    result = batch(api, pool, width)
    with log.open("w") as output:
        subprocess.run(
            [
                "journalctl",
                "--no-pager",
                "-n",
                "2000",
                "-u",
                "husker.service",
                "--since",
                f"@{since}",
                "-o",
                "cat",
            ],
            check=True,
            stdout=output,
            timeout=30,
        )
    for row in result["children"]:
        lock = fields(log, "fork name locks acquired", "fork", row["name"])
        row["lock_wait_us"] = int(lock["lock_wait_us"])
    return result


def main():
    api = client(BASE)
    if any(v["state"] != "stopped" for v in api("GET", "vms")):
        raise RuntimeError("drain the host first")
    if None in host_sample(DATA).values():
        raise RuntimeError(
            "requires MemAvailable and full memory and I/O pressure counters"
        )
    with tempfile.TemporaryDirectory(dir=DATA / "images") as tmp:
        work = Path(tmp)
        spec = {
            "name": "density-" + uuid4().hex[:16],
            "kernel_path": str(DATA / "kernels/vmlinux"),
            "initrd_path": str(DATA / "kernels/initramfs-x86_64-virt.gz"),
            "rootfs_path": fixture(DATA / "images/alpine-x86_64.ext4", work),
            "vcpu_count": 1,
            "mem_size_mib": 512,
            "readiness": {"argv": ["sh", "/pool-request", "ready"], "timeout_secs": 15},
        }
        print("Creating pool", spec["name"], file=sys.stderr, flush=True)
        with trial_pool(api, spec) as pool:
            for i in range(8):
                for width in paired([1, 2, 4], i):
                    result = measured_batch(api, pool, width, work / "journal")
                    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()

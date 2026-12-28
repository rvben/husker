"""Exercise workload readiness and compare cold starts with simultaneous checkouts."""

import concurrent.futures
import json
import math
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from uuid import uuid4


def fixture(source, work):
    """Add a delayed request/reply service to a private copy of the guest image."""
    image = work / "workload.ext4"
    shutil.copyfile(source, image)

    def debugfs(command):
        return subprocess.run(
            ["debugfs", "-w", "-R", command, image], capture_output=True, text=True, check=True
        ).stdout

    inittab = debugfs("cat /etc/inittab")
    if "husker-agent" not in inittab:
        raise RuntimeError("pool test requires the Alpine guest with the BusyBox init and agent")
    files = {
        "/etc/inittab": inittab + "\n::once:/bin/sh /pool-service\n",
        "/pool-service": """sleep 4
cat /sys/class/net/eth0/address >/tmp/template-mac
mkfifo /tmp/request /tmp/reply || exit 1
while read -r value </tmp/request; do
    printf 'reply-%s\\n' "$value" >/tmp/reply
done
""",
        "/pool-request": """test -p /tmp/request && test -p /tmp/reply || exit 1
printf '%s\\n' "$1" >/tmp/request || exit 1
read -r answer </tmp/reply && test "$answer" = "reply-$1"
""",
    }
    for path, content in files.items():
        local = work / Path(path).name
        local.write_text(content)
        if path == "/etc/inittab":
            debugfs("rm /etc/inittab")
        debugfs(f"write {local} {path}")
        if debugfs(f"cat {path}") != content:
            raise RuntimeError(f"guest fixture installation failed for {path}")
    return str(image)


def host_sample(data):
    memory = Path("/proc/meminfo").read_text().splitlines()
    available = next(
        (int(line.split()[1]) for line in memory if line.startswith("MemAvailable:")), None
    )
    result = {"available_kib": available, "storage_free_bytes": shutil.disk_usage(data).free}
    for resource in ("memory", "io"):
        try:
            lines = Path("/proc/pressure", resource).read_text().splitlines()
            full = next(line for line in lines if line.startswith("full "))
            result[resource + "_stall_us"] = int(full.split("total=")[1])
        except (OSError, StopIteration, IndexError, ValueError):
            result[resource + "_stall_us"] = None
    return result


def client(base):
    def api(method, path, body=None):
        payload = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            base + "/v1/" + path,
            method=method,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=90) as res:
            return json.loads(res.read() or b"null")

    return api


def check_template_budget(api, spec, name):
    """Retry once on the template and verify that forks get no warmup budget."""
    check = """set -eu
mac=$(cat /sys/class/net/eth0/address)
test -n "$mac"
if test ! -f /tmp/first-budget; then
    echo "$mac" >/tmp/first-mac
    echo "${HUSKER_POOL_TEMPLATE_SECS:?}" >/tmp/first-budget
    sleep 1
    exit 1
fi
if test "$(cat /tmp/first-mac)" = "$mac"; then
    test "$HUSKER_POOL_TEMPLATE_SECS" -gt 0
    test "$HUSKER_POOL_TEMPLATE_SECS" -lt "$(cat /tmp/first-budget)"
else
    test -z "${HUSKER_POOL_TEMPLATE_SECS+x}"
fi
"""
    readiness = {"argv": ["sh", "-c", check], "timeout_secs": 10}
    api("POST", "pools", dict(spec, name=name, readiness=readiness))
    try:
        api("POST", f"pools/{name}/checkout", {"vm_name": name + "-child"})
        api("DELETE", f"vms/{name}-child")
    finally:
        api("DELETE", f"pools/{name}")


def main(base, kernel, rootfs, initrd, work, data, binary):
    image = fixture(rootfs, Path(work))
    prefix = "work-" + uuid4().hex[:8]
    spec = {
        "kernel_path": kernel,
        "rootfs_path": image,
        "initrd_path": initrd,
        "vcpu_count": 1,
        "mem_size_mib": 128,
    }
    request = ["sh", "/pool-request", "ready"]

    api = client(base)
    check_template_budget(api, spec, prefix + "-budget")

    def expect_error(status, kind, method, path, body=None):
        try:
            api(method, path, body)
        except urllib.error.HTTPError as e:
            reason = json.load(e)
            if e.code == status and reason.get("kind") == kind:
                return
            raise RuntimeError(f"{method} {path}: {e.code} {reason}") from e
        raise AssertionError(f"{method} {path} unexpectedly succeeded")

    def create_pool(name, argv, timeout):
        return dict(spec, name=name, readiness={"argv": argv, "timeout_secs": timeout})

    bad = prefix + "-bad"
    expect_error(503, "pool_not_ready", "POST", "pools", create_pool(bad, ["false"], 1))
    expect_error(404, "vm_not_found", "GET", "vms/" + bad)
    # A pre-existing process must serve the restored clone. A deliberately
    # template-specific check passes at capture and fails after MAC rotation.
    template_only = [
        "sh",
        "-c",
        # cmp -s can reject a sysfs file based on its reported size.
        'test -s /tmp/template-mac && test "$(cat /tmp/template-mac)" = "$(cat /sys/class/net/eth0/address)"',
    ]
    api("POST", "pools", create_pool(bad, template_only, 10))
    try:
        expect_error(
            503, "pool_not_ready", "POST", "pools/" + bad + "/checkout", {"vm_name": bad + "-child"}
        )
        expect_error(404, "vm_not_found", "GET", "vms/" + bad + "-child")
    finally:
        api("DELETE", "pools/" + bad)
    subprocess.run(
        [
            binary,
            "--config",
            str(Path(work) / "config.toml"),
            "--api-url",
            base,
            "pool",
            "create",
            prefix,
            image,
            "--kernel",
            kernel,
            "--initrd",
            initrd,
            "--memory",
            "128",
            "--ready-timeout",
            "15",
            "--ready-command",
            *request,
        ],
        check=True,
        timeout=90,
        stdout=subprocess.DEVNULL,
    )

    def benchmark(width, mode):
        samples = []

        def job(index):
            name = f"{prefix}-{mode}-{index}"
            start = time.monotonic()
            if mode == "cold":
                api("POST", "vms", dict(spec, name=name))
            else:
                api("POST", "pools/" + prefix + "/checkout", {"vm_name": name})
            try:
                args = ["/pool-request", name]
                if mode == "cold":
                    args = [
                        "-c",
                        'until sh /pool-request "$1"; do sleep .1; done',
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
                if result["exit_code"] != 0:
                    raise AssertionError(
                        f"{name} failed first application request: {result['exit_code']}"
                    )
                return time.monotonic() - start
            finally:
                api("DELETE", "vms/" + name)

        errors = []
        readings = [host_sample(data)]
        stop = threading.Event()

        def observe():
            while not stop.wait(0.2):
                readings.append(host_sample(data))

        sampler = threading.Thread(target=observe)
        sampler.start()
        start = time.monotonic()
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=width) as executor:
                for batch in range(3):
                    futures = [executor.submit(job, batch * width + i) for i in range(width)]
                    for future in futures:
                        try:
                            samples.append(future.result())
                        except (OSError, AssertionError, ValueError) as error:
                            errors.append(str(error))
        finally:
            stop.set()
            sampler.join()
        elapsed = time.monotonic() - start
        readings.append(host_sample(data))

        def minimum(key):
            values = [x[key] for x in readings if x[key] is not None]
            return min(values, default=None)

        def delta(key):
            first, last = readings[0][key], readings[-1][key]
            return None if first is None or last is None else last - first

        print(
            json.dumps(
                {
                    "mode": mode,
                    "concurrency": width,
                    "completed": len(samples),
                    "errors": errors,
                    "first_response_s": samples,
                    "p95_s": sorted(samples)[math.ceil(0.95 * len(samples)) - 1]
                    if samples
                    else None,
                    "jobs_per_minute": 60 * len(samples) / elapsed,
                    "min_available_kib": minimum("available_kib"),
                    "min_free_bytes": minimum("storage_free_bytes"),
                    "memory_stall_us": delta("memory_stall_us"),
                    "io_stall_us": delta("io_stall_us"),
                }
            ),
            flush=True,
        )
        if errors:
            raise RuntimeError("pool workload run failed")

    try:
        for width in (1, 2):
            for mode in ("cold", "pool"):
                benchmark(width, mode)
    finally:
        api("DELETE", "pools/" + prefix)


if __name__ == "__main__":
    main(*sys.argv[1:])

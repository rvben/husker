"""Exercise admission and daemon restart with real guests in a disposable PID namespace."""

import concurrent.futures
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def wait_for(predicate, label):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {label}")


def main(binary, kernel, rootfs, initrd, directory):
    if os.getpid() != 1:
        raise RuntimeError("run through the pool gate in its disposable PID and network namespaces")
    data = Path(directory)
    config = data / "config.toml"
    config.write_text(
        f'data_dir = "{data}"\nstate_dir = "{data}"\nresource_limits = false\n'
        'bridge_subnet = "192.0.2.0/24"\nmax_vms = 2\n'
    )
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    spec = {
        "kernel_path": kernel,
        "rootfs_path": rootfs,
        "initrd_path": initrd,
        "mem_size_mib": 128,
        "vcpu_count": 1,
    }
    address = "127.0.0.1:17810"

    def api(method, path, body=None):
        request = urllib.request.Request(
            "http://" + address + "/v1/" + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=60) as reply:
            return json.loads(reply.read() or b"null")

    def healthy():
        try:
            return bool(api("GET", "health"))
        except urllib.error.URLError:
            return False

    def start():
        # Only this harness owns the daemon, its images directory and its descendants.
        env = {k: v for k, v in os.environ.items() if not k.startswith("HUSKER_")}
        proc = subprocess.Popen(
            [binary, "--config", config, "daemon", "--listen", address], env=env
        )
        wait_for(healthy, "daemon health")
        return proc

    def create(index):
        try:
            return api("POST", "vms", {**spec, "name": f"capture-{index}"})
        except urllib.error.HTTPError as error:
            if error.code == 429 and json.load(error)["kind"] == "vm_limit_reached":
                return None
            raise

    def execute(name):
        result = api(
            "POST", f"vms/{name}/exec", {"command": "true", "args": [], "connect_timeout_secs": 30}
        )
        assert result["exit_code"] == 0, result

    def killed_during(future):
        nonlocal daemon
        daemon.kill()
        daemon.wait(timeout=10)
        try:
            future.result(timeout=5)
        except (ConnectionError, urllib.error.URLError):
            pass
        else:
            raise AssertionError("request finished before daemon interruption")
        daemon = start()

    def alive(pid):
        try:
            return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0] != "Z"
        except FileNotFoundError:
            return False

    def restored_member():
        # Bridge attachment follows load and network reconfiguration. Read the PID
        # from the same generation's persisted receipt while readiness is pending.
        with sqlite3.connect(f"file:{data}/husker.db?mode=ro", uri=True) as conn:
            row = conn.execute(
                "SELECT tap_device,vm_id FROM host_resource_leases WHERE vm_name='interrupted'"
                " AND backend_entered=1"
            ).fetchone()
        if row and row[0]:
            result = subprocess.run(
                ["ip", "-json", "link", "show", row[0]], check=False, capture_output=True
            )
            if result.returncode == 0 and json.loads(result.stdout)[0].get("master") == "husker0":
                receipt = data / "vms" / "interrupted" / f"{row[1]}.recovery.json"
                return json.loads(receipt.read_text())["pid"]
        return None

    daemon = start()
    try:
        with concurrent.futures.ThreadPoolExecutor(3) as workers:
            guests = [vm for vm in workers.map(create, range(3)) if vm]
            assert len(guests) == len(api("GET", "vms")) == 2, guests
            names = [vm["name"] for vm in guests]
            list(workers.map(execute, names))
            list(workers.map(lambda n: api("POST", f"vms/{n}/suspend", {}), names))
            first, other = names
            api("DELETE", f"vms/{other}")
            # Retry the exact snapshot after a failed Firecracker load.
            memory = data / "suspend" / guests[0]["id"] / "memory"
            saved = memory.with_suffix(".saved")
            memory.rename(saved)
            try:
                try:
                    api("POST", f"vms/{first}/resume", {})
                except urllib.error.HTTPError as error:
                    assert json.load(error)["kind"] == "vmm_error"
                else:
                    raise AssertionError("restore succeeded without snapshot memory")
                assert api("GET", f"vms/{first}")["state"] == "suspended"
            finally:
                saved.rename(memory)
            api("POST", f"vms/{first}/resume", {})
            execute(first)
            vm = api("GET", f"vms/{first}")
            os.kill(vm["pid"], signal.SIGSTOP)
            pending = workers.submit(api, "POST", f"vms/{first}/suspend", {})
            wait_for(lambda: api("GET", f"vms/{first}")["state"] == "suspending", "capture")
            killed_during(pending)
            assert api("GET", f"vms/{first}")["state"] == "stopped" and not alive(vm["pid"])
            api("DELETE", f"vms/{first}")

            api(
                "POST",
                "pools",
                {
                    **spec,
                    "name": "checkout",
                    "readiness": {"argv": ["sleep", "3"], "timeout_secs": 8},
                },
            )
            member = {"vm_name": "interrupted"}
            pending = workers.submit(api, "POST", "pools/checkout/checkout", member)
            pid = wait_for(restored_member, "restored member on bridge")
            assert alive(pid)
            killed_during(pending)
            assert not alive(pid), f"orphaned Firecracker PID {pid}"
            with sqlite3.connect(f"file:{data}/husker.db?mode=ro", uri=True) as conn:
                assert conn.execute("SELECT count(*) FROM host_resource_leases").fetchone() == (0,)
            api("POST", "pools/checkout/checkout", member)
            execute("interrupted")
            for path, body in (
                ("pools/checkout/checkout", {"vm_name": "excess-member"}),
                ("pools", {**spec, "name": "excess-template"}),
            ):
                try:
                    api("POST", path, body)
                except urllib.error.HTTPError as error:
                    assert error.code == 429 and json.load(error)["kind"] == "vm_limit_reached"
                else:
                    raise AssertionError(f"{path} admitted another VM at the limit")
            api("DELETE", "vms/interrupted")
            api("DELETE", "pools/checkout")
            assert api("GET", "vms") == []
    finally:
        daemon.terminate()
        daemon.wait(timeout=20)


if __name__ == "__main__":
    main(*sys.argv[1:])

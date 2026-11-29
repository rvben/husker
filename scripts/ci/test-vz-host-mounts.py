"""Run the host-mount CLI contract against a private Apple VZ daemon."""

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def exercise(binary, assets, work):
    kernel = assets / "kernels/Image-virt"
    initrd = assets / "kernels/initramfs-virt.gz"
    rootfs = assets / "images/alpine-aarch64.ext4"
    for path in (kernel, initrd, rootfs):
        if not path.is_file():
            raise RuntimeError(f"Missing {path}. Install the ARM64 guest with husker images pull.")

    # Sign a private copy so the test can run alongside other builds.
    signed = work / "husker"
    shutil.copy2(binary, signed)
    entitlements = Path(__file__).resolve().parents[2] / "husker.entitlements"
    subprocess.run(["codesign", "-fs", "-", "--entitlements", entitlements, signed], check=True)
    allowed = work / "allowed"
    source = allowed / "source tree"
    output = allowed / "output"
    source.mkdir(parents=True)
    output.mkdir()
    sample = source / "sample"
    sample.write_text("before")
    config = work / "config.toml"
    config.write_text(f"allowed_mount_host_paths = [{json.dumps(str(allowed))}]\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("HUSKER_")}
    env.update(HUSKER_DATA_DIR=str(work / "data"), HUSKER_API_TOKEN=secrets.token_hex(32))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{listener.getsockname()[1]}"
    url = f"http://{address}"
    cli = [signed, "--config", config, "--api-url", url, "-o", "text"]
    boot = [rootfs, "--kernel", kernel, "--initrd", initrd, "--net", "none", "--memory", "256"]

    def run(*args, expected=0):
        result = subprocess.run(cli + list(args), env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        if result.returncode != expected:
            raise RuntimeError(f"{args}: exit {result.returncode}, expected {expected}\n{result.stderr}\n{result.stdout}")
        return result

    def inventory():
        request = urllib.request.Request(
            url + "/v1/vms", headers={"Authorization": "Bearer " + env["HUSKER_API_TOKEN"]}
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return [vm["name"] for vm in json.load(response)]

    with (work / "daemon.log").open("w+b") as log:
        daemon = subprocess.Popen(cli + ["daemon", "--listen", address], env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while True:
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Private test daemon failed to start")
                try:
                    if inventory() == []:
                        break
                except urllib.error.URLError:
                    time.sleep(0.1)

            denied = run("run", *boot, "--name", "denied", "--mount", f"{work}:/outside", expected=4)
            assert "not allowed for mount" in denied.stderr, denied
            assert inventory() == []

            run("run", *boot, "--name", "live", "--mount", f"{source}:/src:ro", "--mount", f"{output}:/out")
            assert run("exec", "live", "--", "cat", "/src/sample").stdout == "before"
            sample.write_text("after")
            run("exec", "live", "--", "sh", "-ec",
                'for i in 1 2 3 4 5; do [ "$(cat /src/sample)" = after ] && exit 0; sleep 1; done; exit 1')
            assert run("exec", "live", "--", "id", "-u").stdout.strip() == "0"
            blocked = run("exec", "live", "--", "sh", "-c", "printf changed > /src/sample", expected=1)
            assert "read-only" in blocked.stderr.lower(), blocked
            # Request a writable guest mount of the same device. The host
            # must still deny writes when the guest no longer supplies -o ro.
            run("exec", "live", "--", "sh", "-ec",
                "umount /src; mount -t virtiofs -o rw fs0 /src")
            assert run("exec", "live", "--", "cat", "/src/sample").stdout == "after"
            blocked = run("exec", "live", "--", "sh", "-c", "printf changed > /src/sample", expected=1)
            assert any(message in blocked.stderr.lower() for message in ("permission denied", "read-only")), blocked
            assert sample.read_text() == "after"
            run("exec", "live", "--", "sh", "-ec", "printf writable > /out/result")
            assert (output / "result").read_text() == "writable"
            run("destroy", "live", "--yes")

            run("job", *boot, "--name", "oneshot", "--mount", f"{source}:/src:ro",
                "--mount", f"{output}:/out", "--", "cp", "/src/sample", "/out/job-result")
            assert (output / "job-result").read_text() == "after"
            assert inventory() == []
        except BaseException:
            log.seek(max(0, os.fstat(log.fileno()).st_size - 5000))
            print(log.read().decode(errors="replace"), file=sys.stderr)
            raise
        finally:
            try:
                if daemon.poll() is None:
                    for name in inventory():
                        run("destroy", name, "--yes")
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="husker-vz-mount-") as tmp:
        exercise(Path(sys.argv[1]), Path(sys.argv[2]).resolve(), Path(tmp).resolve())
    print("Apple VZ live mounts passed for run and job")

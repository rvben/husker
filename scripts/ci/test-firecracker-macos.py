"""Exercise Husker's ARM64 guest with the Firecracker port on Apple Silicon."""

import argparse
import http.client
import json
import os
import platform
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import deque
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

AGENT_PORT = 52
# Direct-kernel arguments for a Husker guest with an initrd and no network.
BOOT_ARGS = (
    "console=ttyS0 reboot=k panic=1 pci=off "
    "i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd"
)


class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host)


class VsockRejected(ConnectionError):
    pass


@contextmanager
def vsock(path, port):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(2)
        stream.connect(str(path))
        stream.sendall(f"CONNECT {port}\n".encode())
        with stream.makefile("rb") as reader:
            reply = reader.readline(128)
            if not reply.startswith(b"OK ") or not reply.endswith(b"\n"):
                raise VsockRejected(
                    f"vsock port {port} rejected the connection: {reply!r}"
                )
            yield stream, reader


class Guest:
    def __init__(self, stack, work, binary, name):
        self.name = name
        self.api_path = work / f"{name}.api"
        self.vsock_path = work / f"{name}.vsock"
        with (work / f"{name}.log").open("wb") as log:
            self.process = subprocess.Popen(
                [binary, "--api-sock", self.api_path, "--id", name],
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
        stack.callback(self.stop)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"{name}: Firecracker exited with status {self.process.returncode}"
                )
            if self.api_path.exists():
                return
            time.sleep(0.05)
        raise TimeoutError(f"{name}: Firecracker API socket did not appear")

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self.api_path.unlink(missing_ok=True)
        self.vsock_path.unlink(missing_ok=True)

    def api(self, method, path, **body):
        endpoint = str(self.api_path)
        with closing(UnixHTTP(endpoint, timeout=12)) as client:
            client.request(
                method, path, json.dumps(body), {"Content-Type": "application/json"}
            )
            response = client.getresponse()
            if response.status != 204:
                error = response.read(2048).decode(errors="replace")
                raise RuntimeError(
                    f"{self.name}: {method} {path}: HTTP {response.status}: {error}"
                )

    def request(self, **request):
        payload = json.dumps(request).encode()
        with vsock(self.vsock_path, AGENT_PORT) as (stream, reader):
            stream.sendall(struct.pack("!I", len(payload)) + payload)
            (length,) = struct.unpack("!I", reader.read(4))
            if length > 65536:
                raise RuntimeError(f"{self.name}: unexpected agent frame size {length}")
            return json.loads(reader.read(length))

    def wait_agent(self):
        deadline = time.monotonic() + 15
        while True:
            try:
                reply = self.request(type="Ping")
                break
            except (OSError, struct.error) as error:
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"{self.name}: guest agent unavailable"
                    ) from error
                time.sleep(0.2)
        expect(reply, {"type": "Pong"}, f"{self.name}: agent ping")

    def run(self, command):
        reply = self.request(
            type="Exec",
            command="sh",
            args=["-ec", command],
            working_dir=None,
            env=[],
            timeout_secs=5,
        )
        if reply.get("type") != "Exec" or reply.get("exit_code") != 0:
            raise RuntimeError(f"{self.name}: {command!r} failed: {reply}")
        return reply["stdout"].strip()


def expect(actual, expected, what):
    if actual != expected:
        raise RuntimeError(f"{what}: expected {expected!r}, got {actual!r}")


def clone_disk(source, destination):
    subprocess.run(["/bin/cp", "-c", source, destination], check=True, timeout=10)


def exercise(stack, work, binary, kernel, initrd, rootfs):
    root = work / "root.ext4"
    snapshot = {
        "snapshot_path": str(work / "state"),
        "mem_file_path": str(work / "memory"),
    }
    clone_disk(rootfs, root)

    template = Guest(stack, work, binary, "template")
    template.api(
        "PUT",
        "/boot-source",
        kernel_image_path=str(kernel),
        initrd_path=str(initrd),
        boot_args=BOOT_ARGS,
    )
    template.api(
        "PUT",
        "/drives/rootfs",
        drive_id="rootfs",
        path_on_host=str(root),
        is_root_device=True,
        is_read_only=False,
    )
    template.api("PUT", "/machine-config", vcpu_count=1, mem_size_mib=256)
    template.api("PUT", "/vsock", guest_cid=3, uds_path=str(template.vsock_path))
    template.api("PUT", "/actions", action_type="InstanceStart")
    template.wait_agent()
    expect(template.run("uname -m"), "aarch64", "guest architecture")
    try:
        with vsock(template.vsock_path, AGENT_PORT + 1):
            raise RuntimeError("Unexpected vsock handshake on an unused guest port")
    except (VsockRejected, TimeoutError):
        pass
    template.wait_agent()
    print(
        "PASS: ARM64 guest boot, vsock Ping and Exec, and unused port rejection",
        flush=True,
    )

    template.run(
        "mkdir -p /mnt/smoke; mount -t tmpfs tmpfs /mnt/smoke; "
        "echo warm >/mnt/smoke/value; echo warm >/etc/husker-smoke; sync"
    )
    template.api("PATCH", "/vm", state="Paused")
    template.api("PUT", "/snapshot/create", snapshot_type="Full", **snapshot)
    template.stop()
    template_disk = root.rename(work / "template.ext4")

    guests = []
    for name in ("left", "right"):
        disk = work / f"{name}.ext4"
        clone_disk(template_disk, disk)
        guest = Guest(stack, work, binary, name)
        # The snapshot opens its recorded path. Point that path at the private
        # disk during load, then rebind the paused device to the disk's own path.
        disk.rename(root)
        try:
            guest.api(
                "PUT",
                "/snapshot/load",
                **snapshot,
                resume_vm=False,
                vsock_override={"uds_path": str(guest.vsock_path)},
            )
        finally:
            root.rename(disk)
        guest.api("PATCH", "/drives/rootfs", drive_id="rootfs", path_on_host=str(disk))
        files = subprocess.run(
            ["/usr/sbin/lsof", "-Fn", "-a", "-p", str(guest.process.pid), str(disk)],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if files.returncode or f"n{disk}" not in files.stdout.splitlines():
            raise RuntimeError(
                f"{name}: could not verify Firecracker's private disk {disk}"
            )
        guests.append(guest)

    read_markers = "cat /mnt/smoke/value /etc/husker-smoke"
    for guest in guests:
        guest.api("PATCH", "/vm", state="Resumed")
        guest.wait_agent()
        expect(
            guest.run(read_markers),
            "warm\nwarm",
            f"{guest.name}: restored RAM and disk",
        )
        guest.run(
            f"echo {guest.name} >/mnt/smoke/value; echo {guest.name} >/etc/husker-smoke; sync"
        )
    for guest in guests:
        expect(
            guest.run(read_markers),
            f"{guest.name}\n{guest.name}",
            f"{guest.name}: independent RAM and disk writes",
        )
    print(
        "PASS: two live restores with separate vsock sockets, RAM and writable root disks",
        flush=True,
    )


def deadline(_signal, _frame):
    raise TimeoutError("Firecracker macOS smoke test exceeded 60 seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary", required=True, help="Path to the firecracker-macos executable"
    )
    parser.add_argument(
        "--assets", type=Path, default=Path.home() / ".local/share/husker"
    )
    args = parser.parse_args()
    if sys.platform != "darwin" or platform.machine() != "arm64":
        parser.error(
            "The smoke test requires an Apple Silicon Mac with native ARM64 Python"
        )
    binary = Path(args.binary).expanduser().resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error(
            "Set FIRECRACKER_MACOS_BIN to the path of the firecracker-macos executable"
        )
    assets = args.assets.expanduser().resolve()
    kernel = assets / "kernels/Image-virt"
    initrd = assets / "kernels/initramfs-virt.gz"
    rootfs = assets / "images/alpine-aarch64.ext4"
    for asset in (kernel, initrd, rootfs):
        if not asset.is_file():
            parser.error(
                f"Missing {asset}. Install the ARM64 assets with husker images pull."
            )

    # Keep paths short enough for macOS Unix-domain socket addresses.
    with tempfile.TemporaryDirectory(prefix="husker-fc-", dir="/tmp") as directory:
        work = Path(directory).resolve()
        signal.signal(signal.SIGALRM, deadline)
        try:
            with ExitStack() as stack:
                signal.alarm(60)
                try:
                    exercise(stack, work, binary, kernel, initrd, rootfs)
                finally:
                    signal.alarm(0)
        except (
            OSError,
            RuntimeError,
            ValueError,
            http.client.HTTPException,
            struct.error,
            subprocess.SubprocessError,
        ) as error:
            for log in sorted(work.glob("*.log")):
                with log.open(errors="replace") as lines:
                    print(f"\n{log.name} (last 15 lines)", file=sys.stderr)
                    print("".join(deque(lines, maxlen=15)), file=sys.stderr, end="")
            sys.exit(f"Firecracker macOS smoke test failed: {error}")


if __name__ == "__main__":
    main()

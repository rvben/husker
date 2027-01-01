# Husker

An open-source microVM manager built on [Firecracker](https://firecracker-microvm.github.io/) (Linux) and [Apple Virtualization.framework](https://developer.apple.com/documentation/virtualization) (macOS).

- Boot lightweight VMs in seconds (about 1s from a warm pool)
- Execute commands, transfer files, open interactive shells
- Stream serial console logs
- Port forwarding (nftables NAT on Linux, a userspace TCP proxy on macOS)
- REST API + CLI
- Prepared development images, detached agent sessions, and private previews
- Synchronous Python client for VM lifecycle, commands, files, and sessions
- Durable hard expirations for externally orchestrated ephemeral VMs
- Cloud-init style userdata scripts

## Status

Pre-1.0. The core feature set works and has test coverage, but:

- The HTTP API, CLI flags, config schema, and on-disk state layout may change without a deprecation period.
- The Linux/Firecracker backend is more mature than the macOS/Apple VZ backend.
- It has not been run at scale or under production workloads.
- Security features (token auth, rate limiting, encrypted secrets) exist but have had limited review. Don't expose the daemon to an untrusted network.

Useful for experimentation, local development, and CI. Not recommended for production.

## Where Husker is useful

Husker works best as an execution plane beside your long-lived infrastructure:

- disposable sandboxes for risky agent or dependency-heavy commands;
- memory-isolated build offload with explicit artifact return;
- single-use CI runners replaced from a clean image after every job;
- scheduled scripts that need secrets and network access but no permanent host;
- trusted integration VMs that can reach private registries and test services;
- warm pools for repeated short tasks where cold-start latency dominates.

Keep databases, ingress, monitoring, and other durable services on the platform
already responsible for their state. Separate untrusted internet-only jobs from
trusted jobs that need private-network access instead of weakening one shared
boundary.

## Quick Start

For the prepared-image, agent, and private-preview workflow, see
[Development computers](docs/development-computers.md).

For a browser an agent can see and control, [prepare a desktop](docs/desktops.md).
On Firecracker, run `husker desktop warm browsers` once, then
`husker desktop new web --pool browsers` to get a VM with Firefox already open.

### Install

macOS (Homebrew):

```bash
brew install rvben/tap/husker
```

Linux & macOS (installer script):

```bash
curl -sSfL https://raw.githubusercontent.com/rvben/husker/main/install.sh | sh
```

Cross-platform (PyPI):

```bash
pip install husker
```

Pinning a version: `curl -sSfL https://raw.githubusercontent.com/rvben/husker/main/install.sh | HUSKER_VERSION=v0.1.2 sh` or `pip install husker==0.1.2`.

### First boot

```bash
# Fetch the default kernel + rootfs for this host
husker images pull

# Start the daemon
husker daemon &

# Confirm it came up (checks the daemon, images, and backend)
husker doctor

# Boot a VM
husker run --name hello --cpus 2 --memory 512

# Interact
husker exec hello -- uname -a
husker shell hello
husker cp local.txt hello:/tmp/local.txt
husker logs hello -f

# Clean up
husker destroy hello
```

In text mode, `husker exec` streams stdout and stderr while the command runs.
`--output json` intentionally returns one complete result document after exit,
which keeps automation atomic and machine-readable. VMs using an older guest
agent remain compatible but buffer output until their image is refreshed.

Use `-i` (or `--stdin`) with `exec` or `job` to feed a command from a pipe
or file. For example, `husker -o text job -i -- sha256sum < artifact.tar`
prints the guest's checksum. Input is binary-safe and the command receives EOF
when the input ends. JSON output still arrives as a single result. This requires
a daemon with stdin support and guest agent protocol v8 or later.

On Linux, `husker run` needs `firecracker` on `PATH`. If it's missing, husker prompts to download a pinned release into the data directory. For non-interactive use (CI, scripts), set `HUSKER_AUTO_INSTALL_FIRECRACKER=1` to skip the prompt.

`husker images pull` fetches the latest image set from the `images-*`
[GitHub Releases](https://github.com/rvben/husker/releases) and verifies each
asset against the published `SHA256SUMS`. If no image release is published yet
for this arch, the command will fail - use the BYO path below in the meantime.

## BYO kernel / rootfs

If you want to use your own images, pass `--kernel` and the rootfs path:

```bash
husker run /path/to/rootfs.ext4 --kernel /path/to/vmlinux
```

## Docker inside a VM

The default Husker kernel includes the namespaces, cgroup BPF, OverlayFS,
bridge/veth, nftables, iptables compatibility, and seccomp support required by
Docker, containerd, and runc. Allocate enough disk and memory for the daemon and
its image store; the 128 MiB VM default is intended for lightweight jobs, not a
container daemon.

```bash
husker run alpine:latest --name docker-host --cpus 2 --memory 1024 --disk-size 4G
husker exec docker-host -- apk add --no-cache docker
husker shell docker-host

# Inside the VM:
dockerd >/var/log/dockerd.log 2>&1 &
docker run --rm alpine:latest echo container-ok
```

Running an OCI image directly with `husker job <image>` remains lighter when a
nested container daemon is unnecessary. See [Docker and container runtimes](docs/container-runtimes.md)
for usage, kernel compatibility, and troubleshooting details.

## Hot Pools

A **pool** is a pre-warmed, suspended template VM that husker forks fresh,
isolated VMs from in about a second, instead of a 6-8s cold boot. Each fork
inherits the template's already-booted state (kernel up, guest agent running,
whatever you installed), so checkouts are fast and start from a known-good
baseline. Hot pools build on Firecracker's snapshot/restore (Linux).

```bash
# Create a pool: boots a template VM once, warms it, then suspends it.
husker pool create web --vcpus 2 --memory 512

# Fork a fresh, isolated VM out of the pool (~1s).
husker pool checkout web --name task-42
husker exec task-42 -- ./run-tests.sh
husker destroy task-42

# Inspect and tear down.
husker pool list
husker pool get web
husker pool delete web
```

For a service that starts after the guest agent, pass a guest readiness command
as the last option. A PostgreSQL image can check whether it accepts connections.

```bash
husker pool create db /images/postgres.ext4 --ready-timeout 30 --ready-command pg_isready -q
```

Husker waits for exit zero before capturing the template and again before
returning each restored member. The command can be retried, so keep it
idempotent and quick on checkout. During template creation only, the daemon
sets `HUSKER_POOL_TEMPLATE_SECS` to the remaining guest command timeout in
seconds on each attempt. A workload can use that time to finish one-time
startup work before capture. Unset the variable before launching long-lived
processes if they should not inherit it.

The deadline applies separately to each check (1 to 300 seconds, default 30).
A checkout waits at most 30 seconds before failing with `pool_not_ready` and
rolling back the member. The daemon's command policy applies at creation and
checkout. Pools without a readiness command use guest-agent readiness.

Concurrent checkouts each get their own IP, vsock CID and private rootfs.
Husker uses copy-on-write when the host filesystem supports it.
Each member inherits the template's memory and disk contents. If the template
holds customer data or credentials, reserve that pool for the same customer.
For a shared base image, inject per-job credentials after checkout.

`run` and `job` can draw straight from a pool with `--pool`, the fast path for
sandboxing untrusted or agentic work. The image and boot flags come from the
pool's template, so pass only `--name` (plus `job`'s `--sync-cwd`/`--out`) and
your command:

```bash
# One-shot: fork from the pool, run the command, then destroy the VM.
husker job --pool web -- make test

# Long-lived: fork from the pool instead of cold-booting.
husker run --pool web --name preview
```

### Return unused guest memory to the host

On Linux with Firecracker 1.16.2 or newer, set the following at the top
level of the daemon's TOML file and restart the daemon.

```toml
firecracker_free_page_reporting = true
```

New Firecracker guests can then return unused pages after a memory burst
and reuse the RAM on demand. The guest keeps its configured RAM size.
Host admission still reserves the full limit, and manual resizing still
requires `--balloon`. Reporting is off by default. QEMU and Apple VZ are
unaffected.

Snapshots retain the device configuration from boot. Recreate existing
pools to change the setting in either direction. Custom Linux guests need
`CONFIG_VIRTIO_BALLOON` and `CONFIG_PAGE_REPORTING` and must load the driver.
See the [pool memory benchmark](docs/performance/slo.md#pool-memory-reclamation)
to check how much memory returns to the host.

## Configuration

Copy `config.example.toml` to one of the discovery paths:

1. `~/.config/husker/config.toml` (user)
2. `/etc/husker/config.toml` (system)

Or pass `--config /path/to/config.toml` explicitly. See `config.example.toml` for all available fields.

## Platform Support

| Platform | Backend | Networking | Status |
|----------|---------|------------|--------|
| Linux x86_64 | Firecracker | TAP + nftables NAT, port forwarding | Usable |
| macOS ARM64 | Apple Virtualization.framework | Shared NAT (VZ-managed), port forwarding (userspace proxy) | Experimental |
| Linux x86_64 | QEMU/KVM | TAP + nftables NAT, port forwarding | Experimental |

macOS 13 (Ventura) or later is required on Apple Silicon; Apple VZ suspend and
resume need macOS 14 or later. Intel macOS and Windows are not supported
(Windows: use WSL2). Linux also
supports aarch64 (agent-less build - see below).

### Feature support by backend

| Feature | Firecracker (Linux) | QEMU (Linux) | Apple VZ (macOS) |
|---------|:---:|:---:|:---:|
| Direct-kernel boot | ✓ | ✓ | ✓ |
| Cloud images (`--cloud-image`) | — ¹ | ✓ (UEFI/OVMF) | ✓ (EFI) |
| macOS guests (`--macos`) | - | - | ✓ ⁴ |
| `exec` / `shell` / file copy | ✓ | ✓ | ✓ |
| One-shot jobs (`husker job`) | ✓ | ✓ | ✓ |
| Self-healing services | ✓ | ✓ | ✓ ² |
| Persistent volumes (`--volume`) | ✓ | ✓ | ✓ ² |
| Host bind-mounts (`--mount`) | No | Yes (VirtioFS) | Yes (direct-kernel Linux guests) |
| Memory balloon (`--balloon`) | ✓ | ✓ | ✓ |
| Bridged LAN (`--net bridged`) | — | ✓ ³ | — |
| Offline network (`--net none`) | ✓ | ✓ | ✓ (no NIC attached) |
| Per-VM egress allowlist (API `network: filtered`) | ✓ | ✓ | — |
| Snapshots | ✓ | — | — |
| Fork / pool checkout | ✓ | — | — |
| Suspend / resume, idle suspend | ✓ | — | ✓ ⁵ |

Notes:
1. Cloud-image boot needs UEFI; Firecracker does direct-kernel boot only, so use `--vmm qemu` on Linux for cloud images.
2. On macOS, `--volume` and services are not yet supported together with `--cloud-image` (both work with the default rootfs).
3. Bridged networking requires a cloud-image VM (so `--vmm qemu`) plus the `lan_bridge` config option, and is Linux-only.
4. Apple Silicon only. See [macOS guests](#macos-guests) below.
5. Apple VZ saves memory and device state with Virtualization.framework, so
   running processes survive `husker suspend` and `husker resume`. Each VM is
   checked individually and refused with the reason when it has host mounts, a
   persistent volume, or an EFI or macOS guest. If a saved state cannot be
   restored, `husker resume` boots the VM from its disk and says so (memory and
   running processes are lost). Fork and pools stay Firecracker-only. A VM is
   suspendable once it has booted under a daemon that includes this support.
   The saved state holds only memory with non-zero contents, so it grows with
   what the guest uses, not its configured size. Direct-kernel VZ guests boot
   with `init_on_free=1`, which zeroes memory as the guest frees it, so deleted
   files and dropped caches are not saved either. The kernel puts the cost of
   this at 3-5% of guest performance for most workloads, plus clearing all
   guest memory once at boot.

Only the two primary targets (Linux x86_64 and macOS ARM64) ship with the
embedded guest agent. The Linux ARM64 and Intel-macOS builds are agent-less:
`husker run` boots, but `exec`/`shell`/`cp` and cloud-image VMs need the agent, so
they will report the agent as unreachable. `husker doctor` flags a missing embedded
agent. Use a primary-target build for full functionality.

### QEMU/KVM backend (Linux)

Besides Firecracker microVMs, husker can run full QEMU/KVM VMs on Linux. Select it
with `vmm = "qemu"` in the config file or `HUSKER_VMM=qemu`. Requires `/dev/kvm`,
`/dev/vhost-vsock` (load the `vhost_vsock` kernel module), and `qemu-system-x86_64`
on `PATH` (override with `HUSKER_QEMU_BIN`).

Current scope is direct-kernel boot (same kernel + rootfs model as the Firecracker
backend), with the guest agent reachable over vsock. Cloud-image boot via UEFI/OVMF
is also supported - see the Cloud Images section below.

QEMU on Linux and Apple VZ on Apple Silicon support **host bind-mounts** for
direct-kernel Linux guests. Share a daemon-host directory in real time with `--mount <host>:<guest>[:ro]`. See [docs/host-mounts.md](docs/host-mounts.md).

**Guest kernel requirement:** the QEMU backend uses the `q35` machine, which puts the
root disk, NIC, and vsock device on the PCI bus, so the guest kernel must have
`CONFIG_VIRTIO_PCI` (and an initramfs if `virtio_blk` is a module). The default husker
images satisfy this. Firecracker's own kernels are built for virtio-MMIO only and will
panic under QEMU with `Cannot open root device "vda"`. The husker default images and
most distro kernels work as-is.

### Cloud Images

husker can boot stock cloud images (Ubuntu, Debian, etc.) on both platforms:

- **Linux:** QEMU/OVMF (UEFI boot). Requires `ovmf_code` and `ovmf_vars` in config.
- **macOS (Apple Silicon):** Apple Virtualization.framework with built-in EFI.

#### macOS prerequisites

```bash
brew install qemu        # qemu-img is used for qcow2-to-raw conversion
brew install e2fsprogs   # debugfs/resize2fs: refresh the guest agent in rootfs clones, grow rootfs images
```

Homebrew installs e2fsprogs keg-only; husker finds it in the keg without any
PATH changes, and `husker doctor` reports which tools it found.

#### Example (macOS)

```bash
# Download a cloud image (ARM64 for Apple Silicon)
curl -LO https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-arm64.img

husker run --name ubuntu \
  --cloud-image ubuntu-24.04-server-cloudimg-arm64.img \
  --ssh-key ~/.ssh/id_ed25519.pub
```

Networking uses VZ shared NAT; the guest gets a DHCP address in the `192.168.64.x`
range. The guest IP appears in `husker info ubuntu` once the agent reports it (typically
within 20-30 seconds of first boot). Connect with `husker shell ubuntu` or via SSH once
the IP is known.

**Not yet supported on macOS with cloud images:** `--volume`, `--balloon`, and services
(`husker service`). On macOS, host mounts require a direct-kernel Linux guest. Bridged
networking (`--net bridged`) requires a Linux daemon.

### macOS guests

On Apple Silicon, husker runs macOS itself as a guest through
Virtualization.framework: install an image from Apple's latest restore image
(or a local IPSW), provision the guest agent into it once, then boot VMs from it
(up to two at a time, Apple's limit), each with its own cloned disk and
machine identifier.

```bash
husker macos install sonoma                                   # downloads the latest IPSW and installs it
sudo husker macos provision ~/.local/share/husker/macos/sonoma # installs the guest agent (needs root)
husker run --macos sonoma --name mac1
husker exec mac1 -- sw_vers
```

See [docs/macos-guests.md](docs/macos-guests.md) for requirements, options and limitations.

## Alternatives

husker is one of several ways to run microVMs. Rough positioning:

| Tool | Backend | Focus | Notes |
|---|---|---|---|
| **husker** | Firecracker (Linux) + Apple VZ (macOS) | Single-host VM manager with a REST API and CLI | SQLite-backed state, port forwarding, guest agent over vsock. |
| [Ignite](https://github.com/weaveworks/ignite) | Firecracker | Docker-image-style workflow on Firecracker | Archived by Weaveworks; Linux only. |
| [firecracker-containerd](https://github.com/firecracker-microvm/firecracker-containerd) | Firecracker | containerd runtime backed by microVMs | Kubernetes-friendly; Linux only. |
| [krunvm](https://github.com/containers/krunvm) | libkrun | OCI-image microVMs on macOS | No daemon; ephemeral per-command VMs. |
| [Lima](https://github.com/lima-vm/lima) | QEMU (+ VZ on macOS) | Full Linux VMs as a dev environment | Heavier than Firecracker; broader guest support. |

Pick husker if you want Firecracker on Linux with a matching Apple VZ path on macOS, driven by a single CLI + daemon.

## Architecture

```
CLI (husker) ──> REST API (husker-api) ──> Core (husker-core)
                                           ├── VMM (husker-vmm)      Firecracker / Apple VZ
                                           ├── State (husker-state)  SQLite persistence
                                           ├── Net (husker-net)      TAP devices, IP allocation
                                           └── Storage (husker-storage) Rootfs cloning
                                       Guest Agent (husker-agent) ←── Proto (husker-agent-proto)
```

Host-guest communication uses vsock (port 52). Messages are length-prefixed JSON with base64-encoded binary payloads.

Once the daemon is running, the REST API is browsable at `http://127.0.0.1:7777/docs` (Swagger UI), with the raw OpenAPI schema at `/api-docs/openapi.json`.

External orchestrators can attach a hard lifetime when creating a VM by adding
`expires_after_secs` and an optional informational `owner` to `POST /v1/vms`.
The deadline is stored atomically with the VM record, is not extended by guest
activity, appears as `expires_at`/`owner` in VM responses, and is reaped by the
daemon even if the orchestrator disappears. See [Werkt integration](docs/werkt.md)
for the intended execution-plane boundary.

### Shared Linux hosts

On a loopback-only Linux daemon with a single runner, set the following in
`config.toml`. Leave `api_token` and `max_vms` unset. Supply a dedicated
random `HUSKER_RESERVED_TOKEN` (at least 32 visible ASCII characters) to
the daemon and the scheduler alone. Check `husker -o json capabilities`
for `shared_host: true` before installing the binary.

```toml
resource_limits = true
host_memory_reserve_mib = 1024

[shared_host]
reserved_guest_mib = 1536

[shared_host.lifetimes]
default_secs = 1800
max_secs = 3600
reserved_max_secs = 10800
```

New manual VMs, restores, forks and pool checkouts expire after 30 minutes
by default. The API accepts shorter deadlines and up to one hour. Check
`expires_at` on creation or use `husker info NAME`. Activity never renews
the deadline. Move durable files outside the guest before it expires.
Drain existing guests before enabling the policy. It leaves existing
records, service instances and suspended pool templates alone.

An ordinary boot must leave room for the host, one runner including its
VMM overhead, and 256 MiB for changes in host usage. With these settings
and default overhead that totals 3072 MiB while the runner is absent.
The scheduler sends `Authorization: Bearer <token>` to `POST /v1/vms`
with explicit `mem_size_mib` and `expires_after_secs`. It can use the
reserved memory for up to three hours, subject to the host reserve.
Names and owner labels grant no priority. This policy controls VM memory
admission on one daemon. Other host workloads can still consume RAM.

Linux API clients can request a default-deny egress boundary with
`network: "filtered"` and explicit hostname/protocol/port entries. Husker
resolves and pins those entries before boot, then restores the concrete policy
after daemon restarts. See [Per-VM egress policies](docs/security/egress-policies.md).

## Security

- [Threat model](docs/security/threat-model.md) — STRIDE analysis and residual risks.
- [Hardening guide](docs/security/hardening-guide.md) — deployment posture and config recommendations.
- [Per-VM egress policies](docs/security/egress-policies.md) — filtered-network API contract and limits.
- Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/rvben/husker/security/advisories/new). See [SECURITY.md](SECURITY.md).

The daemon defaults to loopback-only. Don't bind it on a public interface without a bearer token and a terminating reverse proxy.

## Troubleshooting

**`husker run` can't find `firecracker` (Linux)**
On a TTY, husker prompts to download a pinned release. For scripted/CI use, set `HUSKER_AUTO_INSTALL_FIRECRACKER=1` to skip the prompt, or install Firecracker yourself from [the releases page](https://github.com/firecracker-microvm/firecracker/releases).

**A resumed or forked VM stops right after its restore, or the daemon warns about the Firecracker version (Linux)**
Install Firecracker 1.16.2 or later. On x86_64, releases before 1.16.1 do not save one CPU register (`IA32_XSS`) in a snapshot: on a host with Linux 6.18 or newer and a CPU with CET, a restored guest can panic, which loses its memory; its disk is kept. On every architecture, releases before 1.16.2 let the root user of a restored guest that has a balloon device reach the memory of the Firecracker process under some host memory conditions (CVE-2026-122192). For the copy husker downloaded itself, remove `bin/firecracker` from the data directory, and run `husker run` with `HUSKER_AUTO_INSTALL_FIRECRACKER=1` or let it prompt; then restart the daemon. Firecracker 1.16.2 cannot load VMs that an earlier release suspended, so resume those before you upgrade. A VM you missed stays suspended, and the earlier release can still resume it. `firecracker --version` prints the installed version.

**`husker run` reports `kvm_init: permission denied` (Linux)**
Add your user to the `kvm` group: `sudo usermod -aG kvm $USER` and re-login.

**`husker run` fails on macOS with a virtualization entitlement error**
The binary needs the `com.apple.security.virtualization` entitlement. `pip`, `brew`, and the installer script all ship a codesigned binary. If you built from source, run `make install` — it ad-hoc signs via `husker.entitlements`.

**macOS: VM boots but exits immediately**
Apple VZ needs an initramfs to mount the rootfs. If you're using custom images, make sure `--initrd` points at a matching initramfs (see `guest/build-initramfs.sh`).

**`husker daemon` binds but the CLI can't connect**
The CLI defaults to `http://127.0.0.1:7777`. If the daemon listens elsewhere, pass `--api-url http://host:port` (and `--api-token` if auth is enabled).

**Rootfs edits don't take effect on macOS**
Use `make update-rootfs` to inject changes via `debugfs` (works in LXC and macOS). Loop-mounting doesn't work on macOS.

## Development

Requires Rust 1.90+ and cargo-nextest.

```bash
make build          # Debug build
make build-release  # Release build (LTO, stripped)
make build-agent    # Static musl agent for guest VMs
make test           # Full test suite
make test-unit      # Unit tests only
make lint           # fmt-check + clippy
make check          # Type check
make install        # Install (auto-detects macOS, signs binary)
```

### Running a Development VM

```bash
make run-daemon                     # Start daemon
make build-agent-aarch64            # Build ARM64 agent (macOS guests)
make update-rootfs                  # Inject agent into rootfs image
```

### Systemd

A systemd unit file is provided at `contrib/husker.service`. Keep its `KillMode=mixed`: with systemd's default `control-group` mode every guest is signalled together with the daemon on stop, so guests die before the daemon can drain them, and with `process` a guest that outlives the drain keeps running after the unit has stopped. `scripts/deploy-linux.sh` refuses to stop a unit with any other mode.

## Contributing

Issues and pull requests welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the dev workflow and commit conventions.

## License

See [`LICENSE`](LICENSE).

## Releasing

Vership owns versioning, changelog generation, release commits, and tags. See
[the release runbook](docs/releases.md) for the verified workflow and recovery policy.

## Session submission pilot

`POST /v1/vms/{name}/session-submissions` accepts the usual exec fields plus a
non-secret `idempotency_key`. It requires guest agent protocol v7 or later and
returns the same session for identical submissions in the same VM generation.
Changed resolved command/environment/timeout values and removed sessions are
conflicts. Policy or injected-secret changes can therefore invalidate a replay;
use the original effective specification, or inspect the existing session.

The guest durably publishes a v1 specification hash and status before spawning.
An accepted command interrupted before spawn is reported interrupted rather than
executed again. Its environment and arguments are not stored in the receipt.
Removed submission IDs retain bounded receipts until VM destruction. The 1024
receipt budget blocks new replay acceptances, while cleanup and ordinary sessions
remain available. This endpoint is intended for disposable VMs: do not upgrade or
downgrade the agent in place while retaining a replay ledger. Rebuild the image
and replace the VM instead. The older `/sessions` endpoint retains its existing
start/remove semantics.

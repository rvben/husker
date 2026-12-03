# Development computers

Prepare a development image once, create a VM from it, start detached commands,
reconnect to their logs, and preview an application through the selected daemon.
The native CLI works with HTTP, HTTPS, and SSH contexts. A Mac can drive a Linux
Firecracker host without exposing its daemon port.

This workflow requires the updated daemon **and guest agent protocol v5 or
newer** (the current agent speaks v6).
Rebuild prepared images after upgrading the guest agent; updating the host binary
alone does not update an existing guest disk. Earlier guest agents receive an
explicit capability error for sessions and tunnels.

## Prepare and create

On a Linux host, build the daemon with the embedded guest agent using
`make build-with-agent` (or the release equivalent), and install the current
container-capable kernel. Configure the daemon's default kernel before preparing
an image. OCI import and the Ubuntu preparation recipe require Linux; suspend and
fork require Firecracker. The session and tunnel protocols work across backends.

```sh
# Optional: select an existing Linux host from a Mac client.
husker context add dev ssh://user@linux-host
husker context use dev

# Downloads Ubuntu and installs tools inside a disposable builder VM.
husker dev prepare --image dev-v1
husker dev new project --image dev-v1
husker dev check project
```

The image includes Git, Node 22, Python, Rust, Docker/Compose, Codex, and Claude
Code. `dev new` starts Docker and checks the installed tools before returning.
`/workspace` belongs to the `developer` user, which has sudo and Docker access
inside the VM. The root disk defaults to 20 GiB and memory to 4 GiB.

Use `--base ubuntu@sha256:...`, `--rust`, `--codex`, and `--claude` to pin the base
and agent versions. Defaults follow the Ubuntu tag, Node 22 release line, and
latest npm agent packages. Apt packages follow the configured Ubuntu repositories.
Resolved tool/package versions are recorded at `/etc/husker/dev-manifest.txt`;
this is a record of the build, not a hermetic-build guarantee.

Preparation does not inject credentials. Common agent credential directories and
session logs are cleared before committing the stopped builder to the immutable
image catalog. Supply credentials only after creating a working VM. An existing
image name is refused before creating a builder. A setup failure retains its
builder for inspection and reports its name; destroy that VM when finished.

## Detached agents and commands

```sh
# Store a runtime credential through the existing secret CLI, then refer to it.
# Agent credentials may also be supplied with --env-file.
husker prompt project 'Implement the task and run its tests' \
  --secret OPENAI_API_KEY=agent-key

# The result contains session.id. Keep it to reconnect from another client.
husker session project list
husker session project get SESSION_ID
husker events project SESSION_ID --follow

# Any noninteractive command can run as a detached session.
husker session project start --workdir /workspace --timeout 3600 -- \
  runuser -u developer -- sh -c 'cargo test'

husker session project cancel SESSION_ID
husker session project remove SESSION_ID --yes
```

`prompt` runs as `developer`, defaults to Codex, and accepts `--agent claude`.
The prompt is passed as one argument. It starts immediately and returns a session
ID; following its events is a separate operation. Interrupting `events --follow`
detaches the viewer. Cancellation kills the command's process group, including
nested tools. Sessions are noninteractive: stdin is closed, and approvals that
require an interactive terminal cannot be answered through this interface.

Logs and outcomes live under `/var/lib/husker/sessions` on the guest disk.
Arguments and environment are not stored in session metadata; command output can
still contain anything the executed program prints. There are at most 16 running
and 128 retained sessions per VM. Each log retains up to 4 MiB of raw output or
4,096 chunks, whichever comes first, while continuing to drain excess output.
`output_truncated` records truncation. Remove finished sessions to free retention
slots. The daemon's execution policy and timeout ceiling apply to sessions too.

For automation, `--output json events ... --after CURSOR` returns a page of
base64 stdout/stderr events, `next_cursor`, and `has_more`. Cursors start at 1;
pass the last consumed sequence to reconnect without replaying earlier output.

An active session pins the VM against idle suspension while the daemon can monitor
it. An explicit suspend (Firecracker or Apple VZ) still pauses it; monitoring waits for resume
and releases its idle guard while suspended so the configured suspend TTL applies.
If the guest stays unreachable for 30 seconds while the VM reports running, the
monitor releases its idle guard and emits a warning. Accepted starts transfer the start/monitor handoff to the daemon, so cancelling
the HTTP request does not cancel it. Guest session RPCs have a 10-second transport
deadline. An unkeyed timed-out start may already have been accepted: list sessions before
retrying to avoid duplicate commands, or use a
[replay-safe submission](#replay-safe-submission). Client disconnects do not stop the command. Guest-agent restart marks unfinished sessions interrupted;
stop/reboot/VM destruction do not preserve live processes. Completed logs survive
agent restarts while the disk remains available. Empty unpublished start
transactions are recovered on restart; incomplete records with retained output
are preserved for inspection. Status publication is atomic and synced to disk.
The daemon logs session start/outcome audit events without storing arguments or
environment values in those events. Prometheus exposes
`husker_detached_sessions_total` and `husker_preview_connections_total`.

## Replay-safe submission

Automation that must survive lost responses submits commands with an execution
key through `POST /v1/vms/{name}/session-submissions`. The body takes the usual
exec fields plus a required `idempotency_key` of 1 to 128 UTF-8 bytes. It is a
separate endpoint so that an older daemon fails the request instead of ignoring
the replay policy. It needs guest agent protocol v6; unkeyed starts keep
working on v5 guests.

```python
# Journal the key and the VM's UUID before this call.
session = vm.start(["cargo", "test", "--offline"], workdir="/workspace",
                   timeout_secs=1200, idempotency_key="job/stage/round/check-0")
```

The key is scoped to one **VM generation**, not to the VM's reusable name.
Recreating a VM with the same name starts a new scope, so check that the VM's
UUID still matches your journal before retrying after a reconnect. Keys are
non-secret correlation data, shared by every operator of the daemon; they are
not per-user authorization.

Before spawning, the guest stores and syncs a hash of the effective executable,
ordered argv, working directory, resolved environment and timeout. Replaying
the same key with an identical command returns the same session (201); any
difference returns 409. The daemon canonicalizes environment order, but a
rotated secret or a changed daemon policy changes the hash and causes a
conflict. Plaintext argv and environment are not kept in the receipt. Treat the
hashes of sensitive inputs as sensitive too.

- **Lost response:** retry with the identical key and command.
- **Guest restart:** accepted but unfinished work, including a crash between
  acceptance and spawn, is marked interrupted. Replay returns the interruption
  and never runs the command again. Running it again needs a new key. A spawn
  that fails also leaves an interrupted receipt.
- **Cancellation:** asynchronous. Poll the status until it is terminal. When
  completion and cancellation race, whichever the guest observes first wins.
  Cancellation signals the process group; a descendant that starts its own
  session escapes it, so destroy the VM as the final fallback. A cancellation
  receipt does not prove that every guest process ended.
- **Removal:** deleting a session removes its logs and status but keeps a
  tombstone, so the same key returns 409 instead of running again. A guest holds
  at most 1,024 removal tombstones; replace the VM when it reaches that limit.

Receipts, status and logs live on the guest disk. They survive daemon restarts
while the disk exists, and VM destruction deletes them. For evidence that must
outlive the VM, use [factory jobs](factory-jobs.md).

The opt-in `scripts/ci/session_replay_e2e.py` probe creates one offline VM on a
daemon you point it at, exercises replay, reconnect, conflicts, cursor replay
and cancellation of nested children, and then confirms the VM was destroyed.
Run it only against an isolated test daemon:

```sh
HUSKER_RUN_SESSION_REPLAY_E2E=1 \
  HUSKER_SESSION_REPLAY_E2E_URL=http://127.0.0.1:7777 \
  HUSKER_SESSION_REPLAY_E2E_IMAGE=<prepared-v6-image> \
  HUSKER_SESSION_REPLAY_E2E_TOKEN=<token> \
  python3 scripts/ci/session_replay_e2e.py
```

## Private application previews

```sh
husker session project start --workdir /workspace --timeout 3600 -- \
  python3 -m http.server 3000 --bind 127.0.0.1
husker preview project 3000
```

Open the printed `http://127.0.0.1:PORT/` URL. `--local-port` selects a stable
client port; the default allocates one. Keep the preview command running and use
Ctrl-C to close it. Each browser connection gets an authenticated binary WebSocket
to the daemon and a vsock connection to **guest loopback**. HTTP paths, queries,
and application WebSockets travel unchanged. No daemon bearer token is added to
application requests or URLs. A live preview connection pins the VM active,
including while an application is waiting to respond and until the last queued
response frame is delivered. Independent read/write pumps and bounded queues
prevent a guest that writes before reading from deadlocking the relay. Each CLI
preview accepts at most 64 concurrent relays; the daemon allows 128 preview
connections in total, with 64 KiB maximum WebSocket messages and frames.

The local listener is accessible to other processes on the client machine, like
an SSH local forward. Use application authentication where needed. Remote daemon
transport should use an SSH context or HTTPS. This command provides a private
local preview, not a public hostname or hosted HTTPS ingress. Existing preview
connections may close on suspend; reconnect after resume.

## Python client

The `husker` Python package now includes a standard-library synchronous SDK as
well as the native CLI wrapper. From a source checkout, imports work directly;
build/install the updated Python distribution to use it elsewhere. It never
starts a daemon or implicitly deletes a VM.

```python
import os
from husker import Client

client = Client("http://127.0.0.1:7777", token=os.environ.get("HUSKER_TOKEN"))
vm = client.create("sdk-project", image="dev-v1", mem_size_mib=4096,
                   vcpu_count=2, disk_size=20 * 1024**3)
session = vm.start(["sh", "-c", "printf hello; sleep 2; printf done"],
                   workdir="/workspace")
print(session.id)  # Save this before disconnecting.

# Another process can reattach with the same VM/session identifiers.
reattached = client.connect("sdk-project").session(session.id)
for event in reattached.iter_events(after=0):
    print(event.stream, event.sequence, event.data)  # data is bytes
print(reattached.wait().exit_code)
vm.destroy()  # Explicit cleanup.
```

`Sandbox` supports buffered exec, readiness probes, bounded file reads/writes,
streaming uploads/downloads, session start/list,
suspend/resume, fork, and explicit destruction. `Session` supports status,
cursor pages/iteration, wait, cancellation, and removal. HTTP errors expose
`status`, `kind`, and `hint`, with typed subclasses for authentication, policy,
missing resources, conflicts, capacity, and unsupported capabilities. Two
failures the SDK detects itself carry no daemon `kind`: `exec(..., check=True)`
raises `CommandFailed` with the command's `ExecResult` as `result`, and
`iter_file` raises `FileChanged`, a `Conflict`, when the guest file changes
between ranges. The client verifies TLS and refuses redirects to avoid
forwarding daemon credentials.

`vm.wait_ready(["curl", "--fail", "http://127.0.0.1:3000/health"])` waits for
application readiness; its default `true` probe only establishes guest execution
readiness. Use an application probe before capturing a warm snapshot. Readiness
retries transient transport failures and unsuccessful probes within a deadline;
authentication and policy errors fail immediately.

For large binary files, consume `vm.iter_file(path)` into a binary destination or
call `vm.upload(path, binary_source)`. These transfer bounded chunks without
holding the entire file in memory. Downloads compare size and modification time
across ranges and reject changes or unavailable metadata. A failed transfer may
leave a partial destination. Uploads never retry a write automatically.

VM options use HTTP API field names. SDK creation does not run the `dev new`
Docker startup/check adapter. Use the CLI for that convenience workflow, SSH
context management, and local preview forwarding. For SDK access through SSH,
establish a local forward explicitly and pass its HTTP origin to `Client`.

## Restore and backend guarantees

An image and a suspended VM serve different purposes. A prepared image stores
installed tools and project files for a fresh boot. Suspending a Firecracker or Apple VZ VM
preserves that machine's RAM and disk, including running guest processes, while
releasing its VMM process. A warm pool forks independent machines from a captured
template; it does not resume the template as a new task.

Keep scheduling, agent choice, and task retries in the orchestration layer.
For lifecycle retries, reconcile the existing VM's state and `id` before acting.
On Firecracker and Apple VZ, repeating suspend on a suspended VM or resume on a running VM
succeeds without replacing the machine. A stopped VM is not a suspended VM and
cannot recover its former in-memory state. Do not destroy and recreate it
automatically to handle a failed resume. `resume()` returns a dict whose `outcome` is
`already_running`, `unpaused`, `restored` or `cold_booted` (saved memory discarded,
with a `warning`). A daemon that predates the report answers 204 and `resume()`
returns `None`: the VM resumed, how is unknown. Any other answer raises `TransportError`. Treat only a typed `vm_not_found`
response as evidence that a VM is absent; another HTTP 404 can describe a missing
endpoint or guest resource.

| Capability | Linux / Firecracker | Linux / QEMU | macOS / Apple VZ |
| --- | --- | --- | --- |
| Development image, sessions, private previews | Available with guest agent v5+ | Available with guest agent v5+ | Available with guest agent v5+ |
| Full-state suspend/resume | Available | Unsupported | Available per VM; host mounts, volumes, EFI and macOS guests are refused with the reason |
| Warm fork and pools | Available | Unsupported | Unsupported |
| Fork disk isolation | Own rootfs clone; attached volumes refused | — | — |
| TCP/vsock continuity through suspend | Clients must reconnect | — | — |

A fork owns its disk, TAP and vsock socket. The resumed source and multiple forks
can coexist. Persisted egress restrictions are validated before allocation and
installed while the fork's TAP is disconnected; a failure rolls back without
network exposure. An explicitly persisted empty policy stays deny-all.

A fork or pool checkout chooses its network like a created VM does, through
`network` (and `egress` for `filtered`) in the API or `--net nat|none` on the CLI.
The default inherits the source's egress policy. `filtered` installs the given
rules on the fork's TAP before it joins the bridge, and is refused for a source
that already has a policy, because every fork inherits that one. `none` keeps the
NIC the snapshot was taken with but never attaches its TAP to any bridge and
gives it no address: the guest reaches neither the internet, the LAN nor sibling
VMs, while exec, file transfer and the agent keep working over vsock. `bridged`
is refused. A request that cannot be honoured is rejected before any host
resource is allocated, never answered with NAT. A filtered fork's policy is installed before the guest is restored, so the
workload never runs unfiltered. Forks also take
`expires_after_secs` and `owner` with the same meaning as on create; the
restore, network re-home and a pool's readiness check must all finish within
that lifetime, or the fork is rolled back. Both request bodies, and the egress
rules inside them, reject fields they do not know.

A daemon from before this feature ignores `network`, `egress`,
`expires_after_secs` and `owner` and would give the fork NAT with no lifetime.
The API therefore has a separate route for a request that carries any of those
fields, `POST /v1/vms/{name}/fork-restricted` and
`POST /v1/pools/{name}/checkout-restricted`. Only they accept the four fields;
the plain routes keep their original body (`fork_name`, `vm_name`) and answer
422 `invalid_request_body` to any other field. A daemon without the restricted routes answers "no such route"
(404 `route_not_found` or an empty 404, or 405) before it creates anything. The CLI sends every
`--net` other than `nat` to the restricted route and reports that answer as an
outdated daemon (`nothing was created`). It sends no health probe first: a
probe followed by the request leaves a window in which the daemon can change,
whereas the route itself is the check. `capabilities.fork_network` in
`GET /v1/health` still reports whether a daemon can apply a network mode, for
clients that want to know without sending a request. A client that posts
`network` to the plain route of an old daemon gets NAT, so use the restricted
routes for anything that is a boundary.

As defence behind that, the CLI checks the returned record: for `--net none` it
must say `network: none` and carry no `guest_ip`, otherwise the CLI destroys that
exact VM and fails. The delete names the id the daemon returned
(`DELETE /v1/vms/{name}/generation/{id}`), and the daemon compares it under the
name lock, so a VM that took over the name in the meantime is never destroyed
(the daemon answers 404 `vm_not_found` and the CLI reports the VM gone). The
guarded delete is its own route because an older daemon ignores a query string
on `DELETE /v1/vms/{name}` and would destroy by name; that route now refuses any
query (400), and an older daemon answers "no such route" on the generation
route, which the CLI reports as "destroy it manually", never as gone. A
`filtered` request cannot be checked this way, because the record does not show the egress policy.

An isolated fork's TAP is isolated in two layers. IPv6 is switched off before
the link comes up, and husker's own nftables table `husker_iso_<tap>` (inet
family, priority -300) drops every packet the host would receive from, send to
or forward for the TAP. Without them the host would give the TAP a link-local
address, and the guest could reach any host service listening on `::` over
`fe80::...%eth0` even though the TAP leads to no bridge; the table keeps that
closed if a network manager or hotplug script re-enables IPv6 or adds an address
later. The table is installed before the TAP exists and before the guest is
restored, and is removed only when the TAP is deleted (a failed removal fails
the destroy so it is retried, because TAP names are reused and a stale drop
table would silence the next guest). On resume the table is installed again, and
the TAP is recreated or, if it exists, released from any bridge, stripped of
IPv4 addresses and has IPv6 switched off again. This applies to isolated forks,
which keep a TAP; `husker run --net none` has no TAP at all.

Guests on the husker bridge (NAT and filtered, created, forked or resumed) have
no IPv6 either. The daemon creates the bridge with IPv6 switched off, so the
host has no link-local address there for a guest to reach, and its bridge-family
table carries an `ipv6_guard` chain (prerouting, priority -400, matched on the
bridge name) that drops every IPv6 frame entering a port of that bridge. The
chain also closes guest-to-guest `fe80::` traffic, which the bridge forwards at
layer 2 and no ip-family rule sees. The same chain drops every 802.1Q and
802.1ad (VLAN-tagged) frame, because the IPv6 match reads the outer EtherType
and a tagged IPv6 frame would otherwise cross between guests. It is rebuilt with
the bridge at every daemon start. `--net bridged` attaches to the administrator's LAN bridge, which
husker does not touch, so IPv6 there is unchanged.

The fork's lifetime is checked right before the guest is restored, so a lifetime
spent waiting for the source lock or cloning the disk never resumes the guest.
The restore itself is not interrupted, so the lifetime can still run out between
that check and the resume; the final check before the fork is published
catches it and rolls the fork back. A bridge attach still running at the
deadline finishes before the TAP and CID are released.

A fork gets the fork's name as its hostname (current guest agents; older ones
keep the source's). The kernel command line recorded in the snapshot still shows
the source's boot-time `ip=` address in `/proc/cmdline`; the live address is the
one the agent configures, so read it from the interface, not the command line.

A suspend or pool template writes the guest's memory to disk, owner-only (mode
0600 files in a 0700 directory), and every fork starts from that same memory.
Do not put secrets, tokens or credentials into a VM before suspending it or
building a pool template from it: they would sit in the memory file and in every
checkout. Inject them into the fork after it starts.

A pool template's readiness command runs again on every checkout, bounded to 30
seconds there, and a deadline lost to guest transport errors is `pool_not_ready`
with the last error in the detail; keep it quick and idempotent (see the README's Hot Pools section).

Forks require guest agent v5 or newer and a **bound VMGenID kernel driver**. The microVM
kernel build enables `CONFIG_VIRT_DRIVERS=y` and `CONFIG_VMGENID=y`, and rejects a
configuration that drops VMGenID. Rebuild existing kernels as well as guest images
before using the stricter fork path. A fork from a kernel without it is refused
with an error that names the kernel file in use and the `CONFIG_VMGENID=y` fix;
husker never swaps the kernel on its own. Firecracker emits a new generation identifier
on restore; the Linux driver reseeds the kernel CRNG. This does not reset random
state, cached credentials, IDs, or external connections inside user applications.
Warm templates should establish application readiness before capture and avoid
capturing credentials or application entropy caches. See Firecracker's
[clone entropy guidance](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md).

Current agents also reconcile the guest realtime clock with the host on fork and
resume. Monotonic timers are left unchanged. Resume remains compatible with older
guests and logs a warning if clock correction is unavailable. The live proof
checks wall-clock drift and monotonic timer behavior, rather than assuming a
restored VMM is sufficient evidence.

Nether's native Hypervisor.framework snapshot backend and surviving egress relay
are useful architectural references. Husker currently has neither a Nether
backend nor a relay that preserves upstream TCP through VMM termination. Apple
VZ cannot gain those capabilities through the guest-agent changes alone; adding a
new VMM backend requires its own isolation, compatibility and live-runtime gates.
See Nether's [forking contract](https://github.com/justinGrosvenor/nether/blob/main/docs/forking.md).

## Validation

Run ordinary socket/contract tests without a VM:

```sh
cargo nextest run -p husker -p husker-api -p husker-core -p husker-agent \
  -p husker-agent-proto --no-default-features
make test-sdk
make mutation-gate
```

The live proof is opt-in and requires an existing test daemon with Firecracker,
the updated guest agent, a prepared development image, and a container-capable
kernel with VMGenID. It creates uniquely named VMs, verifies reconnect,
cancellation, preserved warm-service PIDs, independent RAM counters and disks,
kernel entropy divergence, monotonic timers, wall clocks, resumed sessions,
repeated suspend/resume, stable VM identity, preserved session PIDs and in-memory
nonces, VMM-process release while suspended, and private preview HTTP, then destroys
only the VMs it created. It does not install or restart a daemon:

```sh
HUSKER_RUN_DEV_E2E=1 HUSKER_DEV_E2E_URL=http://127.0.0.1:7777 \
  HUSKER_DEV_E2E_IMAGE=dev-v1 make test-dev-e2e-gated
```

The JSON result reports `fork_api_ms` and `first_guest_response_ms` separately
for every clone. These include Husker orchestration and client/agent overhead;
they are not raw VMM benchmarks. `HUSKER_DEV_E2E_FORKS` selects 1 to 8 clones (default
2). Ensure the test host can accommodate their configured 4 GiB / 2-vCPU limits
and disk clones. Local proof-workload tests validate the harness only; real
Firecracker, Ubuntu provisioning and kernel behavior require the live gate.

Set `HUSKER_DEV_E2E_TOKEN` for an authenticated daemon. Local tests do not establish
that the Ubuntu recipe, Docker, or full-state restore works on a particular host;
the live gate verifies those runtime boundaries. Browser automation and a
streamed desktop are subsequent features; this milestone establishes their
session and guest-local transport foundations.

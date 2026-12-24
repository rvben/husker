#!/usr/bin/env bash
set -euo pipefail

# End-to-end gate for the OCI-native sandbox keystone: import a Docker/OCI image
# and boot it as an agent-supervised husker microVM, then assert the full guest
# contract. Validates, on a real Firecracker VM:
#   * import-oci produces a bootable rootfs (agent injected, boot_init set)
#   * the kernel boots the agent as PID 1 (init=/usr/local/bin/husker-agent)
#   * the supervisor mounts /proc, configures networking, and spawns the agent
#     as a restartable child
#   * the agent is reachable over vsock (exec works)
#   * an agent that is PID 1 of a container inside the VM serves, and leaves the
#     guest setup to the VM's own supervisor
#   * an agent-child crash is recovered (the VM survives)
#
# Requires Linux with KVM + Firecracker, the x86_64-musl target + musl-gcc, and
# sufficient privileges for TAP/Firecracker (run as root or with KVM/TAP perms).
# A built-in-driver kernel (vsock/virtio =y) and husker's initramfs are fetched
# from the pinned images release unless HUSKER_E2E_KERNEL and HUSKER_E2E_INITRD
# point at them.
#
# Runs on its own bridge/subnet/CID range and a temp data dir + port, so it is
# safe to run alongside a production daemon on the same host.
#
# Run via: HUSKER_RUN_OCI_BOOT_E2E=1 make test-oci-boot-e2e-gated

PORT="${HUSKER_OCI_E2E_PORT:-17799}"
BASE="http://127.0.0.1:${PORT}"
DATA_DIR="$(mktemp -d)"
WORK="$(mktemp -d)"
LOG="$(mktemp)"
PID=""
BRIDGE="huskeroce2e"
CID_BASE=210
VM="ocie2e-$$"
IMG="ocie2e-alpine-$$"

log() { echo "[oci-boot-e2e] $*"; }

# Remove this run's isolated bridge and any TAP devices in its own CID range.
# Scoped to this e2e's range (CID_BASE..CID_BASE+9) so it only ever touches names
# this run owns - never husker0 or a live production TAP (a generic `husker[0-9]+`
# sweep here once deleted a production tap and stranded a runner VM). A bridge
# delete does NOT cascade to its TAPs, and a SIGKILL (e.g. the host out of disk)
# skips the EXIT trap, so a stranded TAP would fail the next run's `ip tuntap add`.
# Run defensively at startup and again on exit; idempotent.
reset_net() {
  ip link delete "${BRIDGE}" 2>/dev/null || true
  local cid
  for cid in $(seq "${CID_BASE}" "$((CID_BASE + 9))"); do
    ip link delete "husker${cid}" 2>/dev/null || true
  done
}

cleanup() {
  if [[ -n "${PID}" ]]; then
    # SIGTERM -> the daemon drains VMs and tears down its own bridge + TAPs + NAT.
    kill "${PID}" 2>/dev/null || true
    wait "${PID}" 2>/dev/null || true
  fi
  reset_net
  rm -rf "${DATA_DIR}" "${WORK}"
  rm -f "${LOG}"
}
trap cleanup EXIT

# 1. Resolve a built-in-driver kernel and husker's initramfs for it.
KERNEL="${HUSKER_E2E_KERNEL:-}"
HUSKER_INITRD="${HUSKER_E2E_INITRD:-}"
if [[ -z "${KERNEL}" || -z "${HUSKER_INITRD}" ]]; then
  log "fetching the pinned guest images (sha256-verified)"
  bash "$(dirname "${BASH_SOURCE[0]}")/fetch-guest-images.sh" "${WORK}/images"
  KERNEL="${KERNEL:-${WORK}/images/kernel-x86_64}"
  HUSKER_INITRD="${HUSKER_INITRD:-${WORK}/images/initramfs-x86_64.gz}"
fi

# 2. Build the x86_64-musl agent and the daemon embedding it.
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
if [[ "${TARGET_DIR}" != /* ]]; then
  TARGET_DIR="${PWD}/${TARGET_DIR}"
fi
AGENT="${TARGET_DIR}/x86_64-unknown-linux-musl/agent/husker-agent"
log "building x86_64-musl guest agent"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${X86_64_MUSL_LINKER:-musl-gcc}" \
  cargo build --quiet --package husker-agent --profile agent --target x86_64-unknown-linux-musl
log "building daemon (re-embeds the agent)"
HUSKER_EMBED_AGENT_BIN="${AGENT}" cargo build --quiet --package husker
H="${TARGET_DIR}/debug/husker"
[[ -x "${H}" ]] || { echo "expected ${H} after build" >&2; exit 1; }
# Captured first: `grep -q` leaves at its first match, and under pipefail a writer
# that is still printing then fails the pipeline with SIGPIPE.
CAPABILITIES="$("${H}" --output json capabilities)"
grep -Eq '"embedded_agent"[[:space:]]*:[[:space:]]*true' <<<"${CAPABILITIES}" || {
  echo "${H} does not report an embedded guest agent: ${CAPABILITIES}" >&2
  exit 1
}

# 3. Start an isolated daemon (own bridge/subnet/CID range, temp data dir + port),
#    so it never collides with any production daemon on this host.
# Defensively clear anything a prior aborted run left behind so reruns start clean.
reset_net
log "starting isolated daemon on ${BASE} (bridge ${BRIDGE})"
# The isolated e2e daemon does no resource enforcement; disable it so it does not
# fail cgroup setup inside the CI runner's service scope (which has no io
# controller delegated: "cgroup.subtree_control: Device or resource busy").
HUSKER_RESOURCE_LIMITS=0 \
HUSKER_DATA_DIR="${DATA_DIR}" HUSKER_DEFAULT_KERNEL="${KERNEL}" \
  HUSKER_BRIDGE_NAME="${BRIDGE}" \
  HUSKER_BRIDGE_SUBNET="172.30.0.0/24" \
  HUSKER_CID_BASE="${CID_BASE}" \
  RUST_LOG="${RUST_LOG:-husker=info,husker_api=info}" \
  "${H}" daemon --listen "127.0.0.1:${PORT}" >"${LOG}" 2>&1 &
PID=$!
for _ in {1..50}; do curl -fsS "${BASE}/v1/health" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "${BASE}/v1/health" >/dev/null || { echo "daemon did not become healthy" >&2; cat "${LOG}" >&2; exit 1; }

C() { "${H}" --api-url "${BASE}" "$@"; }

# 4. Import alpine as an OCI image (this sets boot_init=agent).
log "importing OCI image: alpine"
C image import-oci alpine --name "${IMG}" >/dev/null
ROOTFS="$(C --output json image get "${IMG}" | sed -n 's/.*"file_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
[[ -f "${ROOTFS}" ]] || { echo "import did not produce a rootfs (got '${ROOTFS}')" >&2; exit 1; }

# 5. Boot it and wait for the agent (the supervisor's child) to be reachable.
log "booting ${VM} from the imported image"
C run --name "${VM}" "${ROOTFS}" --cpus 1 --memory 256 >/dev/null
ready=0
for _ in {1..60}; do
  if C exec "${VM}" -- true >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.5
done
if [[ "${ready}" != 1 ]]; then
  echo "agent did not become reachable; serial log:" >&2
  C logs "${VM}" --source serial -n 200 >&2 || true
  exit 1
fi

# 6. Assert supervisor mode + the guest contract. The supervisor-mode proof is
#    the guest contract itself: the kernel does not mount /proc, so /proc being
#    mounted means the agent ran as the init supervisor (not plain agent mode).
log "asserting supervisor mode and guest contract"
OUT="$(C exec "${VM}" -- sh -c 'test -r /proc/cmdline && echo PROC_OK; ip -4 route 2>/dev/null | grep -q "^default" && echo ROUTE_OK; echo "ALPINE $(cat /etc/alpine-release 2>/dev/null)"')"
grep -q PROC_OK <<<"${OUT}"  || { echo "/proc not mounted: agent did not run as the init supervisor" >&2; C logs "${VM}" --source serial -n 200 >&2 || true; exit 1; }
grep -q ROUTE_OK <<<"${OUT}" || { echo "no default route in the guest" >&2; exit 1; }
log "guest: ${OUT//$'\n'/ }"

# 7. PID 1 of a container in this VM sees the VM's cmdline, husker.init=1
#    included. The agent must serve there (on the Unix socket) and never set the
#    guest up. Own mount and network namespaces keep a regression inside them.
log "asserting an agent in a nested PID namespace does not take the supervisor role"
NESTED="$(C exec "${VM}" -- sh -c '
  grep -qw husker.init=1 /proc/cmdline && echo MARKER_VISIBLE
  HUSKER_AGENT_SOCKET=/tmp/nested.sock unshare -m -n -p -f --mount-proc \
    /usr/local/bin/husker-agent >/tmp/nested.log 2>&1 &
  for _ in $(seq 1 50); do [ -S /tmp/nested.sock ] && break; sleep 0.1; done
  [ -S /tmp/nested.sock ] && echo NESTED_SERVES
  cat /tmp/nested.log
  pkill -9 -P $! 2>/dev/null; kill -9 $! 2>/dev/null; true')"
for want in MARKER_VISIBLE NESTED_SERVES; do
  grep -q "${want}" <<<"${NESTED}" || { echo "nested agent check: no ${want}: ${NESTED}" >&2; exit 1; }
done
if grep -q "running as the guest init/supervisor" <<<"${NESTED}"; then
  echo "an agent in a nested PID namespace took the supervisor role: ${NESTED}" >&2
  exit 1
fi

# 8. Agent-child crash recovery: kill the agent child (the exec shell's parent),
#    then confirm the supervisor restarted it so the VM is still usable.
log "asserting agent-child crash recovery"
C exec "${VM}" -- sh -c 'kill -9 $PPID' >/dev/null 2>&1 || true
recovered=0
for _ in {1..30}; do
  if C exec "${VM}" -- echo ok >/dev/null 2>&1; then recovered=1; break; fi
  sleep 0.5
done
[[ "${recovered}" == 1 ]] || { echo "supervisor did not restart the agent child" >&2; exit 1; }

C destroy "${VM}" --yes >/dev/null 2>&1 || true

# 9. A copy of the imported rootfs is not the catalog image, so it boots
#    without boot_init: the kernel runs /sbin/init (the agent) as PID 1 without
#    husker.init=1 and nothing sets the guest up. The boot must fail promptly
#    and say why, never report ready with a guest that cannot run commands.
#    Each backend exits on a different power action (Firecracker on reboot,
#    QEMU on power-off), so the copy boots on both: a guest that ends itself
#    with the wrong one restarts in place and the wait only times out.
COPY="${WORK}/copied-rootfs.ext4"
cp "${ROOTFS}" "${COPY}"
# An optional second argument boots the copy through that initramfs.
assert_copy_fails_its_boot() {
  local vmm="$1" initrd="${2:-}" cvm="${VM}-copy-$1${2:+-initrd}" started elapsed wait_out wait_rc
  local initrd_args=()
  [[ -z "${initrd}" ]] || initrd_args=(--initrd "${initrd}")
  log "asserting a copied rootfs fails its boot on ${vmm}${initrd:+ through ${initrd##*/}} instead of reporting ready"
  C run --name "${cvm}" "${COPY}" --vmm "${vmm}" "${initrd_args[@]}" --cpus 1 --memory 256 >/dev/null
  started=${SECONDS}
  set +e
  wait_out="$(C wait "${cvm}" --timeout 90 2>&1)"
  wait_rc=$?
  set -e
  elapsed=$((SECONDS - started))
  if [[ "${wait_rc}" == 0 ]]; then
    echo "${vmm}: a rootfs booted without boot_init reported ready" >&2
    C exec "${cvm}" -- true >&2 || true
    exit 1
  fi
  if (( elapsed >= 60 )); then
    echo "${vmm}: the failed boot took ${elapsed}s to surface; expected a prompt failure: ${wait_out}" >&2
    exit 1
  fi
  # The guest's own console line also names commit-image, so the CLI's hint
  # and the console tail in the message are checked as separate fields. The
  # error envelope is the CLI's last stderr line; log lines may precede it.
  python3 - "${wait_out##*$'\n'}" <<'PY' || { echo "${vmm}: the failure does not explain the missing boot_init: ${wait_out}" >&2; exit 1; }
import json, sys
error = json.loads(sys.argv[1])["error"]
assert "commit-image" in (error.get("hint") or ""), "hint lacks commit-image"
assert "husker-agent started as PID 1 without husker.init=1" in error["message"], "message lacks the console marker"
PY
  # The guest ended itself with its root remounted read-only, so the disk it
  # leaves behind needs no journal replay.
  local disk="${DATA_DIR}/vms/${cvm}/rootfs.ext4" features
  features="$(dumpe2fs -h "${disk}" 2>/dev/null | sed -n 's/^Filesystem features:[[:space:]]*//p')"
  [[ -n "${features}" ]] || { echo "${vmm}: could not read the ext4 features of ${disk}" >&2; exit 1; }
  if [[ " ${features} " == *" needs_recovery "* ]]; then
    echo "${vmm}: the failed boot left ${disk} needing journal recovery" >&2
    exit 1
  fi
  if [[ -n "${initrd}" ]]; then
    # The boot went through that initramfs, not straight to /sbin/init.
    local serial
    serial="$(C logs "${cvm}" --source serial -n 1000 2>/dev/null)" || serial=""
    grep -q "Run /init as init process" <<<"${serial}" || {
      echo "${vmm}: the copy did not boot through ${initrd}" >&2
      exit 1
    }
  fi
  C destroy "${cvm}" --yes >/dev/null 2>&1 || true
  COPY_RESULTS+=("${vmm}${initrd:+ via ${initrd##*/}} ${elapsed}s")
}
COPY_RESULTS=()
assert_copy_fails_its_boot firecracker
if command -v qemu-system-x86_64 >/dev/null 2>&1; then
  assert_copy_fails_its_boot qemu
else
  log "copied rootfs on qemu: SKIPPED (qemu-system-x86_64 not installed)"
fi

# 10. An init of the rootfs's own that sets the guest up and then execs the
#     agent leaves the agent as PID 1 without husker.init=1 too, but the kernel
#     started the wrapper, not the agent: the agent must serve, not end the
#     guest. The second wrapper moves to another root filesystem first, where
#     the path the kernel ran (/sbin/init) does name the agent.
assert_wrapper_serves() {
  local kind="$1" wrapper="${WORK}/init-$1" rootfs="${WORK}/$1-rootfs.ext4" wvm="${VM}-$1" out got
  log "asserting an init wrapper (${kind}) that execs the agent as PID 1 still serves"
  cp "${ROOTFS}" "${rootfs}"
  cat >"${wrapper}"
  debugfs -w -R "rm /sbin/init" "${rootfs}" >/dev/null 2>&1
  debugfs -w -R "write ${wrapper} /sbin/init" "${rootfs}" >/dev/null 2>&1
  debugfs -w -R "set_inode_field /sbin/init mode 0100755" "${rootfs}" >/dev/null 2>&1
  # debugfs exits 0 on most failures; read the result back instead.
  debugfs -R "cat /sbin/init" "${rootfs}" 2>/dev/null | cmp -s - "${wrapper}" \
    || { echo "could not install the init wrapper in ${rootfs}" >&2; exit 1; }
  C run --name "${wvm}" "${rootfs}" --cpus 1 --memory 256 >/dev/null
  C wait "${wvm}" --timeout 60 >/dev/null || {
    echo "a guest whose own init (${kind}) execs the agent did not become ready" >&2
    C logs "${wvm}" --source serial -n 200 >&2 || true
    exit 1
  }
  # The agent is PID 1, on the root filesystem the wrapper left it.
  out="$(C exec "${wvm}" -- sh -c 'readlink /proc/1/exe; stat -f -c %T /')" \
    || { echo "exec failed in the ${kind} guest" >&2; exit 1; }
  got="$(python3 -c 'import json, sys; print(json.load(sys.stdin)["result"]["stdout"].strip())' <<<"${out}")" || {
    echo "unparseable exec result in the ${kind} guest: ${out}" >&2; exit 1
  }
  [[ "${got}" == "/usr/local/bin/husker-agent"$'\n'"$2" ]] \
    || { echo "the ${kind} guest reported ${got}, expected the agent as PID 1 on $2" >&2; exit 1; }
  C destroy "${wvm}" --yes >/dev/null 2>&1 || true
}
assert_wrapper_serves wrapped ext2/ext3 <<'SH'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
exec /usr/local/bin/husker-agent
SH
assert_wrapper_serves pivoted tmpfs <<'SH'
#!/bin/sh
mount -t proc proc /proc
mount -t tmpfs tmpfs /mnt
mkdir -p /mnt/proc /mnt/sys /mnt/dev /mnt/tmp /mnt/run /mnt/old
cp -a /bin /sbin /lib /usr /etc /mnt/
ln -sf /usr/local/bin/husker-agent /mnt/sbin/init
mount -t devtmpfs devtmpfs /mnt/dev
cd /mnt
pivot_root . old
exec chroot . /sbin/init
SH

# 11. An initramfs whose /init sets the guest up and then switch_roots into
#     the rootfs's /sbin/init also leaves the agent as PID 1 without
#     husker.init=1. The kernel ran the initramfs's /init, not the agent, and
#     /dev is set up, so this copy must serve, not end the guest. Its rootfs
#     also has /init linked to the agent: after the handoff that path names
#     the agent, but it is not the file the kernel ran.
log "asserting an initramfs handoff to the agent as PID 1 still serves"
IRD="${WORK}/initramfs"
rm -rf "${IRD}"
mkdir -p "${IRD}/dev" "${IRD}/proc" "${IRD}/newroot"
# The rootfs's own busybox and musl loader run the handoff.
debugfs -R "rdump /bin ${IRD}" "${COPY}" >/dev/null 2>&1
debugfs -R "rdump /lib ${IRD}" "${COPY}" >/dev/null 2>&1
[[ -s "${IRD}/bin/busybox" && -e "${IRD}/lib/ld-musl-x86_64.so.1" ]] \
  || { echo "could not extract busybox and the musl loader from ${COPY}" >&2; exit 1; }
cat >"${IRD}/init" <<'SH'
#!/bin/busybox sh
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t ext4 -o rw /dev/vda /newroot
/bin/busybox umount /proc
/bin/busybox mount --move /dev /newroot/dev
exec /bin/busybox switch_root /newroot /sbin/init
SH
chmod 0755 "${IRD}/init"
ALIASED="${WORK}/aliased-rootfs.ext4"
cp "${COPY}" "${ALIASED}"
debugfs -w -R "symlink /init /sbin/init" "${ALIASED}" >/dev/null 2>&1
[[ "$(debugfs -R "stat /init" "${ALIASED}" 2>/dev/null | sed -n 's/^Fast link dest: "\(.*\)"$/\1/p')" == /sbin/init ]] \
  || { echo "could not link /init to /sbin/init in ${ALIASED}" >&2; exit 1; }
INITRD="${WORK}/handoff-initramfs.gz"
(cd "${IRD}" && find . | cpio -o -H newc --quiet | gzip -9) >"${INITRD}"
HVM="${VM}-initramfs"
C run --name "${HVM}" "${ALIASED}" --initrd "${INITRD}" --cpus 1 --memory 256 >/dev/null
C wait "${HVM}" --timeout 60 >/dev/null || {
  echo "a guest set up by an initramfs that hands over to the agent did not become ready" >&2
  C logs "${HVM}" --source serial -n 200 >&2 || true
  exit 1
}
# switch_root execs /sbin/init, so PID 1's comm is "init"; its executable
# is the agent the symlink resolves to.
HANDOFF_OUT="$(C exec "${HVM}" -- sh -c 'readlink /proc/1/exe; test -c /dev/null && echo DEV_OK')" \
  || { echo "exec failed in the initramfs-booted guest" >&2; exit 1; }
HANDOFF="$(python3 -c 'import json, sys; print(json.load(sys.stdin)["result"]["stdout"].strip())' <<<"${HANDOFF_OUT}")" || {
  echo "unparseable exec result in the initramfs-booted guest: ${HANDOFF_OUT}" >&2; exit 1
}
[[ "${HANDOFF}" == $'/usr/local/bin/husker-agent\nDEV_OK' ]] \
  || { echo "the initramfs-booted guest reported ${HANDOFF}, expected the agent as PID 1 with /dev set up" >&2; exit 1; }
C destroy "${HVM}" --yes >/dev/null 2>&1 || true

# 12. husker's own initramfs (the production boot path when the daemon has a
#     default initrd) mounts the rootfs, unmounts /dev and switch_roots into
#     /sbin/init. The kernel ran the initramfs's /init, so only the missing
#     /dev/null shows that nothing set this guest up: it must fail its boot
#     like the direct start in step 9.
[[ -s "${HUSKER_INITRD}" ]] || { echo "husker initramfs ${HUSKER_INITRD} missing" >&2; exit 1; }
assert_copy_fails_its_boot firecracker "${HUSKER_INITRD}"

log "PASS: OCI image imported, booted agent-as-PID-1 supervisor, contract + child recovery OK, copied rootfs fails its boot (${COPY_RESULTS[*]}), init wrapper and initramfs handoff serve"

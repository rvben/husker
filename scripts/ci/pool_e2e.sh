#!/usr/bin/env bash
set -euo pipefail

# The daemon shells out to `nft`, `ip`, and `firecracker`; ensure the standard
# admin dirs are on PATH even when invoked with a minimal/sudo-stripped PATH.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:${PATH:-/usr/bin:/bin}"

# End-to-end gate for hot pools on a real Firecracker VM:
#   * create a pool (boot a template from the default images, warm it to
#     agent-ready, suspend it to disk)
#   * check out TWO members CONCURRENTLY: each a fresh RUNNING VM with a distinct
#     network identity (guest IP + vsock CID), both reachable at the same time
#
# This is the 1:N path the single-fork suspend-fork gate cannot reach: it
# exercises FC `vsock_override` so concurrent forks of one snapshot do not
# collide on the host vsock socket. Requires Linux + KVM + Firecracker >= 1.16.0
# + TAP privileges (run as root). Kernel/rootfs/initramfs come from the latest
# images-* release unless HUSKER_E2E_KERNEL/ROOTFS/INITRD point at local files.
#
# Runs on its own bridge/subnet/CID range and a temp data dir + port, so it is
# safe to run alongside a production daemon on the same host.
#
# Run via: HUSKER_RUN_POOL_E2E=1 make test-pool-e2e-gated

PORT="${HUSKER_POOL_E2E_PORT:-17802}"
BASE="http://127.0.0.1:${PORT}"
DATA_DIR="$(mktemp -d)"
WORK="$(mktemp -d)"
LOG="$(mktemp)"
PID=""
BRIDGE="huskerpe2e"
CID_BASE=260
POOL="pe2e-$$"
A="pe2e-a-$$"
B="pe2e-b-$$"

log() { echo "[pool-e2e] $*"; }

# Remove this run's isolated bridge and any TAP devices in its own CID range.
# Idempotent and scoped to this e2e's range (CID_BASE..CID_BASE+9) - it never
# touches husker0 or the production runner TAPs. A bridge delete does NOT cascade
# to its TAPs, and a SIGKILL (e.g. the host running out of disk) skips the EXIT
# trap, so a stranded TAP from a prior run would fail this run's `ip tuntap add`
# with "Device or resource busy". Run defensively at startup and again on exit.
reset_net() {
  ip link delete "${BRIDGE}" 2>/dev/null || true
  local cid
  for cid in $(seq "${CID_BASE}" "$((CID_BASE + 9))"); do
    ip link delete "husker${cid}" 2>/dev/null || true
  done
}

cleanup() {
  local status=$?
  if ((status != 0)); then tail -n 35 "${LOG}" >&2; fi
  if [[ -n "${PID}" ]]; then
    # SIGTERM -> the daemon drains VMs and tears down its own bridge + NAT.
    kill "${PID}" 2>/dev/null || true
    wait "${PID}" 2>/dev/null || true
  fi
  reset_net
  rm -rf "${DATA_DIR}" "${WORK}"
  rm -f "${LOG}"
}
trap cleanup EXIT

# Minimal JSON field readers (no jq dependency on the runner).
json_str() { grep -oE "\"$1\":\"[^\"]*\"" | head -1 | cut -d'"' -f4; }
json_num() { grep -oE "\"$1\":[0-9]+" | head -1 | grep -oE '[0-9]+'; }

# 1. Resolve kernel + rootfs + initramfs (pinned, sha256-verified images unless overridden).
KERNEL="${HUSKER_E2E_KERNEL:-}"
ROOTFS="${HUSKER_E2E_ROOTFS:-}"
INITRD="${HUSKER_E2E_INITRD:-}"
if [[ -z "${KERNEL}" || -z "${ROOTFS}" || -z "${INITRD}" ]]; then
  log "fetching the pinned guest images (sha256-verified)"
  bash "$(dirname "${BASH_SOURCE[0]}")/fetch-guest-images.sh" "${WORK}/images"
  [[ -n "${KERNEL}" ]] || KERNEL="${WORK}/images/kernel-x86_64"
  [[ -n "${ROOTFS}" ]] || ROOTFS="${WORK}/images/rootfs-x86_64.ext4"
  [[ -n "${INITRD}" ]] || INITRD="${WORK}/images/initramfs-x86_64.gz"
fi

# 2. Build the daemon.
log "building daemon"
cargo build --quiet --package husker
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
H="${TARGET_DIR}/debug/husker"
[[ -x "${H}" ]] || { echo "expected ${H} after build" >&2; exit 1; }

# 3. Start an isolated daemon (own bridge/subnet/CID range, temp data dir + port).
# Defensively clear anything a prior aborted run left behind so reruns start clean.
reset_net
touch "${WORK}/config.toml"
log "starting isolated daemon on ${BASE} (bridge ${BRIDGE})"
# The isolated e2e daemon does no resource enforcement; disable it so it does not
# fail cgroup setup inside the CI runner's service scope (which has no io
# controller delegated: "cgroup.subtree_control: Device or resource busy").
HUSKER_RESOURCE_LIMITS=0 \
HUSKER_DATA_DIR="${DATA_DIR}" \
  HUSKER_STATE_DIR="${DATA_DIR}" \
  HUSKER_DEFAULT_KERNEL="${KERNEL}" \
  HUSKER_BRIDGE_NAME="${BRIDGE}" \
  HUSKER_BRIDGE_SUBNET="172.26.0.0/24" \
  HUSKER_CID_BASE="${CID_BASE}" \
  RUST_LOG="${RUST_LOG:-husker=info,husker_api=info}" \
  "${H}" --config "${WORK}/config.toml" daemon --listen "127.0.0.1:${PORT}" >"${LOG}" 2>&1 &
PID=$!
for _ in {1..50}; do curl -fsS "${BASE}/v1/health" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "${BASE}/v1/health" >/dev/null || { echo "daemon did not become healthy" >&2; cat "${LOG}" >&2; exit 1; }

C() { "${H}" --config "${WORK}/config.toml" --api-url "${BASE}" "$@"; }
api() { curl -fsS "${BASE}$1" "${@:2}"; }
checkout() {
  api "/v1/pools/${POOL}/checkout" -X POST -H 'content-type: application/json' -d "{\"vm_name\":\"$1\"}"
}

# 4. Create the pool: boot a template, warm it to agent-ready, suspend it.
log "creating pool ${POOL}"
init_arg=(); [[ -n "${INITRD}" ]] && init_arg=(--initrd "${INITRD}")
C pool create "${POOL}" "${ROOTFS}" --kernel "${KERNEL}" "${init_arg[@]}" --memory 512 >/dev/null
[[ "$(api "/v1/pools/${POOL}" | json_str name)" == "${POOL}" ]] || { echo "pool not created" >&2; exit 1; }

# 5. Check out member A.
log "checkout ${A}"
a_json="$(checkout "${A}")"
A_IP="$(printf '%s' "${a_json}" | json_str guest_ip)"
A_CID="$(printf '%s' "${a_json}" | json_num vsock_cid)"
[[ "$(printf '%s' "${a_json}" | json_str state)" == running ]] || { echo "A not running: ${a_json}" >&2; exit 1; }

# 6. Check out member B WHILE A is still running (the 1:N concurrency the
#    single-fork path could not do without colliding on the vsock socket).
log "checkout ${B} (concurrent with ${A})"
b_json="$(checkout "${B}")"
B_IP="$(printf '%s' "${b_json}" | json_str guest_ip)"
B_CID="$(printf '%s' "${b_json}" | json_num vsock_cid)"
[[ "$(printf '%s' "${b_json}" | json_str state)" == running ]] \
  || { echo "B not running (concurrent checkout failed): ${b_json}" >&2; exit 1; }

# 7. The two members have distinct identities and coexist.
[[ -n "${A_IP}" && -n "${B_IP}" && "${A_IP}" != "${B_IP}" ]] \
  || { echo "members must get distinct IPs (a=${A_IP} b=${B_IP})" >&2; exit 1; }
[[ -n "${A_CID}" && -n "${B_CID}" && "${A_CID}" != "${B_CID}" ]] \
  || { echo "members must get distinct CIDs (a=${A_CID} b=${B_CID})" >&2; exit 1; }
log "two members coexist: A=${A_IP}/cid${A_CID}  B=${B_IP}/cid${B_CID}"

# 8. Both are reachable at the same time, each carrying its own IP on eth0.
for entry in "${A}:${A_IP}" "${B}:${B_IP}"; do
  vm="${entry%%:*}"; ip="${entry##*:}"
  rdy=0
  for _ in {1..60}; do C exec "${vm}" -- true >/dev/null 2>&1 && { rdy=1; break; }; sleep 0.5; done
  [[ "${rdy}" == 1 ]] || { echo "${vm} agent not reachable" >&2; C logs "${vm}" --source serial -n 100 >&2 || true; exit 1; }
  C exec "${vm}" -- sh -c "ip -4 addr show eth0 | grep -qw ${ip}" >/dev/null \
    || { echo "${vm} eth0 does not carry its IP ${ip}" >&2; exit 1; }
done

# 9. The pool is listed; cleanup.
POOLS="$(api "/v1/pools")"
grep -q "\"${POOL}\"" <<<"${POOLS}" || { echo "pool missing from list" >&2; exit 1; }
C destroy "${A}" --yes >/dev/null
C destroy "${B}" --yes >/dev/null
C pool delete "${POOL}" --yes >/dev/null
python3 "$(dirname "${BASH_SOURCE[0]}")/pool_workload.py" "${BASE}" "${KERNEL}" "${ROOTFS}" "${INITRD}" "${WORK}" "${DATA_DIR}" "${H}"
log "checking admission, concurrent captures, failed restore and interrupted checkout"
mkdir "${WORK}/crash"
if ! unshare --net --mount --pid --fork --mount-proc python3 \
  "$(dirname "${BASH_SOURCE[0]}")/pool_recovery.py" \
  "${H}" "${KERNEL}" "${ROOTFS}" "${INITRD}" "${WORK}/crash" >"${WORK}/crash.log" 2>&1; then
  tail -n 40 "${WORK}/crash.log" >&2
  exit 1
fi
log "PASS: pool with concurrent 1:N checkout (distinct identities, both reachable) verified on real Firecracker"

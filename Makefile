.PHONY: test-factory-native-reaper-gated test-sdk test-dev-e2e-gated test-desktop-e2e-gated all build build-release build-agent build-agent-aarch64 build-with-agent build-release-with-agent build-deploy-with-agent build-release-macos sign-macos test test-unit test-macos test-e2e test-e2e-gated test-net-e2e-gated test-qemu-e2e-gated test-vz-cloud-e2e-gated test-vz-stop-e2e-gated test-vz-suspend-e2e-gated test-idle-policy-e2e-gated test-oci-boot-e2e-gated test-suspend-fork-e2e-gated test-pool-e2e-gated test-contracts test-failure-injection test-perf-baseline test-kernel-config coverage-ci mutation-gate mutation-gate-diff fetch-guest-images fuzz-check fuzz-smoke graceful-shutdown-drill test-linux-shutdown-drill-gated test-deploy-rollback-drill-gated chaos-tests nightly-quality lint fmt fmt-check clippy clippy-macos check check-macos check-deploy-script deploy-husker-dev clean install install-restart run-daemon update-rootfs build-initramfs test-initramfs build-kernel-image build-rootfs build-k3s-rootfs build-k3s-kernel test-k3s build-microvm-kernel audit deny lint-actions update-deps check-deps setup release-patch release-minor release-major post-release msrv ci-deps-qemu ci-deps-kernel ci-tools-mutants ci-tools-fuzz fuzz-campaign

# Minimum supported Rust version, read from Cargo.toml.
MSRV := $(shell sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)

# Target architecture for guest build targets (aarch64 = macOS VZ, x86_64 = Firecracker).
ARCH ?= aarch64
# Alpine Linux version used by build-initramfs.
ALPINE_VERSION ?= 3.21
# Honor Cargo's standard target-directory override in recipes that embed or
# sign a previously built artifact.
CARGO_TARGET_DIR ?= target
CARGO_TARGET_DIR_ABS := $(abspath $(CARGO_TARGET_DIR))
export CARGO_TARGET_DIR

# Optional, untracked local overrides. Kept out of git so a checkout can carry
# machine-specific settings without touching the repo.
-include Makefile.local

# Command run by post-release once the artifacts are published and the local
# install is updated, e.g. to roll the new version out to your own hosts. Empty
# by default, so a plain clone releases exactly as before; set it in Makefile.local.
POST_RELEASE ?=
# SSH destination for deploy-husker-dev, e.g. user@host; set it in Makefile.local.
HUSKER_DEV_HOST ?=

all: lint test

# Build all crates (debug)
build:
	cargo build --workspace

# Build all crates (release)
build-release:
	cargo build --workspace --release

# Cross-linker defaults assume the prebuilt musl-cross toolchain from musl.cc.
# Override when building on distros that ship an aarch64/x86_64 cross-gcc instead
# (e.g. CI uses `gcc-aarch64-linux-gnu` because musl.cc is occasionally offline).
X86_64_MUSL_LINKER  ?= x86_64-linux-musl-gcc
AARCH64_MUSL_LINKER ?= aarch64-linux-musl-gcc

# Build only the guest agent (optimized for size, x86_64)
build-agent:
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=$(X86_64_MUSL_LINKER) \
	cargo build --package husker-agent --profile agent --target x86_64-unknown-linux-musl

# Build the daemon WITH the embedded guest agent (for cloud-image support).
# Requires the x86_64-musl target + linker (Linux/CI). The default `build` stays
# musl-free for the macOS dev loop; cloud-image support is opt-in via this target.
build-with-agent: build-agent
	HUSKER_EMBED_AGENT_BIN="$(CARGO_TARGET_DIR_ABS)/x86_64-unknown-linux-musl/agent/husker-agent" \
		cargo build -p husker

# Release build of the daemon WITH the embedded guest agent (cloud-image support).
# Requires the x86_64-musl target + linker (Linux/CI). Release/CI for cloud-image
# support builds the agent first; see .github/workflows/release.yml.
build-release-with-agent: build-agent
	HUSKER_EMBED_AGENT_BIN="$(CARGO_TARGET_DIR_ABS)/x86_64-unknown-linux-musl/agent/husker-agent" \
		cargo build --release -p husker

# Optimized, stripped deployment build without release LTO. The transactional
# deployment script copies this immutable artifact out of the shared build cache
# before cutover, so concurrent rollouts cannot replace the candidate verified.
build-deploy-with-agent: build-agent
	HUSKER_EMBED_AGENT_BIN="$(CARGO_TARGET_DIR_ABS)/x86_64-unknown-linux-musl/agent/husker-agent" \
		cargo build --profile deploy -p husker

# Build guest agent for ARM64 (for macOS/VZ guests and VZ cloud-image seeds).
# On macOS, zig provides the musl cross linker (brew install zig; cargo install cargo-zigbuild).
build-agent-aarch64:
ifeq ($(shell uname -s),Darwin)
	cargo zigbuild --package husker-agent --profile agent --target aarch64-unknown-linux-musl
else
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$(AARCH64_MUSL_LINKER) \
	cargo build --package husker-agent --profile agent --target aarch64-unknown-linux-musl
endif

# Build release for macOS (no linux-net, with entitlement signing).
# Embeds the aarch64-musl guest agent so Apple Silicon builds support VZ cloud images.
build-release-macos: build-agent-aarch64
	HUSKER_EMBED_AGENT_BIN="$(CARGO_TARGET_DIR_ABS)/aarch64-unknown-linux-musl/agent/husker-agent" \
		cargo build --workspace --release --no-default-features
	$(MAKE) sign-macos

# Sign macOS binary with virtualization entitlement
sign-macos:
	codesign --entitlements husker.entitlements --force --sign - "$(CARGO_TARGET_DIR_ABS)/release/husker"

# Check compilation without linux-net (macOS path)
check-macos:
	cargo check --locked --workspace --no-default-features

# Test targets run nextest (one process per test, the isolation CI relies on)
# and then `cargo test --doc`, because nextest does not run doctests. There is
# no fallback to `cargo test`: a missing nextest fails loudly (`make setup`
# installs it) instead of silently running the suite in a different harness.

# Run tests on macOS (without linux-net feature)
# Excludes husker-api; run its no-default-features suite via `test-macos-api`.
test-macos:
	cargo nextest run --workspace --no-default-features --exclude husker-api
	cargo test --workspace --no-default-features --exclude husker-api --doc

# Run husker-api tests on the macOS (no-linux-net) build. test-macos excludes
# husker-api, so this is the twin that exercises the cross-platform API surface
# (e.g. boot-mode and port-forward logic that has linux-net-gated counterparts).
test-macos-api:
	cargo nextest run -p husker-api --no-default-features
	cargo test -p husker-api --no-default-features --doc

# Run all tests
test:
	cargo nextest run --workspace
	cargo test --workspace --doc

# Run unit tests only (fast)
test-unit:
	cargo nextest run --workspace --lib

# Lint
lint: fmt-check clippy clippy-macos check-deploy-script

# Check formatting
fmt-check:
	cargo fmt --all -- --check

# Format code
fmt:
	cargo fmt --all

# Clippy
clippy:
	cargo clippy --workspace --all-targets -- -D warnings

# Clippy the macOS/no-linux-net configuration, which CI checks on its macOS
# runners with RUSTFLAGS=-D warnings. The pass above builds with default
# features, so a function reachable only from a `linux-net`-gated caller looks
# used there and is dead code here. Without this, `make lint` goes green on a
# tree that fails four CI jobs.
#
# Darwin only: --no-default-features on Linux drops linux-net without enabling
# the macOS VZ backend in its place, leaving a configuration husker neither
# supports nor ships. The skip is printed rather than silent so a green lint on
# Linux is not read as having covered this.
clippy-macos:
ifeq ($(shell uname -s),Darwin)
	cargo clippy --workspace --no-default-features --all-targets -- -D warnings
else
	@echo "clippy-macos: SKIPPED on $(shell uname -s) (macOS-only configuration; CI covers it on its macOS runners)"
endif

# Validate the guarded Linux deployment entrypoint without contacting a host.
check-deploy-script:
	bash -n scripts/deploy-linux.sh
	bash -n scripts/ci/deploy_rollback_drill.sh
	@scripts/deploy-linux.sh --help >/dev/null

# Deploy the current committed snapshot to the development daemon host named by
# HUSKER_DEV_HOST, an SSH destination with the expected systemd layout.
deploy-husker-dev:
	@test -n "$(HUSKER_DEV_HOST)" || { echo "deploy-husker-dev: set HUSKER_DEV_HOST (e.g. in Makefile.local) to the SSH destination" >&2; exit 2; }
	scripts/deploy-linux.sh --host "$(HUSKER_DEV_HOST)"

# Type check without building
check:
	cargo check --locked --workspace --all-targets

# Clean build artifacts
clean:
	cargo clean

# Install husker binary (auto-detects macOS to disable linux-net and sign).
# On macOS, builds the aarch64-musl agent first and embeds it for VZ cloud-image support.
# Signs the file cargo installed: `which husker` can resolve to a version
# manager's shim, and signing that leaves the real binary without entitlements.
INSTALLED_HUSKER = $(or $(CARGO_INSTALL_ROOT),$(CARGO_HOME),$(HOME)/.cargo)/bin/husker

install:
ifeq ($(shell uname -s),Darwin)
	$(MAKE) build-agent-aarch64
	HUSKER_EMBED_AGENT_BIN="$(CARGO_TARGET_DIR_ABS)/aarch64-unknown-linux-musl/agent/husker-agent" \
		cargo install --path crates/husker --no-default-features
	codesign --entitlements husker.entitlements --force --sign - "$(INSTALLED_HUSKER)"
else
	cargo install --path crates/husker
endif

# Install and restart daemon (development workflow)
install-restart: install
	@pkill -f "husker daemon" 2>/dev/null || true
	@sleep 1
	@nohup husker daemon > /tmp/husker-daemon.log 2>&1 &
	@echo "Daemon restarted (log: /tmp/husker-daemon.log)"

# Run E2E tests (requires running daemon and a booted VM)
test-e2e:
	cargo nextest run --package husker --test e2e --run-ignored ignored-only

# Run ignored husker e2e tests only when explicitly enabled.
#
# Required env vars (Linux):
#   HUSKER_RUN_IGNORED_E2E=1
#   HUSKER_E2E_KERNEL   path to vmlinux  (default: /var/lib/husker/kernels/vmlinux)
#   HUSKER_E2E_ROOTFS   path to rootfs   (default: /var/lib/husker/images/alpine-x86_64.ext4)
#   HUSKER_E2E_INITRD   path to initrd   (default: /var/lib/husker/kernels/initramfs-x86_64-virt.gz)
#
# Defaults point at images installed by `husker images pull`.
# A running `husker daemon` on 127.0.0.1:7777 is also required.
test-e2e-gated:
	@if [ "$${HUSKER_RUN_IGNORED_E2E:-0}" = "1" ]; then \
		cargo test --package husker --test e2e -- --ignored; \
	else \
		echo "Skipping husker ignored e2e tests (set HUSKER_RUN_IGNORED_E2E=1 to enable)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=e2e gate not run::husker e2e tests were SKIPPED (HUSKER_RUN_IGNORED_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Run ignored husker-net e2e tests only when explicitly enabled.
# --test-threads=1 matches the suite's own documented contract: the tests mutate
# global host network state (the ip_forward sysctl, shared routing) and are run
# one at a time. Each test also uses a unique bridge/table name so a stray thread
# can never clobber another's nftables table.
test-net-e2e-gated:
	@if [ "$${HUSKER_RUN_NET_E2E:-0}" = "1" ]; then \
		cargo test --package husker-net --test e2e_bridge -- --ignored --test-threads=1; \
	else \
		echo "Skipping husker-net ignored e2e tests (set HUSKER_RUN_NET_E2E=1 to enable)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=net e2e gate not run::husker-net e2e tests were SKIPPED (HUSKER_RUN_NET_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Real QEMU boot + vsock e2e (needs Linux KVM + vhost-vsock + qemu + a virtio-PCI
# kernel; the Firecracker/MMIO release kernel will NOT boot here).
test-qemu-e2e-gated: ## Real QEMU boot + vsock e2e (needs Linux/KVM/qemu + a virtio-PCI kernel)
	@if [ "$${HUSKER_RUN_QEMU_E2E:-0}" = "1" ]; then \
		HUSKER_RUN_IGNORED_E2E=1 cargo nextest run -p husker-vmm --run-ignored all qemu_boots_and_vsock; \
	else \
		echo "Skipping QEMU e2e (set HUSKER_RUN_QEMU_E2E=1; needs Linux/KVM/qemu/vhost-vsock + a virtio-PCI kernel via HUSKER_E2E_KERNEL/ROOTFS)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=qemu e2e gate not run::QEMU e2e was SKIPPED (HUSKER_RUN_QEMU_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Run on an Apple Silicon Mac with the default ARM64 Linux image installed.
.PHONY: test-vz-host-mounts
HUSKER_VZ_MOUNT_ASSETS ?= $(HOME)/.local/share/husker
test-vz-host-mounts:
	cargo build --locked -p husker --bin husker --no-default-features
	python3 scripts/ci/test-vz-host-mounts.py "$(CARGO_TARGET_DIR_ABS)/debug/husker" "$(HUSKER_VZ_MOUNT_ASSETS)"

# Run the local smoke test with a separately installed Firecracker macOS binary.
.PHONY: test-firecracker-macos
FIRECRACKER_MACOS_ASSETS ?= $(HOME)/.local/share/husker
test-firecracker-macos: ## Local ARM64 Firecracker boot, vsock and snapshot smoke test
	python3 scripts/ci/test-firecracker-macos.py --binary "$(FIRECRACKER_MACOS_BIN)" --assets "$(FIRECRACKER_MACOS_ASSETS)"

# Gated Apple VZ cloud-image e2e (macOS only; needs qemu-img + a local Ubuntu arm64 image).
# Usage: HUSKER_VZ_CLOUD_IMAGE=/tmp/noble-arm64.img HUSKER_RUN_VZ_CLOUD_E2E=1 make test-vz-cloud-e2e-gated
test-vz-cloud-e2e-gated: ## Gated VZ cloud-image e2e (macOS only)
	@if [ "$${HUSKER_RUN_VZ_CLOUD_E2E:-0}" = "1" ]; then \
		cargo nextest run -p husker --no-default-features --run-ignored all vz_cloud; \
	else \
		echo "Skipping VZ cloud-image e2e (set HUSKER_RUN_VZ_CLOUD_E2E=1; macOS + qemu-img + HUSKER_VZ_CLOUD_IMAGE)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=vz cloud e2e gate not run::VZ cloud-image e2e was SKIPPED (HUSKER_RUN_VZ_CLOUD_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Gated Apple VZ stop e2e (macOS only): boots a real VM, so the test binary is
# signed with the virtualization entitlement before it runs. Defaults to the
# local install's boot images.
# Usage: HUSKER_RUN_VZ_STOP_E2E=1 make test-vz-stop-e2e-gated
VZ_E2E_DATA = $(HOME)/.local/share/husker
HUSKER_VZ_KERNEL ?= $(VZ_E2E_DATA)/kernels/Image-virt
HUSKER_VZ_INITRD ?= $(VZ_E2E_DATA)/kernels/initramfs-virt.gz
HUSKER_VZ_ROOTFS ?= $(VZ_E2E_DATA)/images/alpine-aarch64.ext4
test-vz-stop-e2e-gated: ## Gated VZ stop e2e (macOS only)
	@if [ "$${HUSKER_RUN_VZ_STOP_E2E:-0}" = "1" ]; then \
		build=$$(cargo test -p husker-vmm --test vz_stop_e2e --no-run 2>&1) || \
			{ echo "$$build"; exit 1; }; \
		bin=$$(echo "$$build" | sed -n 's/^ *Executable tests\/vz_stop_e2e\.rs (\(.*\))$$/\1/p'); \
		[ -n "$$bin" ] || { echo "$$build"; echo "no vz_stop_e2e test executable in the build output"; exit 1; }; \
		codesign --entitlements husker.entitlements --force --sign - "$$bin" && \
		HUSKER_VZ_KERNEL="$(HUSKER_VZ_KERNEL)" HUSKER_VZ_INITRD="$(HUSKER_VZ_INITRD)" \
			HUSKER_VZ_ROOTFS="$(HUSKER_VZ_ROOTFS)" "$$bin" --ignored --exact --nocapture \
			stop_returns_only_after_the_guest_has_released_its_rootfs; \
	else \
		echo "Skipping VZ stop e2e (set HUSKER_RUN_VZ_STOP_E2E=1; macOS + local boot images)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=vz stop e2e gate not run::VZ stop e2e was SKIPPED (HUSKER_RUN_VZ_STOP_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Gated Apple VZ suspend/resume e2e (macOS only): boots real VMs, so the test
# binary is signed with the virtualization entitlement before it runs.
# Usage: HUSKER_RUN_VZ_SUSPEND_E2E=1 make test-vz-suspend-e2e-gated
test-vz-suspend-e2e-gated: ## Gated VZ suspend/resume e2e (macOS only)
	@if [ "$${HUSKER_RUN_VZ_SUSPEND_E2E:-0}" = "1" ]; then \
		build=$$(cargo test -p husker-vmm --test vz_suspend_e2e --no-run 2>&1) || \
			{ echo "$$build"; exit 1; }; \
		bin=$$(echo "$$build" | sed -n 's/^ *Executable tests\/vz_suspend_e2e\.rs (\(.*\))$$/\1/p'); \
		[ -n "$$bin" ] || { echo "$$build"; echo "no vz_suspend_e2e test executable in the build output"; exit 1; }; \
		codesign --entitlements husker.entitlements --force --sign - "$$bin" && \
		HUSKER_VZ_KERNEL="$(HUSKER_VZ_KERNEL)" HUSKER_VZ_INITRD="$(HUSKER_VZ_INITRD)" \
			HUSKER_VZ_ROOTFS="$(HUSKER_VZ_ROOTFS)" "$$bin" --ignored --nocapture --test-threads=1; \
	else \
		echo "Skipping VZ suspend e2e (set HUSKER_RUN_VZ_SUSPEND_E2E=1; macOS + local boot images)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=vz suspend e2e gate not run::VZ suspend e2e was SKIPPED (HUSKER_RUN_VZ_SUSPEND_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Gated idle-policy suspend/resume-on-connect e2e on real Firecracker (Linux/KVM/
# Firecracker/root). Needs HUSKER_E2E_KERNEL/ROOTFS (the standard images-* release
# works here, unlike the QEMU gate). The test is #[ignore] + linux-net-only.
test-idle-policy-e2e-gated: ## Gated idle-policy suspend/resume e2e (Linux/KVM/Firecracker)
	@if [ "$${HUSKER_RUN_IDLE_POLICY_E2E:-0}" = "1" ]; then \
		HUSKER_RUN_IGNORED_E2E=1 cargo nextest run -p husker-core --test idle_policy_e2e --run-ignored all; \
	else \
		echo "Skipping idle-policy e2e (set HUSKER_RUN_IDLE_POLICY_E2E=1; needs Linux/KVM/Firecracker + HUSKER_E2E_KERNEL/ROOTFS)"; \
		[ -n "$${GITHUB_ACTIONS:-}" ] && echo "::warning title=idle-policy e2e gate not run::idle-policy e2e was SKIPPED (HUSKER_RUN_IDLE_POLICY_E2E is not '1'); this job is green but exercised no e2e"; \
		true; \
	fi

# Download the pinned guest kernel, rootfs and initramfs into GUEST_IMAGES_DIR
# and verify their sha256 (scripts/ci/fetch-guest-images.sh).
fetch-guest-images:
	@test -n "$(GUEST_IMAGES_DIR)" || { echo "fetch-guest-images: set GUEST_IMAGES_DIR" >&2; exit 2; }
	bash scripts/ci/fetch-guest-images.sh "$(GUEST_IMAGES_DIR)"

# Gated OCI-import boot e2e: import a Docker image and boot it as an
# agent-supervised microVM (the OCI-native sandbox keystone). Needs Linux with
# KVM + Firecracker + the x86_64-musl target, and TAP/Firecracker privileges
# (run under sudo). Fetches a built-in-driver kernel unless HUSKER_E2E_KERNEL is
# set. CI runs it in .github/workflows/oci-boot-e2e.yml.
# Usage: HUSKER_RUN_OCI_BOOT_E2E=1 make test-oci-boot-e2e-gated
test-oci-boot-e2e-gated: ## Gated OCI-import boot e2e (Linux/KVM/Firecracker)
	@if [ "$${HUSKER_RUN_OCI_BOOT_E2E:-0}" = "1" ]; then \
		bash scripts/ci/oci_boot_e2e.sh; \
	else \
		echo "Skipping OCI boot e2e (set HUSKER_RUN_OCI_BOOT_E2E=1; needs Linux/KVM/Firecracker/root)"; \
	fi

test-suspend-fork-e2e-gated: ## Gated suspend+fork e2e (Linux/KVM/Firecracker)
	@if [ "$${HUSKER_RUN_SUSPEND_FORK_E2E:-0}" = "1" ]; then \
		bash scripts/ci/suspend_fork_e2e.sh; \
	else \
		echo "Skipping suspend+fork e2e (set HUSKER_RUN_SUSPEND_FORK_E2E=1; needs Linux/KVM/Firecracker/root)"; \
	fi

.PHONY: bench-pool bench-pool-reclaim bench-pool-sustained test-pool-bench
test-pool-bench:
	python3 -m unittest discover -s scripts/ci -p 'test_*bench.py'

bench-pool-sustained: test-pool-bench ## Exercise a drained local Linux daemon with repeated parallel pool checkouts
	python3 scripts/ci/pool_sustained_bench.py

bench-pool: test-pool-bench
	cargo build --locked --profile deploy -p husker --bin husker --features husker-vmm/pool-bench
	python3 scripts/ci/pool_bench.py "$${CARGO_TARGET_DIR:-target}/deploy/husker"

bench-pool-reclaim: test-pool-bench ## Compare guest memory reuse with and without free page reporting
	cargo build --locked --profile deploy -p husker --bin husker
	HUSKER_BENCH_RECLAIM=1 python3 scripts/ci/pool_bench.py "$${CARGO_TARGET_DIR:-target}/deploy/husker"

test-pool-e2e-gated: ## Gated hot-pool concurrent-checkout e2e (Linux/KVM/Firecracker)
	@if [ "$${HUSKER_RUN_POOL_E2E:-0}" = "1" ]; then \
		bash scripts/ci/pool_e2e.sh; \
	else \
		echo "Skipping pool e2e (set HUSKER_RUN_POOL_E2E=1; needs Linux/KVM/Firecracker/root)"; \
	fi

# API/CLI contract tests (OpenAPI + CLI output schema stability)
test-contracts:
	cargo test -p husker-api --test openapi_contract
	cargo test -p husker --no-default-features -- --nocapture

# Core failure-injection tests
test-failure-injection:
	cargo test -p husker-core --test failure_injection

# Lightweight performance baseline and regression gate. The gate is ignored by
# default so a workspace test run never measures it beside every other test;
# this target runs it alone, and fails rather than passing on zero tests if the
# gate is ever un-ignored or renamed.
test-perf-baseline:
	cargo nextest run -p husker-api --test perf_baseline --run-ignored only --no-tests=fail --no-capture

# Coverage gate (line + branch) for workspace quality floor.
coverage-ci:
	cargo llvm-cov --workspace --all-features --ignore-filename-regex 'crates/husker/src/main.rs|crates/husker-agent/src/main.rs|crates/husker-vmm/src/apple_vz.rs' --fail-under-lines 77 --lcov --output-path target/llvm-cov.info

# Mutation-testing gate: runs real mutation testing on the protocol crate and
# fails if any non-excluded mutant survives (see .cargo/mutants.toml for the
# documented equivalent/flaky exclusions).
mutation-gate:
	cargo mutants --package husker-agent-proto -j 4

# Diff-mode mutation gate for pull requests and pushes: mutates only the lines
# changed since MUTATION_BASE (a commit-ish, e.g. the PR base sha). The full
# run stays in `nightly-quality`. A base this checkout cannot resolve (for
# example the all-zero `before` sha of a new branch, or a force push) falls
# back to the full gate rather than skipping it.
mutation-gate-diff:
	@test -n "$(MUTATION_BASE)" || { echo "mutation-gate-diff: set MUTATION_BASE to the base commit (e.g. origin/main)" >&2; exit 2; }
	@if ! git rev-parse --verify --quiet "$(MUTATION_BASE)^{commit}" >/dev/null; then \
		echo "mutation-gate-diff: base $(MUTATION_BASE) not found, running the full mutation gate"; \
		$(MAKE) mutation-gate; \
	else \
		set -e; \
		diff_file="$$(mktemp)"; \
		trap 'rm -f "$$diff_file"' EXIT; \
		git diff "$(MUTATION_BASE)" HEAD > "$$diff_file"; \
		cargo mutants --package husker-agent-proto -j 4 --in-diff "$$diff_file"; \
	fi

# SDK contracts and proof-workload checks use disposable loopback servers.
test-sdk:
	python3 -m unittest discover -s tests

# Privileged Linux regression: opt-in required; see docs/native-reaper-regression.md.
# Defaults to a JSON skip before reading the bundle or touching any host resources.
test-factory-native-reaper-gated:
	python3 scripts/ci/factory_native_reaper_e2e.py run --bundle "$(HUSKER_NATIVE_REAPER_BUNDLE)" --sha256 "$(HUSKER_NATIVE_REAPER_SHA256)"

# Explicitly opt in against a prepared test daemon; never deploys/restarts it.
test-dev-e2e-gated:
	python3 scripts/ci/dev_computer_e2e.py

# Drives a real browser through `husker desktop`; needs a prepared image and a
# daemon that can fork VMs. Skipped unless HUSKER_RUN_DESKTOP_E2E=1.
test-desktop-e2e-gated:
	python3 scripts/ci/desktop_e2e.py

.PHONY: bench-desktop-gated
bench-desktop-gated:
	python3 scripts/ci/desktop_bench.py

# Compile every fuzz target without running an unbounded campaign.
fuzz-check:
	cargo +nightly fuzz check

# Short local/CI confidence run; the scheduled workflow runs longer campaigns.
fuzz-smoke:
	cargo +nightly fuzz run protocol_frames -- -runs=10000 -timeout=10
	cargo +nightly fuzz run base64_input -- -runs=10000 -timeout=10

# Graceful shutdown drill (SIGTERM path)
graceful-shutdown-drill:
	scripts/ci/graceful_shutdown_drill.sh

# Privileged Linux bridge/nftables shutdown drill. Gated because it needs root
# and CAP_NET_ADMIN; accepts HUSKER_LINUX_DRILL_BIN for a prebuilt Linux binary.
# Supplying HUSKER_LINUX_SHUTDOWN_KERNEL/ROOTFS also validates a live Firecracker
# VM drain; HUSKER_LINUX_SHUTDOWN_REQUIRE_VM=1 makes that scenario mandatory.
test-linux-shutdown-drill-gated:
	@if [ "$$HUSKER_RUN_LINUX_SHUTDOWN_DRILL" = "1" ]; then \
		scripts/ci/linux_shutdown_drill.sh; \
	else \
		echo "Skipping Linux shutdown drill (set HUSKER_RUN_LINUX_SHUTDOWN_DRILL=1; needs Linux/root/CAP_NET_ADMIN)"; \
	fi

# Exercise the production deployment transaction against a disposable systemd
# unit and intentionally unhealthy candidate. The live Husker unit is observed
# only to prove that its PID remains untouched.
test-deploy-rollback-drill-gated:
	@if [ "$$HUSKER_RUN_DEPLOY_ROLLBACK_DRILL" = "1" ]; then \
		scripts/ci/deploy_rollback_drill.sh; \
	else \
		echo "Skipping deployment rollback drill (set HUSKER_RUN_DEPLOY_ROLLBACK_DRILL=1; needs Linux/root/systemd)"; \
	fi

# Chaos/restart drill (force-kill and restart path)
chaos-tests:
	scripts/ci/chaos_restart_drill.sh

# Nightly long-run quality suite
nightly-quality: test-perf-baseline test-failure-injection mutation-gate graceful-shutdown-drill chaos-tests test-e2e-gated test-net-e2e-gated

# Update guest rootfs image with latest agent, factory job runner and inittab.
# Requires: aarch64-linux-musl-gcc cross-compiler, e2fsprogs (brew install e2fsprogs)
ROOTFS_IMAGE ?= $(HOME)/.local/share/husker/images/alpine-aarch64.ext4
DEBUGFS ?= $(shell find /opt/homebrew/Cellar/e2fsprogs -name debugfs -type f 2>/dev/null | head -1)
AGENT_BIN = target/aarch64-unknown-linux-musl/agent/husker-agent
JOB_RUNNER_BIN = target/aarch64-unknown-linux-musl/agent/husker-job-runner
GUEST_INITTAB = guest/inittab

update-rootfs: build-agent-aarch64
	@test -f "$(ROOTFS_IMAGE)" || { echo "Error: rootfs not found at $(ROOTFS_IMAGE)"; exit 1; }
	@test -n "$(DEBUGFS)" || { echo "Error: debugfs not found. Install e2fsprogs: brew install e2fsprogs"; exit 1; }
	@echo "Injecting agent, job runner and inittab into $(ROOTFS_IMAGE) (single debugfs session)..."
	@printf 'rm /usr/local/bin/husker-agent\nwrite %s /usr/local/bin/husker-agent\nset_inode_field /usr/local/bin/husker-agent mode 0100755\nrm /usr/local/bin/husker-job-runner\nwrite %s /usr/local/bin/husker-job-runner\nset_inode_field /usr/local/bin/husker-job-runner mode 0100755\nrm /etc/inittab\nwrite %s /etc/inittab\n' \
		"$(AGENT_BIN)" "$(JOB_RUNNER_BIN)" "$(GUEST_INITTAB)" | $(DEBUGFS) -w "$(ROOTFS_IMAGE)"
	@echo "Verifying injected files..."
	@$(DEBUGFS) -R "dump /etc/inittab /tmp/husker-inittab-verify" "$(ROOTFS_IMAGE)" 2>/dev/null && \
		cmp -s "$(GUEST_INITTAB)" /tmp/husker-inittab-verify && \
		rm -f /tmp/husker-inittab-verify || \
		{ echo "Error: /etc/inittab in image does not match $(GUEST_INITTAB) -- injection failed"; rm -f /tmp/husker-inittab-verify; exit 1; }
	@$(DEBUGFS) -R "dump /usr/local/bin/husker-agent /tmp/husker-agent-verify" "$(ROOTFS_IMAGE)" 2>/dev/null && \
		cmp -s "$(AGENT_BIN)" /tmp/husker-agent-verify && \
		rm -f /tmp/husker-agent-verify || \
		{ echo "Error: /usr/local/bin/husker-agent in image does not match $(AGENT_BIN) -- injection failed"; rm -f /tmp/husker-agent-verify; exit 1; }
	@$(DEBUGFS) -R "dump /usr/local/bin/husker-job-runner /tmp/husker-job-runner-verify" "$(ROOTFS_IMAGE)" 2>/dev/null && \
		cmp -s "$(JOB_RUNNER_BIN)" /tmp/husker-job-runner-verify && \
		rm -f /tmp/husker-job-runner-verify || \
		{ echo "Error: /usr/local/bin/husker-job-runner in image does not match $(JOB_RUNNER_BIN) -- injection failed"; rm -f /tmp/husker-job-runner-verify; exit 1; }
	@echo "Rootfs updated and verified."

# Build initramfs for Alpine-based husker VMs.
# ARCH defaults to aarch64; pass ARCH=x86_64 for Firecracker.
build-initramfs:
	guest/build-initramfs.sh $(ALPINE_VERSION) $(ARCH)

# Build an uncompressed kernel Image extracted from Alpine's linux-virt apk.
# ARCH defaults to aarch64 (for macOS VZ); pass x86_64 for Firecracker.
build-kernel-image:
	guest/build-kernel-image.sh $(ARCH) $(ALPINE_VERSION)

# Build baseline Alpine rootfs with husker-agent and inittab baked in.
# ARCH=aarch64 builds for macOS VZ; ARCH=x86_64 for Firecracker.
build-rootfs:
ifeq ($(ARCH),x86_64)
	$(MAKE) build-agent
else
	$(MAKE) build-agent-aarch64
endif
	guest/build-rootfs.sh $(ARCH) $(ALPINE_VERSION)

# Validate initramfs/inittab consistency (module presence, load order, DHCP config)
test-initramfs:
	ARCH=$(ARCH) guest/test-initramfs.sh

# Build k3s-ready rootfs image (requires root, debootstrap)
K3S_ROOTFS ?= k3s-rootfs.ext4
# The image follows the host architecture, so the agent build does too.
build-k3s-rootfs:
	$(MAKE) $(if $(filter aarch64 arm64,$(shell uname -m)),build-agent-aarch64,build-agent)
	sudo guest/build-k3s-rootfs.sh $(K3S_ROOTFS)

# Build k3s-compatible kernel. This layers Kubernetes networking features over
# the same container-capable kernel configuration shipped in default images.
# Requires root, build-essential, flex, bison, libelf-dev, bc, libssl-dev, curl, xz.
K3S_KERNEL ?= /mnt/husker/vmlinux-k3s
build-k3s-kernel:
	sudo guest/build-k3s-kernel.sh $(K3S_KERNEL)

# Build the modules-free microVM kernel from source (CONFIG_MODULES=n, all drivers built in).
# Deps (Debian/Ubuntu): build-essential bc bison flex libelf-dev libssl-dev
# Output: ~/.local/share/husker/kernels/vmlinux (x86_64) or Image-virt (aarch64).
# Override output dir: HUSKER_KERNEL_OUT=/path bash guest/build-microvm-kernel.sh
build-microvm-kernel: ## Build the modules-free microVM kernel from source
	bash guest/build-microvm-kernel.sh

# Resolve all release Kconfigs without compiling Linux. This is intentionally
# suitable for ordinary pull-request CI; full kernel builds remain in the image
# workflow.
test-kernel-config: ## Validate x86_64, aarch64, and k3s kernel configurations
	bash guest/test-kernel-config.sh

# Run k3s E2E cluster test (requires running daemon, k3s rootfs + kernel)
K3S_ROOTFS ?= k3s-rootfs.ext4
test-k3s:
	guest/test-k3s-cluster.sh $(K3S_ROOTFS)

# Run the daemon (development)
run-daemon:
	cargo run --package husker -- daemon --listen 127.0.0.1:7777

.PHONY: release-archive test-release-archives test-image-publication
release-archive:
	@bash scripts/ci/package-release-archive.sh

test-release-archives:
	uv run --no-project --with pyyaml==6.0.3 python scripts/ci/test_release_archives.py

test-image-publication:
	uv run --no-project --with pyyaml==6.0.3 python scripts/ci/test_image_publication.py

# Security audit
# Lint the GitHub Actions workflows at medium severity and above
lint-actions:
	uvx zizmor@1.33.1 --min-severity=medium .github/workflows/

audit:
	cargo audit

# Dependency policy checks (advisories, bans, source provenance)
deny:
	cargo deny check advisories bans sources

# Update dependencies (requires: cargo install upd)
# Applies patch + minor Rust crate bumps only. Major bumps and non-Rust
# ecosystems (GitHub Actions, etc.) are surfaced by check-deps and handled
# manually. The Dependency health workflow opens the weekly update PR.
update-deps:
	upd --apply --max-bump minor --lang rust

# Check for outdated dependencies
check-deps:
	upd --check

# Install development dependencies
setup:
	cargo install cargo-nextest cargo-audit cargo-deny upd

# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------
#
# vership bumps the version, writes the changelog, tags and pushes; the release
# workflow then builds and uploads the artifacts. post-release waits for those
# artifacts to actually exist before doing anything that consumes them, because
# the tag is published several minutes before the assets finish uploading.

release-patch:
	vership bump patch
	$(MAKE) post-release

release-minor:
	vership bump minor
	$(MAKE) post-release

release-major:
	vership bump major
	$(MAKE) post-release

# Wait for the published artifacts, update the local install, then run the
# optional rollout hook. Poll the tiny checksum sidecar: it is created with the
# archive but avoids downloading the full release binary on every retry. Safe
# to re-run: every step is idempotent.
post-release:
	@v=$$(git describe --tags --abbrev=0); \
	url="https://github.com/rvben/husker/releases/download/$$v/husker-$$v-x86_64-unknown-linux-gnu.tar.gz.sha256"; \
	echo "==> waiting for the $$v release artifacts"; \
	tarry http "$$url" --timeout 20m
	vership update-local
# vership updates registry-managed copies. husker is installed from a path
# (cargo install --path, to embed the guest agent), so there is no registry
# copy and vership correctly reports changed:false with an empty install list.
# Reading that no-op as "local install updated" leaves a stale binary behind,
# so check the installed version against the tag and build from source when it
# does not match. An absent binary is reported as absent, not as a version.
	@want=$$(git describe --tags --abbrev=0 | sed 's/^v//'); \
	have=$$(husker --version 2>/dev/null | awk '{print $$2}'); \
	if [ "$$have" != "$$want" ]; then \
		echo "==> local install is $${have:-absent}, expected $$want; building from source"; \
		$(MAKE) install; \
	else \
		echo "==> local install already at $$want"; \
	fi
ifneq ($(strip $(POST_RELEASE)),)
	@printf '%s\n' '==> post-release'
	$(POST_RELEASE)
endif

# Check that the crate builds with the declared minimum supported Rust version.
msrv:
	cargo +$(MSRV) check --locked --workspace --all-targets

# CI runner setup (Ubuntu). Tool versions are pinned so CI is reproducible.
ci-deps-qemu:
	sudo apt-get update
	sudo apt-get install -y qemu-utils

ci-deps-kernel:
	sudo apt-get update
	sudo apt-get install -y build-essential bc bison flex libelf-dev libssl-dev patch

ci-tools-mutants:
	cargo install cargo-mutants --version 27.1.0 --locked

ci-tools-fuzz:
	cargo install cargo-fuzz --version 0.13.2 --locked

# Scheduled fuzz campaign for one target: make fuzz-campaign FUZZ_TARGET=protocol_frames
fuzz-campaign:
	@test -n "$(FUZZ_TARGET)" || { echo "fuzz-campaign: set FUZZ_TARGET" >&2; exit 2; }
	cargo +nightly fuzz run $(FUZZ_TARGET) -- -max_total_time=180 -timeout=10

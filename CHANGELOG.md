# Changelog

All notable changes to this project are documented in this file.

## [0.5.14](https://github.com/rvben/husker/compare/v0.5.13...v0.5.14) - 2026-12-29

### Added

- **desktop**: expire pooled browser VMs after a requested lifetime ([09d311b](https://github.com/rvben/husker/commit/09d311b3312d6966aae9cb39b93c671196ec7cf5))
- **desktop**: create warm browser pools and check out named desktops ([3d77295](https://github.com/rvben/husker/commit/3d77295c5628b1b543aafc4049293491cf483f2a))

### Fixed

- use documentation addresses in examples and tests ([872ec07](https://github.com/rvben/husker/commit/872ec074fa7f71657a1a0ca6729dd910d00737a4))

### Performance

- **desktop**: let Firefox finish startup before capturing pool templates ([f1d8f7d](https://github.com/rvben/husker/commit/f1d8f7d75bd49d26f375827bd44dcafd38fb5be9))
- **fork**: overlap disk cloning with TAP setup and release the source before resume ([82533a2](https://github.com/rvben/husker/commit/82533a255d634433d3d7fd23c287df0c527e20b1))

## [0.5.13](https://github.com/rvben/husker/compare/v0.5.12...v0.5.13) - 2026-12-24

### Fixed

- **cli**: stop pointing at the log of a VM that was already destroyed ([5af2d4b](https://github.com/rvben/husker/commit/5af2d4b23f9ae220b4bae17beeb423144763549c))

## [0.5.12](https://github.com/rvben/husker/compare/v0.5.11...v0.5.12) - 2026-12-24

### Fixed

- **cli**: make the storage migration keep the config valid and the state intact ([5a29af0](https://github.com/rvben/husker/commit/5a29af0330c675a529745588b90989cac116e526))

## [0.5.11](https://github.com/rvben/husker/compare/v0.5.10...v0.5.11) - 2026-12-24

### Fixed

- **core**: refuse a guest mount path with whitespace ([8c045be](https://github.com/rvben/husker/commit/8c045beaa14cb4b7677d0071dcfa761fd5b50799))
- **agent**: end the boot of a rootfs started without husker.init=1 ([4467675](https://github.com/rvben/husker/commit/446767540149c13e54938711efb5ef846ccda2c7))
- **agent**: keep an agent in a container inside a VM out of the supervisor role ([69cbda9](https://github.com/rvben/husker/commit/69cbda9572bd825c45d38b8a1d15d2b16507751c))
- **agent-proto**: detect a rewrite within one timestamp tick while freezing files ([10610f8](https://github.com/rvben/husker/commit/10610f8e45867c6bb49dfa3997897da2d229217b))

## [0.5.10](https://github.com/rvben/husker/compare/v0.5.9...v0.5.10) - 2026-12-23

### Added

- **cli**: add virtual desktops for agents ([638dd87](https://github.com/rvben/husker/commit/638dd878e9357a82f057831447ec77edeef646e1))

### Fixed

- **cli**: refuse overlong image names before preparing an image ([42a79d4](https://github.com/rvben/husker/commit/42a79d47cb512ee521396b09fd8c12d79dfd10ca))
- **core**: run images pinned by digest ([d65c01e](https://github.com/rvben/husker/commit/d65c01e5fced0a002ec3e2ae00f8ee70e9917678))

## [0.5.9](https://github.com/rvben/husker/compare/v0.5.8...v0.5.9) - 2026-12-23

### Added

- **net**: verify live VM egress rules and report packet drops ([0dbfa44](https://github.com/rvben/husker/commit/0dbfa44fb022b4eda951f465a1836bbfb14df13c))

## [0.5.8](https://github.com/rvben/husker/compare/v0.5.7...v0.5.8) - 2026-12-22

### Added

- stream guest files in one connection ([aca92e2](https://github.com/rvben/husker/commit/aca92e2971ce627ec45e878a5e084f2f8b4efbd8))

### Fixed

- **cli**: copy guest files that report no size in full ([8f4efc1](https://github.com/rvben/husker/commit/8f4efc1f6774f5d01b1208131b676f660826be38))
- **api**: count daemon uptime from startup ([860d0e7](https://github.com/rvben/husker/commit/860d0e79d00114d7c6742d755fdc50ef84481e68))

## [0.5.7](https://github.com/rvben/husker/compare/v0.5.6...v0.5.7) - 2026-12-22

### Upgrade notes

- **Firecracker**: husker does not replace a Firecracker that is already installed. Install 1.16.2 yourself on existing Linux hosts; the daemon warns at startup when it finds an older one. Resume or stop suspended VMs first: 1.16.2 cannot load a snapshot written by an earlier release. New VMs use the new binary without a daemon restart.
- **systemd**: a clean shutdown can now take up to 135 seconds. If you maintain your own unit, set `TimeoutStopSec=155`, as `contrib/husker.service` does; with a lower value systemd can kill the daemon while guests are still flushing.

### Fixed

- **husker**: install Firecracker 1.16.2 on hosts that have none. With 1.16.0, a resumed or forked guest could panic on x86_64 with Linux 6.18 or newer and a CPU with CET. Releases before 1.16.2 are also affected by CVE-2026-122192 ([c911262](https://github.com/rvben/husker/commit/c911262801ce1c80c261f5e43ef29c0c320edc64))
- **husker**: the daemon, the client and `husker config check` now agree on which Firecracker runs. A configured path that cannot run is an error, and a daemon started without Firecracker picks up one installed later ([0fa063d](https://github.com/rvben/husker/commit/0fa063d51dc871d556b210a827fb20d79933dc61), [92f4e56](https://github.com/rvben/husker/commit/92f4e565db20f58d08815df83f4c8b9f69c28a9a))
- **core**: a resume or fork whose guest dies right after the restore fails at once and records the VM as stopped, instead of reporting success or waiting for the deadline ([94fda95](https://github.com/rvben/husker/commit/94fda954e7a86ea997f31336c9ebd22d6e6cc176))
- **core**: port forwards follow their VM. A connection never reaches another VM that took over the name or address, and forwards of a guest that ended are released ([94fda95](https://github.com/rvben/husker/commit/94fda954e7a86ea997f31336c9ebd22d6e6cc176))
- **core**: destroying a VM frees its address only after its record is gone. Before, a crash at the wrong moment could leave two VMs with one address and a daemon that refused to start; startup now accepts such a database ([03ef4a4](https://github.com/rvben/husker/commit/03ef4a430956f0ebd29a32103691eea572766cb6))
- **core**: destroy, stop, snapshot, volume, image, service and pool operations finish when their client disconnects. New guests are refused as soon as shutdown starts, and operations in flight get time to finish ([03ef4a4](https://github.com/rvben/husker/commit/03ef4a430956f0ebd29a32103691eea572766cb6))
- **core**: forks between the same two VMs in opposite directions no longer deadlock, and a file left by a crash no longer blocks a snapshot, volume or image name ([03ef4a4](https://github.com/rvben/husker/commit/03ef4a430956f0ebd29a32103691eea572766cb6))
- **vmm**: a guest that ended is reported as stopped. A process that could not be inspected once is asked again instead of staying failed ([c9a68c5](https://github.com/rvben/husker/commit/c9a68c5c1630fa57f3d055d864710f9d273c975b))
- **storage**: a failed or abandoned clone never leaves a partial image behind or removes a file that was already there, and a source that is not a regular file is refused ([f739b5e](https://github.com/rvben/husker/commit/f739b5e5475a6f5ce061b7e14bc6c2b67ecfa74d))

## [0.5.6](https://github.com/rvben/husker/compare/v0.5.5...v0.5.6) - 2026-12-18

### Breaking Changes

- **api**: `GET /v1/images` now returns the paged worker boot-bundle image inventory (`images`, `next_cursor`, `total`) required by the Fleet image contract; the legacy image catalog list moved to `GET /v1/images/catalog`. Catalog get/delete are also available at `/v1/images/catalog/{name}`, and the old `/v1/images/{name}` routes remain as compatibility aliases. Catalog names `catalog`, `ensure`, `prune` and `import-oci` are reserved and rejected for new imports; existing entries using them are warned about at daemon startup. The OpenAPI API version is now `0.2.0` ([45d1966](https://github.com/rvben/husker/commit/45d1966e4401994774548f9b80b44b4492417754))

### Added

- **api,core**: add the digest-pinned worker boot-bundle image store: `/v1/images/ensure`, `/v1/images/{digest}`, `/v1/images/prune`, `/v1/image-policies`, `capabilities.images: 1`, and `image_digest`/`trust_policy` on VM creation ([45d1966](https://github.com/rvben/husker/commit/45d1966e4401994774548f9b80b44b4492417754))

## [0.5.5](https://github.com/rvben/husker/compare/v0.5.4...v0.5.5) - 2026-12-12

### Performance

- **agent-proto,agent**: optimize framing, base64, and guest I/O with cancellation-safe `FrameReader` ([47ab4b3](https://github.com/rvben/husker/commit/47ab4b32e8938a9645a002a87602d3e8842e4a74))
- **storage,cloudinit,net**: parse ext4/qcow2 headers directly, cache clean-source agent refresh verdicts, and batch nftables atomically ([3b568bb](https://github.com/rvben/husker/commit/3b568bba72d9815c2aae8b5612eead38987497bf))
- **vmm,core**: eliminate boot/fork/pool polling cliffs, reuse Firecracker HTTP/1.1 keep-alive connections, cache guest protocol version, and harden vsock/port-proxy ([60b5786](https://github.com/rvben/husker/commit/60b5786c5edc48fe3ae5245d5a6510401ac4f4aa))
- **state,api**: tune SQLite, add SQL `LIMIT`/`OFFSET` pagination and fleet aggregations, and fix rate-limiter map leak ([ad589da](https://github.com/rvben/husker/commit/ad589dabac2a0a6035332c550c20f2abf33556d3))
- **cli,oci**: overlap `--sync-cwd` archiving with VM readiness, eliminate redundant RPCs, and parallelize OCI layer pulls ([529d593](https://github.com/rvben/husker/commit/529d59358651605f97fcbb68a75c7006e5c3fb97))

### Fixed

- **storage**: preserve ext4 superblock error prefix on invalid magic ([184f360](https://github.com/rvben/husker/commit/184f360a5f4f8d3853ae04a0412844ac4977b812))

## [0.5.4](https://github.com/rvben/husker/compare/v0.5.3...v0.5.4) - 2026-12-09

### Fixed

- **net**: admit a filtered guest's ARP replies to its gateway ([806dc62](https://github.com/rvben/husker/commit/806dc62e51c096fd2395d6ffb4dd103ff5817213))

## [0.5.3](https://github.com/rvben/husker/compare/v0.5.2...v0.5.3) - 2026-12-09

### Added

- **api**: report the embedded guest agent's sha256 in health and version ([e0872c5](https://github.com/rvben/husker/commit/e0872c5a2cab094c5804b2fb70fde7b05085375f))

### Fixed

- **ci**: tag default-image releases at the head of main ([9fbd5d1](https://github.com/rvben/husker/commit/9fbd5d1c89471e501fca731c3ec94fbb17688a7d))
- **fork**: log the VMM state and its log tail when a fork's re-home fails ([cab6497](https://github.com/rvben/husker/commit/cab6497f9bb5a7f58c0cf4c9d74437337d46cb1b))

## [0.5.2](https://github.com/rvben/husker/compare/v0.5.1...v0.5.2) - 2026-12-09

### Fixed

- **fork**: retry an agent connection the restored guest closes ([16fa731](https://github.com/rvben/husker/commit/16fa7314497d6e936cc10d82eb42dc076e0b1749))
- **ci**: wait for udev and systemd on fresh hosted runners ([4a4a88f](https://github.com/rvben/husker/commit/4a4a88faa59e7ea3ff2a408637ad771813b651c3))

## [0.5.1](https://github.com/rvben/husker/compare/v0.5.0...v0.5.1) - 2026-12-08

### Added

- **guest**: support rootless Docker and Podman in guests ([0ceb401](https://github.com/rvben/husker/commit/0ceb401b3aecd91fa9935d584d408b71eaaa8d96))

### Fixed

- **guest**: keep /tmp world-writable in the Alpine rootfs ([70676bc](https://github.com/rvben/husker/commit/70676bcc8b387416b819c49588b64de13afc8042))
- **vmm**: stop clearing all Firecracker guest memory at boot ([d01babd](https://github.com/rvben/husker/commit/d01babda525236ed1b5437ec0bfeddc845924a1a))

## [0.5.0](https://github.com/rvben/husker/compare/v0.4.63...v0.5.0) - 2026-12-07

### Breaking Changes

- **api**: report how a resume brought the VM back and document Apple VZ suspend ([2a87785](https://github.com/rvben/husker/commit/2a877851181b3c10ef8ddec9ff7ede21688676c5))
- **api,cli**: accept network, egress and a lifetime on restricted fork and checkout ([e9668fd](https://github.com/rvben/husker/commit/e9668fdfae36529273f569c7b0299580c9918810))
- **core**: bound the pool readiness check on checkout to 30 seconds ([5ea0569](https://github.com/rvben/husker/commit/5ea05694461a7e745fe2e635e33093b750f7a7fa))
- **core,api**: honour expires_after_secs and owner on fork and pool checkout ([abfeb31](https://github.com/rvben/husker/commit/abfeb31f30db4525ef242ce82e18f5168d4949c2))

### Added

- **vmm**: store only non-zero memory in Firecracker snapshots ([4032bcb](https://github.com/rvben/husker/commit/4032bcb8526acdb86c6a7265caaf0c653239b976))
- **vmm**: zero freed guest memory so VZ save files exclude it ([b3cb6f3](https://github.com/rvben/husker/commit/b3cb6f3629e1aff30fa88d2a27cb3f2c3861a41f))
- **core**: suspend and resume VMs per backend capability ([9135fbd](https://github.com/rvben/husker/commit/9135fbdd11bf985d7e12d21c866d3dfc20a55f0f))
- **vmm**: save and restore Apple VZ machine state ([ecef6dc](https://github.com/rvben/husker/commit/ecef6dc95721f709c383094e1387d48a81ad0028))
- **agent**: rename a forked guest to the fork's name ([eed1c56](https://github.com/rvben/husker/commit/eed1c5686725975dc04c9661e2938033f79ff7c8))
- **core**: fork into an isolated or filtered network ([700eff0](https://github.com/rvben/husker/commit/700eff0458e0a1247799b70ad3a861a8c8531726))

### Fixed

- **deps**: update serde_json to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 ([0aa6be9](https://github.com/rvben/husker/commit/0aa6be9979a439f72b594d8c04aa1d7363e13eec))
- explain host memory admission refusals ([5867c34](https://github.com/rvben/husker/commit/5867c34a5a6d5db6c5edfd3baf986c457ce36820))
- **net**: drop VLAN-tagged guest frames on the husker bridge ([ecde732](https://github.com/rvben/husker/commit/ecde73262b4d456aafcef2c4bae20dd29687e8d2))
- **net**: drop guest IPv6 on the husker bridge and keep the bridge IPv6-free ([3a84c4b](https://github.com/rvben/husker/commit/3a84c4b2863360bd39429b49ac2a2678a38d2372))
- **vmm**: write Firecracker snapshot memory and state files 0600 ([93da7d5](https://github.com/rvben/husker/commit/93da7d557a434329465320f79288cf022c17b2a2))
- **core**: name the kernel and the fix when a fork source lacks VMGenID ([bfe4fd8](https://github.com/rvben/husker/commit/bfe4fd896342533d5bc0bf834d26aa71bedcc2b0))

## [0.4.63](https://github.com/rvben/husker/compare/v0.4.62...v0.4.63) - 2026-12-02

### Fixed

- **cli**: report a daemon's capacity refusal at once instead of re-sending it ([a8ba48c](https://github.com/rvben/husker/commit/a8ba48c3703cecf407a0b8103f0f9cdc941b8dab))

## [0.4.62](https://github.com/rvben/husker/compare/v0.4.61...v0.4.62) - 2026-12-02

### Added

- **vmm**: keep a host memory reserve at VM admission ([e5d7091](https://github.com/rvben/husker/commit/e5d70916e8cec69acb720fafbdaa736773fda520))

### Fixed

- **firecracker**: keep fork checkpoints bound to their private disks ([427668e](https://github.com/rvben/husker/commit/427668e5c6c38874c2b28b4dc66412607802fff8))
- **release**: publish default images only after binary publication ([d92235e](https://github.com/rvben/husker/commit/d92235e444f6f55c298406e7b543465afc1d10c3))

## [0.4.61](https://github.com/rvben/husker/compare/v0.4.60...v0.4.61) - 2026-11-30

### Fixed

- **release**: upload only the archive and checksum built for each target ([bd56027](https://github.com/rvben/husker/commit/bd560272b8bce20ce85dd63e80e94e302ae58cb4))
- **vmm**: wait for Firecracker to accept the first API connection ([42a4db0](https://github.com/rvben/husker/commit/42a4db0c273e8eb718e3e08f99c7aaabd6e659de))

## [0.4.60](https://github.com/rvben/husker/compare/v0.4.59...v0.4.60) - 2026-11-29

### Added

- **pools**: verify workload readiness and recover interrupted checkouts ([70d87cb](https://github.com/rvben/husker/commit/70d87cbabf8b2ac5a271c68933c1a952b51c62b9))

## [0.4.59](https://github.com/rvben/husker/compare/v0.4.58...v0.4.59) - 2026-11-29

### Added

- **vmm**: support live directory mounts for Linux guests on Apple VZ ([49e61e0](https://github.com/rvben/husker/commit/49e61e0780b8648e938ca123a1504bea06e0b75b))
- **cli**: stream stdin to exec and job commands ([4325f3d](https://github.com/rvben/husker/commit/4325f3dcd7e89ab379c3376a2b576ae108f353f0))

### Fixed

- **deps**: update url to address RUSTSEC-2026-0592 ([caa558f](https://github.com/rvben/husker/commit/caa558f4704c2f0dfc80e4e2bc415fc3fb894234))

## [0.4.58](https://github.com/rvben/husker/compare/v0.4.57...v0.4.58) - 2026-11-18

### Performance

- **kernel**: shorten ARM64 virtio PCI reset waits ([f1ad0f8](https://github.com/rvben/husker/commit/f1ad0f8d51ce8b71a216360ebfdd37cd20140954))

## [0.4.57](https://github.com/rvben/husker/compare/v0.4.56...v0.4.57) - 2026-11-18

### Fixed

- **vmm**: release Apple VZ guests in terminal error state ([1f49d7d](https://github.com/rvben/husker/commit/1f49d7d9acbe035760f52cc28573e47b10bf1f5e))
- **deps**: replace chrono with jiff ([f03212f](https://github.com/rvben/husker/commit/f03212fb2e421236a461e79dd5676b5e4ad0c268))
- **deps**: patch bundled SQLite and rustix advisories ([6ca7464](https://github.com/rvben/husker/commit/6ca746407b50b1dc34be9c000b3891c1c86c6669))
- **isolation**: bind guest sources and support ARM64 QEMU workers ([43d815d](https://github.com/rvben/husker/commit/43d815d9c5d90f8ff11c03baa850d951185e13e3))
- **deps**: refresh compatible nix and zip security fixes ([27b75f3](https://github.com/rvben/husker/commit/27b75f343220db9e69e68ecddee53bc728828361))
- support anonymous OCI pulls and verify lifecycle retries ([535744a](https://github.com/rvben/husker/commit/535744a3a63be79d2fc7beb62a64f79a0d6428f9))
- **factory**: encode canonical lifecycle payload archives ([79efef8](https://github.com/rvben/husker/commit/79efef8223734c4ff754b36adb18bbd30f05127d))

### Performance

- **vz**: detect direct-kernel guest readiness sooner ([ad65090](https://github.com/rvben/husker/commit/ad65090f69b53b14efe89e2571d10fd03245863a))

## [0.4.56](https://github.com/rvben/husker/compare/v0.4.55...v0.4.56) - 2026-10-29

### Added

- **factory**: assemble pinned native reaper bundles offline ([ee4a524](https://github.com/rvben/husker/commit/ee4a524667e496c2489ae96e2fec81a1be40b773))

### Fixed

- **core**: drop per-name lock entries once no caller holds them ([9d0549f](https://github.com/rvben/husker/commit/9d0549ffab60e22f8fbf3c06237f33c88e6ce767))
- **core**: refuse snapshots and image commits of an unreconciled fork source ([70dda51](https://github.com/rvben/husker/commit/70dda514bddab671d0259f85257972bee496bfc9))
- **core**: point stranded fork sources at an offline recovery runbook ([ce7baac](https://github.com/rvben/husker/commit/ce7baaced22a588ea9b617febcb30066fd3d1d95))
- **macos**: forward guest ports through VM-bound agent tunnels ([0c8b339](https://github.com/rvben/husker/commit/0c8b339371bfdf82bd0457383741d08bd24f4a4b))
- **factory**: recover supervised Firecracker allocations after restart ([b755676](https://github.com/rvben/husker/commit/b75567698b25db158aeaaa2bae3376b4889a055e))
- **build**: inject the factory job runner in update-rootfs ([bcfc17f](https://github.com/rvben/husker/commit/bcfc17f0ca5593d9d83c9128d264eb6ea0da7be0))
- **build**: sign the binary cargo installed instead of `which husker` ([26c1e6d](https://github.com/rvben/husker/commit/26c1e6d611bba8392e9e1a5a010273595244b325))

## [0.4.55](https://github.com/rvben/husker/compare/v0.4.54...v0.4.55) - 2026-10-29

### Added

- **jobs**: add durable factory jobs API ([aa972a0](https://github.com/rvben/husker/commit/aa972a00bf95927b89d9ff78759f1d446deb8a79))
- **factory**: checkpoint experimental offline execution ([0b136c9](https://github.com/rvben/husker/commit/0b136c927218b10c755c734bb3e74145f9eb49e0))
- **factory**: add frozen job contracts and bundle commands ([db275e1](https://github.com/rvben/husker/commit/db275e1373bfd1ea4a7985ce7e2d2ec99efb8336))
- **sessions**: add durable generation-scoped submissions ([160c4f7](https://github.com/rvben/husker/commit/160c4f7e7861b3083f791eeb1d33800c2235f96b))

### Fixed

- **vmm**: cap Firecracker and QEMU serial logs at 8 MiB ([8e6968e](https://github.com/rvben/husker/commit/8e6968e0469be58e803127d49f9f784b0098e899))
- **api**: show serial logs with invalid UTF-8 instead of failing ([1d6749f](https://github.com/rvben/husker/commit/1d6749feaf5fee3a81c25a816dab5af420682c4d))
- **ci**: install nextest for nightly mutation tests ([859e7aa](https://github.com/rvben/husker/commit/859e7aa94929a250dd1ec47d332516a1817457a1))
- **archives**: bound guest output transfers and expansion ([42c7664](https://github.com/rvben/husker/commit/42c76645a41413d8030ea2e034bd0552f8916001))
- **archives**: validate downloads and guest outputs with tar-codec ([61d1be3](https://github.com/rvben/husker/commit/61d1be3d60c3a3756d4424e9ca85d1142adb52c1))

## [0.4.54](https://github.com/rvben/husker/compare/v0.4.53...v0.4.54) - 2026-10-27

### Fixed

- **release**: sign the macOS archive binary after the wheel build ([fed9622](https://github.com/rvben/husker/commit/fed9622e51ab8100c89399235f83c8162240196a))

## [0.4.53](https://github.com/rvben/husker/compare/v0.4.52...v0.4.53) - 2026-10-27

### Breaking Changes

- **api**: `GET /v1/health` reports `vms` as `null` when the state store cannot be read; it used to report zero total and zero running, indistinguishable from an empty fleet ([b096365](https://github.com/rvben/husker/commit/b096365f6c143bb428d8805e3644c116944b7f2e)).
- **api**: the exec-stream and shell WebSocket routes answer an unknown VM with 404 `vm_not_found` before the upgrade instead of after it, and their in-band error frames carry a typed `kind`; the CLI passes that kind and its exit code through ([115514a](https://github.com/rvben/husker/commit/115514a34f3ae7ba93d43e2841090a65896a3678)).
- **api**: a guest agent that does not answer within the transport deadline is reported as 503 `agent_not_ready` instead of 504 `session_timeout` or `preview_connect_timeout`, the agent's session refusals carry typed kinds, and a tunnel to a closed guest port answers 502 `preview_unreachable` ([e7abffe](https://github.com/rvben/husker/commit/e7abffeb5f56184d5f1a7ab49205d7143a3e3dc4)).
- **api**: `GET /v1/vms` applies `limit` and `offset` and reports the fleet size in an `X-Total-Count` header; `husker list --limit` and `--offset` page accordingly instead of printing the whole fleet ([2f44245](https://github.com/rvben/husker/commit/2f442454b2d9d6ba889d369c10a12198e2001f28)).
- **api**: a VM create that names a kernel or rootfs the daemon cannot find, or relies on a daemon default that is not there, is answered 400 `invalid_argument` instead of 500 `storage_error` ([f1ca691](https://github.com/rvben/husker/commit/f1ca691765ea4a5ad7b822f95abe2f987ad4bc92)).
- **cli**: `husker exec --output json` reports `status: "error"` when the guest command exits nonzero; it used to report a tool success carrying the exit code ([f3c9bed](https://github.com/rvben/husker/commit/f3c9beda630d6d8afbdbd9a02e87ea0fe1be36ad)).
- **cli**: `husker config check` prints JSON when stdout is not a terminal (`--output text` keeps the prose) and no longer creates `data_dir` ([b6893f4](https://github.com/rvben/husker/commit/b6893f40f8c4a63eb04fc580a0d882e07bfacbae)).
- **cli**: a declined `[y/N]` confirmation exits 6 with kind `confirmation_declined`; it used to print "Aborted." and exit 0 ([436f4e7](https://github.com/rvben/husker/commit/436f4e77f40e7cc457f44298dd486446fb2a1fed)).
- **cli**: a request argument the daemon rejects with 400 is reported as `invalid_usage` with exit 2 instead of `error` with exit 1; a daemon kind the CLI does not list maps by status to `not_found`, `conflict` or `permission_denied` ([0e3d13b](https://github.com/rvben/husker/commit/0e3d13bb4dbf848d3b9409f36b0118ecfbb7a5a6)).
- **cli**: every timed-out operation (`wait`, `job`, `run --dns`, a preview handshake, a command the daemon ended at its run timeout) reports the `timeout` error kind instead of `error` ([e5eb6db](https://github.com/rvben/husker/commit/e5eb6db6880d4b668247b044fd73b90613b1ed65)).
- **cli**: `husker shell` always connects through the daemon's WebSocket route, never Firecracker's vsock socket directly, and refuses to start without a terminal with exit 2 `invalid_usage` before contacting the daemon ([02652ee](https://github.com/rvben/husker/commit/02652eee7876ea4e3146be8b8d0b891131cf78f4)).
- **cli**: commands that have no JSON document (`logs --follow`, `events --follow`, `preview`, `daemon`, `shell`, `setup storage`, `completions`, `guest-agent`) refuse `--output json` before contacting the daemon, with a hint at the supported form ([515e9e5](https://github.com/rvben/husker/commit/515e9e5b4fc5133aa18f12f3a94a9470689a4bb1)).
- **cli**: `husker schema` declares each command's `effects` explicitly (read-only, idempotent or non-idempotent) instead of deriving them from the command name; `exec`, `job`, `session start`, `prompt`, `dev new`, `port-forward add`, `snapshot restore`, `secret rotate` and `shell` are non-idempotent, and `session list`, `session get` and `events` are no longer marked mutating ([4ddd400](https://github.com/rvben/husker/commit/4ddd400d32e007ee4aea83f62b7899350b2fa96d)).
- **cli**: `--config`, `--api-url` and `--api-token` are global flags and parse after the subcommand, as `husker schema` already advertised ([0c47891](https://github.com/rvben/husker/commit/0c4789102ef239fe6291305cfb42b09338a01b87)).
- **sdk**: `exec(..., check=True)` raises `CommandFailed` instead of `HuskerError` with kind `exec_failed`, and `iter_file` raises `FileChanged` instead of `Conflict` with kind `file_changed` ([746c3f7](https://github.com/rvben/husker/commit/746c3f7a2ccc6d93629dd1160a6e740afcf31e64)).

### Added

- **cli**: expose --connect-timeout on cp and shell ([7075184](https://github.com/rvben/husker/commit/70751841ac19ffd3830f4ea4d710639ae9bb1cca))
- **macos**: run macOS guests on Apple Silicon ([0444cea](https://github.com/rvben/husker/commit/0444cea33ca649e899b9fcbea0a41495ab479b4d))

### Fixed

- **api**: document every exec status in the OpenAPI schema ([0b8f6af](https://github.com/rvben/husker/commit/0b8f6afd1a11480f6aa7b81ea6f836149719008f))
- **ci**: build before the chaos restart drill and require a free port ([9a3b563](https://github.com/rvben/husker/commit/9a3b563f39e688a042e9ba3e9b670f6d55e85b90))
- **guest**: pass the Alpine version to every image build and fail on HTTP errors ([7fe972f](https://github.com/rvben/husker/commit/7fe972ffdec57f6051472c760c1faac82b25880c))
- **guest**: build the k3s rootfs for the host architecture and fail on a failed package install ([4cabc3a](https://github.com/rvben/husker/commit/4cabc3a7d87cf877784bb40121a6f42c8d92e063))
- **scripts**: refuse to deploy over a unit whose KillMode is not mixed ([73426f0](https://github.com/rvben/husker/commit/73426f0f0162e92e2d6036f2081b02bd7a0761dc))
- **contrib**: raise the unit stop timeout above the sequential drain phases ([dd78e48](https://github.com/rvben/husker/commit/dd78e48990c2a6edaa5fed035da2bd6a6cfdcc6f))
- **core**: give a guest its own flush bound before the host stops it ([0db0f5d](https://github.com/rvben/husker/commit/0db0f5da6392d0ffd7455043020646cf6250a188))
- **agent**: restore a writable root when the guest power action fails ([baf183e](https://github.com/rvben/husker/commit/baf183e4b8f750635515d8b7082f14755edfd219))
- **scripts**: refuse to stop a unit that kills guests together with the daemon ([538ac2c](https://github.com/rvben/husker/commit/538ac2cfc3c6da481947b81dd7b62cfc970cd5a2))
- **net**: skip the bridge netfilter switch when br_netfilter is not loaded ([d4ce947](https://github.com/rvben/husker/commit/d4ce9472121f2c07574d597991626cc7cf84f760))
- **agent**: remount the guest root read-only before ending the kernel ([948135b](https://github.com/rvben/husker/commit/948135bfe7bf50bb8f77210327b56fe0c9004bca))
- **api**: give the guest PTY a default size when the client reports zero ([4817a13](https://github.com/rvben/husker/commit/4817a1350acc0d2d347162cca062a936fa1ba29f))
- **agent**: name the program when a shell or exec fails to start ([189bf48](https://github.com/rvben/husker/commit/189bf4889fecb66b32afeefcfb68977a10c9bc4a))
- **core**: skip the systemd-resolved mask on a rootfs without systemd ([b9c5e53](https://github.com/rvben/husker/commit/b9c5e53559dc8c87a1621fa1affe0823984e96df))
- **daemon**: remove runtime files of VMs without a record at startup ([d36ac22](https://github.com/rvben/husker/commit/d36ac221c6e4fe031615ec123a73e0c473232758))
- **storage**: find e2fsprogs in Homebrew's keg-only install on macOS ([10a9adc](https://github.com/rvben/husker/commit/10a9adca255ced7c58ae770159ac957f16fd4b22))
- **vmm**: wait for the guest to end before recording a stop on QEMU and Apple VZ ([c23cca4](https://github.com/rvben/husker/commit/c23cca4e0b3c65ff5709f78441446f724e2dfb4b))
- **contrib**: signal only the daemon on unit stop so guests drain cleanly ([c10a3ec](https://github.com/rvben/husker/commit/c10a3ec9b293f66fe10c366280a86381c4cab24c))
- **core**: ask the guest to flush and end itself before stopping or destroying it ([078980b](https://github.com/rvben/husker/commit/078980be8f6a069136859e024d493bd31503e85f))
- **vmm**: settle a guest that already ended itself without a grace period ([a82cbd3](https://github.com/rvben/husker/commit/a82cbd3e85d3913fb4502b1c645f0d56827074f2))
- **cli**: log diagnostics to stderr so JSON output stays one document ([8844928](https://github.com/rvben/husker/commit/884492800278e95aac2c655af6d80d2f34b5f6ec))
- **api**: fail a service response whose instance count cannot be read ([acdffec](https://github.com/rvben/husker/commit/acdffec2eeca37b1435fbf0b9c5f71ac52b06984))
- **cli**: exit quietly when stdout's reader goes away ([2cf487f](https://github.com/rvben/husker/commit/2cf487f0f56a30f234c5beb85dc098401823ad44))
- **core**: never reclaim a creation lease that names a committed VM ([f7dc22f](https://github.com/rvben/husker/commit/f7dc22f23319d62034ccaec72dd79ac8675d122d))
- **cli**: accept a catalog image name as a profile rootfs in config check ([d1b8f6b](https://github.com/rvben/husker/commit/d1b8f6be22c4eb8a6b348270f1803a48aee0b93f))
- **cli**: build both config check renderings from one report ([7e6f0f4](https://github.com/rvben/husker/commit/7e6f0f4498401873025a2f52ca71b2d731fa00ab))
- **cli**: choose lifecycle hints from the daemon's refusal, not its message ([4ae2d06](https://github.com/rvben/husker/commit/4ae2d061dd56d0751a135902a3827f50e9e8a9c8))
- **api**: end every streamed exec session with a close frame ([1374b04](https://github.com/rvben/husker/commit/1374b049700b21f42bdd6663e37bac69bc7d67fa))
- **oci**: bound image imports and stop echoing registry error bodies ([ce85656](https://github.com/rvben/husker/commit/ce856566c13037d3ebacb3a84b8a8d6da31431f3))
- **core**: accept an agent-reported guest IP only on a host link it does not own ([5e43f4d](https://github.com/rvben/husker/commit/5e43f4d5c1c54952e7f16570f00d89c00af8d2db))
- **api**: match exec denylist entries by program, not by exact string ([c44bfaf](https://github.com/rvben/husker/commit/c44bfaf665d67803648802d3be9e41e2529d36b4))
- **net**: scope port-forward DNAT to traffic entering from outside the bridge ([dd8fbf0](https://github.com/rvben/husker/commit/dd8fbf088e6a7d2045f36fd413a49312f9b665b3))
- **daemon**: log each failed service instance with its error ([f42f72e](https://github.com/rvben/husker/commit/f42f72eed567267e73c52a97985e47d146fbf204))
- **state**: refuse a database written by a newer husker ([6b541a5](https://github.com/rvben/husker/commit/6b541a575aaf83ecdef365aabc5c164e223bd090))
- **agent**: answer a request the guest cannot decode instead of closing ([388b16e](https://github.com/rvben/husker/commit/388b16e970f1c938cbaf5b88acc90f6a7ea33e43))
- **core**: limit stranded-fork rootfs recovery to backends that can fork ([7b8d70f](https://github.com/rvben/husker/commit/7b8d70fb010288ceb06e6a877ae26e338e4047f1))
- **agent**: keep a restarted session supervised when its predecessor finishes ([69788a0](https://github.com/rvben/husker/commit/69788a0d0eeed33c7a4f8bd2c8196cbf669cef8d))
- **core**: apply the resource name rules to macOS image names ([03d4e41](https://github.com/rvben/husker/commit/03d4e41e6c31e9086d765f5e5b32215d253d41f0))
- **cli**: accept the backend aliases the daemon accepts for --vmm ([b0ebe51](https://github.com/rvben/husker/commit/b0ebe5147b3f2977e0cf38d2a59e627caa37b812))
- **state**: switch a fresh database to WAL before the pool connects ([c4af71f](https://github.com/rvben/husker/commit/c4af71f8f017ad323614e405f265b898797477d4))
- **core**: refuse a --vmm request the running backend cannot honour ([347e709](https://github.com/rvben/husker/commit/347e7094e7b60863099576d3e63028e883e16512))
- **core**: refuse host mounts the macOS build cannot attach ([9b58d79](https://github.com/rvben/husker/commit/9b58d7974ee260941049f9e1c2e82ac2294fd498))
- **cli**: publish the conflict exit code for vm_not_running ([99d4686](https://github.com/rvben/husker/commit/99d468697184479f469e8b86989e802cdec77d5a))
- **api**: wait for the guest agent on every route that talks to it ([461e15b](https://github.com/rvben/husker/commit/461e15bba5ffa0d106b6afa3ea2885e58414f7a9))
- **cli**: make image pulls atomic, durable and bounded in time ([60aabc9](https://github.com/rvben/husker/commit/60aabc973e673c7b991947db7198432d13b34696))
- **core**: drain VMs concurrently with a per-VM stop timeout on shutdown ([b1aa0e9](https://github.com/rvben/husker/commit/b1aa0e96cb46ab70bcdd486dc95256de5f73d1f2))
- **vmm**: keep the instance map free while a Firecracker guest shuts down ([3529c14](https://github.com/rvben/husker/commit/3529c14c685bf03ec2f001707750b9c3389d963f))
- **cli**: carry the CLI's own hints in the envelope hint field and show them in text mode ([84741eb](https://github.com/rvben/husker/commit/84741ebd67a2bc79fe8d86f78fdac556912be126))
- **cli**: derive the timeout flag help from the defaults the daemon applies ([391fb38](https://github.com/rvben/husker/commit/391fb386460d9b99a3a7cbed144ede0be1592671))
- **api**: answer rejected requests with the error envelope ([1135e5b](https://github.com/rvben/husker/commit/1135e5b15f7fac311af0c657b24e2d6b38cd1a3d))
- **cli**: reject unknown names in list --fields ([36f8923](https://github.com/rvben/husker/commit/36f8923fb75012bcf2f265cc00f4487c56bac952))
- **api**: type boot_mode, userdata_status and image kind as enums in the OpenAPI contract ([c9282ed](https://github.com/rvben/husker/commit/c9282ed656605fb843f2e3f63a93f7c793714b60))
- **api**: document every logs query parameter in the OpenAPI contract ([8edab0e](https://github.com/rvben/husker/commit/8edab0efe243885c04ec2e1909916adc15494e80))
- **api**: refuse blank bearer tokens at daemon start ([517855c](https://github.com/rvben/husker/commit/517855cdb2fe1f78d7f00c315f582ec48e9ecf8c))
- **api**: stop oversized guest file reads at the policy limit ([fe9c9ae](https://github.com/rvben/husker/commit/fe9c9ae21aad714084cfdf4d9a892f9e9914bc0d))
- **core**: refuse append-mode writes to a guest that would truncate them ([e1d4703](https://github.com/rvben/husker/commit/e1d4703437462450f0c423b8bcd70846fa185fd6))
- **api**: apply the exec command policy to interactive shells ([8d85c1b](https://github.com/rvben/husker/commit/8d85c1ba476c2b49e300d73affe515425d507de1))
- **storage**: reject cloud images that reference other host files ([2a418c9](https://github.com/rvben/husker/commit/2a418c9f5652a4aac62fa8ce256107f92a6562b8))
- **core**: finish VM creation and fork even when the client disconnects ([39e172e](https://github.com/rvben/husker/commit/39e172e291577789ca15c4d09a35e36f11fdc060))
- **core**: keep the daemon starting when one VM's host resources cannot be restored ([69cee51](https://github.com/rvben/husker/commit/69cee51f2c6cc88ddc4b406846f3ea466148b490))
- **oci**: reject whiteouts that resolve outside the rootfs through a symlink ([cfd037f](https://github.com/rvben/husker/commit/cfd037f041c3ed1977d9ea6c4933282b235c0659))
- **config**: cascade HUSKER_DATA_DIR over a data_dir set in the config file ([70e51f2](https://github.com/rvben/husker/commit/70e51f2a93e47c16e13d04bdce80e33e70b077cf))
- **cli**: pull the rootfs to the configured path ([9d63402](https://github.com/rvben/husker/commit/9d6340278620fa8652cc80659e8a087f40e14dad))
- **deps**: upgrade tokio past the AsyncFd I/O-safety advisory ([efad7c8](https://github.com/rvben/husker/commit/efad7c89e5bde788c4ea1bb2d4bce4e7641cc0f3))
- **security**: upgrade vulnerable decoder and API dependencies ([037cfc8](https://github.com/rvben/husker/commit/037cfc84bc246a7d638e3b6c2de055b7cc7c36e6))

### Performance

- **vmm**: await the cgroup exit grace instead of blocking the worker ([a541edb](https://github.com/rvben/husker/commit/a541edb5b713274f043d0fa12204091bc6978a16))
- **state**: fsync the WAL at checkpoints instead of on every commit ([8e759ab](https://github.com/rvben/husker/commit/8e759ab5ba10f4feed4d308318a9f9897b546de5))

## [0.4.52](https://github.com/rvben/husker/compare/v0.4.51...v0.4.52) - 2026-10-05

### Fixed

- **storage**: replay a pending ext4 journal before editing or committing a rootfs ([5dab467](https://github.com/rvben/husker/commit/5dab467798731dd2a17ed6e972a62275307dc2f2))

## [0.4.51](https://github.com/rvben/husker/compare/v0.4.50...v0.4.51) - 2026-09-30

### Added

- Prepared development images, development-computer health checks, and detached Codex/Claude prompts.
- Durable guest command sessions with reconnectable, bounded output, cancellation, and authenticated private previews.
- A dependency-free Python SDK for VM lifecycle, sessions, readiness checks, and binary file transfers.
- Session and preview metrics, lifecycle regression tests, and an opt-in live development-computer proof.

### Fixed

- Install inherited egress restrictions before attaching forked VMs to external networking; reject corrupt policies and preserve corrupt destination state.
- Repair guest wall clocks after restore and require a bound VMGENID device before exposing warm forks.
- Preserve session ownership across client cancellation, recover interrupted session creation, and bound transport deadlines and preview buffers.

### Breaking Changes

- Warm forks require guest agent protocol v5 and a kernel with a bound VMGENID device. Upgrade or rebuild guest images before forking. Older-agent resume remains supported without clock repair.

### Validation Limits

- Live fork entropy, clock, and copy-on-write validation is hardware-gated; native macOS snapshots and surviving TCP connections across forks remain unsupported.

## [0.4.50](https://github.com/rvben/husker/compare/v0.4.49...v0.4.50) - 2026-09-28

### Added

- **images**: commit stopped VMs to catalog ([3a55ba7](https://github.com/rvben/husker/commit/3a55ba7a16d9318ec0c40cad16d54ce3ecfdab56))

## [0.4.49](https://github.com/rvben/husker/compare/v0.4.48...v0.4.49) - 2026-09-27

### Fixed

- **deps**: update rustls to 0.23.45 for RUSTSEC-2026-0285 ([019ff15](https://github.com/rvben/husker/commit/019ff15ea0777d2e2d80cc5d525c2c5e6c685f4a))
- **deps**: replace yanked chacha20 release ([9d1a196](https://github.com/rvben/husker/commit/9d1a196306f1485598318f20ef8219fe379c962f))
- **ci**: stop the nested Docker gate flaking on slow registry fetches ([19ef2cc](https://github.com/rvben/husker/commit/19ef2ccdeb2015b616a05db6a7d7335ed30962f0))
- **net**: match nftables' canonical rule rendering in bridge e2e assertions ([f8be031](https://github.com/rvben/husker/commit/f8be0311a426eb2c42f065a957c0c00b7e3828a3))
- **release**: isolate matrix build state ([03aa5b0](https://github.com/rvben/husker/commit/03aa5b053aa9d69eaea575173514cf9cae3c88eb))
- **release**: use package version in dry runs ([e4d0835](https://github.com/rvben/husker/commit/e4d0835a8d38e16f8f2c361244ce18564b65c7c3))
- **ci**: install pinned Rust components ([45b0f58](https://github.com/rvben/husker/commit/45b0f5857dedcc433f68a674e537b474984a33e9))

## [0.4.48](https://github.com/rvben/husker/compare/v0.4.47...v0.4.48) - 2026-08-24

### Fixed

- **network**: pin hostname egress inside guests ([51a42e7](https://github.com/rvben/husker/commit/51a42e71a0c8fba4e5a0f464a6b7078a0c2297e7))
- **network**: honor explicit egress under guest isolation ([2e133bb](https://github.com/rvben/husker/commit/2e133bb0712d0bd6cb072fafc1074a7c0bd1d913))

## [0.4.47](https://github.com/rvben/husker/compare/v0.4.46...v0.4.47) - 2026-08-23

### Added

- **network**: enforce per-VM egress allowlists ([d40e963](https://github.com/rvben/husker/commit/d40e96328f3de594d4cf8dc81f180ae7521c27f0))

### Fixed

- **network**: compile egress policy cross-platform ([5664869](https://github.com/rvben/husker/commit/566486915e1bb32a955d066db093a0eb2c0dcbc5))

## [0.4.46](https://github.com/rvben/husker/compare/v0.4.45...v0.4.46) - 2026-08-21

### Added

- **guest**: support nested container runtimes ([158cee3](https://github.com/rvben/husker/commit/158cee3cdaeb9fff9b6f1fdfa7edf3e538c4b501))

## [0.4.45](https://github.com/rvben/husker/compare/v0.4.44...v0.4.45) - 2026-08-20

### Added

- **lifecycle**: add durable VM expirations ([55a6a38](https://github.com/rvben/husker/commit/55a6a380e9dc21b9d6b8293e77eb9411e9b1032a))
- **job**: stream command output ([23fddd1](https://github.com/rvben/husker/commit/23fddd1e97ce9f31cb59dcc70f6fb40045e7da89))
- **cli**: add structured config check reports ([26cbe1b](https://github.com/rvben/husker/commit/26cbe1b0a78bb1a7a04ad1e71945cc1fe05a0dbc))
- **exec**: stream non-interactive command output ([102c55d](https://github.com/rvben/husker/commit/102c55d3b5649d1c9e00ae4d23c338ea67b747e5))

### Fixed

- **build**: compile command_available only where it is called ([6db5e0b](https://github.com/rvben/husker/commit/6db5e0b9e65c65cca86e6e2d4e84d171ca516c1f))
- **config**: treat a never-downloaded initrd as a warning ([93de0f6](https://github.com/rvben/husker/commit/93de0f682d2dcfd93c02bdb0a1ba979b92cd1fb7))
- stop a failed job from stranding its VM and volume ([b3a7d7e](https://github.com/rvben/husker/commit/b3a7d7eeef8eb04d8d0e6c7e6fa0f3dd3a055d6e))
- survive the daemon's own rate limit instead of failing the command ([ae2c9a6](https://github.com/rvben/husker/commit/ae2c9a67e687bcfef738a879b6e5ef43e3eba448))
- **cli**: keep ignored files out of a working-tree sync ([3879e86](https://github.com/rvben/husker/commit/3879e8682f3cc098649afbe6dd9f38813c462505))
- **core**: keep an image's merged /usr when injecting the guest runtime ([1098f18](https://github.com/rvben/husker/commit/1098f18ed3e6f5c026806ede552e8dec2b587ada))
- **ci**: embed agent from custom target dir ([3f09626](https://github.com/rvben/husker/commit/3f0962632c1bba36eb5bb032fa06e2b1973c9918))
- **build**: vendor Swagger UI assets ([7c70fe8](https://github.com/rvben/husker/commit/7c70fe85fde3547e5dbb52c29a9f729bec8de05a))
- **config**: skip Linux checks on macOS ([b0282e2](https://github.com/rvben/husker/commit/b0282e2ff7ccdc8c5a7aa5ebe7e0f384f0591701))
- **agent**: provide a default guest home ([b6606f6](https://github.com/rvben/husker/commit/b6606f6f89c976fed74b87f08f688a1bff446505))
- **release**: poll checksum before rollout ([e2fb390](https://github.com/rvben/husker/commit/e2fb390b769775929cbef7d43c79fd4f89fdac64))

### Performance

- **api**: shrink the error variant every handler returns ([79e5187](https://github.com/rvben/husker/commit/79e518726cc766ac35fd0f433b23719d463456d6))
- **ci**: avoid redundant E2E rebuild ([7f4499a](https://github.com/rvben/husker/commit/7f4499a57748d57e605c430f9748c28e958fe8bc))
- **deploy**: reuse stable source workspace ([f7379a3](https://github.com/rvben/husker/commit/f7379a3392d92885632601c8a97e7029358556df))
- **deploy**: bound optimized link time ([28050c6](https://github.com/rvben/husker/commit/28050c6e4d9281a65e7c7376991de72cd876f015))
- **deploy**: reuse guarded build cache ([efacbed](https://github.com/rvben/husker/commit/efacbed7dfc56b3078a675f6de7368f27fe7cf4a))

## [0.4.44](https://github.com/rvben/husker/compare/v0.4.43...v0.4.44) - 2026-08-15

### Added

- **deploy**: add transactional Linux rollout ([dd59b9d](https://github.com/rvben/husker/commit/dd59b9d4c670820c36358bf072ba6ded123f46da))
- **cli**: expose embedded agent capability ([1cc1b4c](https://github.com/rvben/husker/commit/1cc1b4c01114da41b28bc6c98626e3d123a7c56b))
- **cli**: adopt clispec v0.3 ([03435a0](https://github.com/rvben/husker/commit/03435a090d9851ba35b2c60b09c4dbb212097174))
- **cli**: enforce machine-readable output contract ([24b2c7f](https://github.com/rvben/husker/commit/24b2c7f2bdce60ddf32d265865026d8b6a4b3f59))

### Fixed

- **job**: chunk large workspace uploads ([0081444](https://github.com/rvben/husker/commit/0081444ae38114d097339964f872564b9800c5d3))
- **cli**: preserve enriched offline introspection ([83d8dd1](https://github.com/rvben/husker/commit/83d8dd1f3403ad8ea0b61af6682268fdfbe8a2d2))
- **userdata**: complete interruption recovery ([87e2d3f](https://github.com/rvben/husker/commit/87e2d3f2bedc0b30723e0cfa0143a90908365037))
- **userdata**: own execution lifecycle ([48edafb](https://github.com/rvben/husker/commit/48edafb418351f87fca3d1ca37faa4afe07e771b))
- **userdata**: enforce persisted execution statuses ([d977a51](https://github.com/rvben/husker/commit/d977a51da1a38fefec38cb5767970f5c570bc92a))
- **images**: enforce catalog image kinds ([14df808](https://github.com/rvben/husker/commit/14df808d482e8a80bba71f29549d3fd5522316d2))
- **boot**: enforce persisted boot kinds ([1b4395f](https://github.com/rvben/husker/commit/1b4395fe945065866497a0684ed1064445cc63ba))
- **network**: enforce persisted topology modes ([26407a7](https://github.com/rvben/husker/commit/26407a715fe8bd0a52be5c68ad10899f168fc2c3))
- **core**: enforce pool template ownership ([2eff529](https://github.com/rvben/husker/commit/2eff52989809a2b5150e06792c9eebbda004789a))
- **core**: make volume attachment atomic ([fe7b813](https://github.com/rvben/husker/commit/fe7b81361ca3a51639d119a9bcf4ec7c4a52c994))
- **core**: make host resource ownership durable ([07b8870](https://github.com/rvben/husker/commit/07b8870f5b6b816e6a0e4851e548b2ac5865a1ee))
- **core**: enforce VM generation invariants ([a0dc745](https://github.com/rvben/husker/commit/a0dc745a415a8ef051d3d988c27479ea9284bc10))
- **daemon**: reattach suspended VM networks ([18ac864](https://github.com/rvben/husker/commit/18ac864aae5787c2e0c1cca10c5130f51ead0eb5))
- **core**: persist VMM identity across suspend ([de46c02](https://github.com/rvben/husker/commit/de46c0238108757c0c79fbd083cc7a4573807670))
- **daemon**: reclaim VM networking on shutdown ([d5467ef](https://github.com/rvben/husker/commit/d5467ef4ad9503410d841af7befd0a990233cdb4))
- **vmm**: wait for Firecracker exit on stop ([3c2288a](https://github.com/rvben/husker/commit/3c2288a585b4367eebedc7941c45e5d9e153d2d2))
- **cli**: preserve auto text for streaming commands ([0577eb6](https://github.com/rvben/husker/commit/0577eb63efdf56e6359803ff46b7bc304dc812fa))
- **daemon**: supervise runtime shutdown ([cc37e53](https://github.com/rvben/husker/commit/cc37e53a78168cda8505a779619518ad92302764))

### Documentation

- Add a measured two-host homelab case study covering build offload, ephemeral CI, scheduled automation, boot performance, and network isolation ([bca48a8](https://github.com/rvben/husker/commit/bca48a8fa534203ce152f4ec3b2280324d819c14))

## [0.4.43](https://github.com/rvben/husker/compare/v0.4.42...v0.4.43) - 2026-08-13

### Added

- **cli**: adopt clispec v0.3 ([0861a21](https://github.com/rvben/husker/commit/0861a2120bf59f4fb6acaac66c3e5a776863c250))

### Fixed

- **images**: page through releases when resolving the images tag ([f1b39e7](https://github.com/rvben/husker/commit/f1b39e74e0295c707f7dcfa4ef4c1b454d4fc646))
- **images**: trigger image publication from the completed release workflow ([47bc944](https://github.com/rvben/husker/commit/47bc9449637f45aaa491382e6d7817697644e43d))
- **core**: compile without the Linux networking feature ([9e38cc0](https://github.com/rvben/husker/commit/9e38cc0673b31a44df747e40456df9efefae3885))

## [0.4.42](https://github.com/rvben/husker/compare/v0.4.41...v0.4.42) - 2026-08-05

### Fixed

- **images**: publish rootfs images on every release, not only monthly ([0e89ae7](https://github.com/rvben/husker/commit/0e89ae7ea801295e988982580aee5aadf57e57d4))
- **oci**: accept the oci:// scheme husker reports in an image's source_path ([667ae3b](https://github.com/rvben/husker/commit/667ae3b98a4e167ac45072ef2c551082fa5f2a42))
- **cli**: refuse host-local commands run against a remote context ([593c0ef](https://github.com/rvben/husker/commit/593c0efb196be36fe99b364db9f3e457ee6da91a))

## [0.4.41](https://github.com/rvben/husker/compare/v0.4.40...v0.4.41) - 2026-08-05

### Added

- **doctor**: report the sha256 and protocol of the embedded guest agent ([7ba562d](https://github.com/rvben/husker/commit/7ba562d45902b202edaeb99db8c4c3d8fc9397f5))
- **vm**: refresh the guest agent in each VM's rootfs clone at create ([9997e92](https://github.com/rvben/husker/commit/9997e922a01c07e9225d01eba7443645bdab7fc6))

### Fixed

- **proxy**: drain queued connections the reactor has not observed ([2ef3a54](https://github.com/rvben/husker/commit/2ef3a549ef69956d406add973d9716736f2fbff0))

## [0.4.40](https://github.com/rvben/husker/compare/v0.4.39...v0.4.40) - 2026-08-05

### Added

- **agent**: serve byte ranges from files/read ([d1dfed0](https://github.com/rvben/husker/commit/d1dfed0ebc0ff153e15678ce812e62637bf71da8))

### Fixed

- **cli**: keep an --out pattern containing a space as one pattern ([d4ec59e](https://github.com/rvben/husker/commit/d4ec59e9baae9e0a8e91816df3de6b8338e61eb8))
- **agent**: detect a file replaced mid-transfer by its modification time ([f715c68](https://github.com/rvben/husker/commit/f715c68ae46e7a09c262c32c8885cc2b5cf872f6))
- **agent**: refuse a positional read a guest cannot serve, and honour an offset without a length ([dec19ea](https://github.com/rvben/husker/commit/dec19eada4636d2a3eb599710c148e9216527da6))
- **cli**: retrieve --out artifacts larger than one read response ([a630263](https://github.com/rvben/husker/commit/a630263834e54df356285c35bcc93ada07f97b48))

## [0.4.39](https://github.com/rvben/husker/compare/v0.4.38...v0.4.39) - 2026-07-23

### Added

- **cp**: chunk large file copies past the write-size limit ([d5c566b](https://github.com/rvben/husker/commit/d5c566bfd89d552d6703498267f476b038555bdf))

### Fixed

- **agent**: flush file writes before responding so chunked appends land ([91908b0](https://github.com/rvben/husker/commit/91908b0bca6bd27cbc8617d0776e39b194df18a0))
- **api**: make the file-write size error actionable for cp callers ([af0db4a](https://github.com/rvben/husker/commit/af0db4adea8148b1e7cd47a8c91d4a7b38e1e120))
- **cli**: correct the port-forward --bind help for Linux ([6a5cd6b](https://github.com/rvben/husker/commit/6a5cd6b8bd83471642678012aa9ad793bf4f5d89))

## [0.4.38](https://github.com/rvben/husker/compare/v0.4.37...v0.4.38) - 2026-07-21

### Added

- **net**: add guest_isolation to deny NAT guests LAN and host access ([631c201](https://github.com/rvben/husker/commit/631c201462eba3e4b7af9789ed5aaf35c1338459))
- **net**: add --net none for a guest with no network at all ([08fefda](https://github.com/rvben/husker/commit/08fefda903a561dd41568196d7e60b26a0c1cecf))

## [0.4.37](https://github.com/rvben/husker/compare/v0.4.36...v0.4.37) - 2026-07-20

### Fixed

- **cli**: drop useless borrow in error print ([45a1fba](https://github.com/rvben/husker/commit/45a1fbaa0e87b78379e34a8e300fdf6b2acaef08))
- **agent**: drop stale mut on vsock listener ([1c8b09c](https://github.com/rvben/husker/commit/1c8b09c5a40e5695bb6321313d10de1d272aac59))
- **deps**: adapt to reqwest 0.13 and ruzstd 0.8 API changes ([46419f0](https://github.com/rvben/husker/commit/46419f08ef3f406ff3e0c18ed7501a16f4667c12))

### Performance

- **boot**: suppress legacy hardware probes on the guest kernel cmdline ([e8a9c71](https://github.com/rvben/husker/commit/e8a9c71a11556dea544e1f1c5b3ee84f74ab68b2))

## [0.4.36](https://github.com/rvben/husker/compare/v0.4.35...v0.4.36) - 2026-07-08

### Added

- **core**: apply `--disk-size` to plain-rootfs VMs (offline `resize2fs` after clone; previously cloud-image only) and give imported OCI images a 512 MiB growth-headroom floor so package installs no longer die on ENOSPC ([f27a7e3](https://github.com/rvben/husker/commit/f27a7e38863f1f836b44ce28d49ab4d426196268))

### Fixed

- **net**: resolve the guest NAT uplink from the IPv4 default route (`host_interface = "auto"`, the new default) instead of pinning a hardcoded interface name; daemon startup, `config check`, and `doctor` now warn when the uplink is missing, down, or not the default-route device ([777edd3](https://github.com/rvben/husker/commit/777edd3921b45bff26b053988b550a1442efe84a))
- **husker**: `--out` glob patterns now expand inside the guest against the files the command produced (previously passed to tar as quoted literals, silently matching nothing), and a retrieval that matches nothing is always reported ([cd39f14](https://github.com/rvben/husker/commit/cd39f147fd6fbad6924fd3af1a24007b7eb940ab))

## [0.4.35](https://github.com/rvben/husker/compare/v0.4.34...v0.4.35) - 2026-07-03

### Breaking Changes

- **api**: the REST error envelope's identifier field is renamed `code` -> `kind`, unifying it with the CLI error output and the clispec contract ([4e97136](https://github.com/rvben/husker/commit/4e97136caadaff189e70557565ce5ec275984b16))

### Added

- **state**: versioned schema migrations layered over the idempotent baseline schema ([c1709cf](https://github.com/rvben/husker/commit/c1709cfb8e04314f6b8ffe90a2ecd3a5dd0f3c80))

## [0.4.34](https://github.com/rvben/husker/compare/v0.4.33...v0.4.34) - 2026-07-03

### Added

- **core**: reclaim host resources from crashed VMs ([c3819fb](https://github.com/rvben/husker/commit/c3819fbd79a640a57b442c157c2aac40975aed7e))
- **agent-proto**: report and check guest agent protocol version ([4483b88](https://github.com/rvben/husker/commit/4483b88b40f306a594cb32ee72b074ce1047cb5c))

### Fixed

- **install**: give native Windows a clear WSL2 message ([c9e23b6](https://github.com/rvben/husker/commit/c9e23b654a58abd7415c902f8a8acfd86e18d154))

### Performance

- **core**: release the fork source lock after the disk phase ([6b0296a](https://github.com/rvben/husker/commit/6b0296af4fc833f2d8c71bb8f897462f3b2148ae))

## [0.4.33](https://github.com/rvben/husker/compare/v0.4.32...v0.4.33) - 2026-07-02

### Added

- **api**: add max-VMs admission control to bound host resource use ([82145eb](https://github.com/rvben/husker/commit/82145eb0fea8151de555bc78de183426cd037a26))
- **vmm**: instrument Firecracker/QEMU teardown with tracing ([51125de](https://github.com/rvben/husker/commit/51125de68ed4418f95f62a9999228f7166d28dca))
- **cli**: shell completions, all-or-nothing image pull, daemon_reachable flag ([a4cf7b6](https://github.com/rvben/husker/commit/a4cf7b64b9c59e6fa8927bb159d2eea28455a91c))
- **state**: add clear_vm_guest_ip to null a VM's persisted IP ([7ca858b](https://github.com/rvben/husker/commit/7ca858b1792d31cae141ddf776eee9c3a2abfe47))
- **husker**: reconcile leaked host resources on daemon startup ([11a8a8d](https://github.com/rvben/husker/commit/11a8a8d3607119218cae3b7f1a7e5e627b6a75a0))
- **cli**: accept --cpus and --vcpus interchangeably ([05006ec](https://github.com/rvben/husker/commit/05006ec4e9a78be24bb9ac1b9fb0c01b23d166dd))
- **api**: expose idle-policy metrics on /v1/metrics ([85820b9](https://github.com/rvben/husker/commit/85820b93f90801c998babaebacd2e7638f902fce))
- **cli**: add --idle/--idle-timeout/--suspend-ttl/--no-auto-resume flags and profile fields ([541495b](https://github.com/rvben/husker/commit/541495b07bf2aa721fcde930ea4249b440644576))
- **api**: plumb idle-policy fields through create request and VM response; gate non-firecracker ([c3fe90b](https://github.com/rvben/husker/commit/c3fe90b4f38960c878f55fc8591bc7b84e1af501))
- **core**: skip DNAT for suspended VMs at startup and re-install resume listeners ([c601fbe](https://github.com/rvben/husker/commit/c601fbe397a13b261970e68a81bac66b44367e66))
- **core**: add idle policy loop with in-lock re-check; wire spawn into daemon ([729a144](https://github.com/rvben/husker/commit/729a14406748af2cb87a8b10bc15100a79d4a04a))
- **core**: centralize sleep/wake network transition, suspended_at, and idle-timer reset ([e7ee177](https://github.com/rvben/husker/commit/e7ee17783ec7dcfc9bd3a228bc294acb48a4c1ff))
- **core**: auto-resume and pin active on agent_connect via session-guarded connection ([98fd753](https://github.com/rvben/husker/commit/98fd753a9c6c572505dc61ad132032b0823121da))
- **core**: generalize port_proxy to Linux with resume dialer and guarded relays ([2070fbf](https://github.com/rvben/husker/commit/2070fbf972bb4147c2ed635200ed37ff3fe2d728))
- **net**: add traffic counter to DNAT rules and a counter reader ([30569e9](https://github.com/rvben/husker/commit/30569e90acafa74069f32874ab1141bba2d7048c))
- **core**: add active-session refcount, RAII guard, and idle metrics ([051d6e1](https://github.com/rvben/husker/commit/051d6e15070f2aa7b55909fcd28c343caf9251d0))
- **cli**: add [idle_policy] config section and env overrides ([1fbfc21](https://github.com/rvben/husker/commit/1fbfc21882ce18fe76bf8401a0c0d306d409bf78))
- **core**: add pure evaluate_policy idle decision function ([112e5ea](https://github.com/rvben/husker/commit/112e5ea3905072a7f9716a11d9f8a0fcf527cfae))
- **state**: add idle-policy columns, setters, and fork-lineage query ([02ca610](https://github.com/rvben/husker/commit/02ca6102a4b9a791243d38f16827bb4369210ffc))

### Fixed

- **api**: make /v1/health probe the VMM backend and reflect it in status ([7bb64ef](https://github.com/rvben/husker/commit/7bb64efc0f4267240b02bf21e0eeaee12a727e9e))
- **core**: reclaim a crashed standalone VM's IP and port forwards ([ea50370](https://github.com/rvben/husker/commit/ea50370cfd2dc0b966350aeeab648cd1e3b8ba54))
- **husker**: verify the Firecracker download against a pinned checksum ([acfc52e](https://github.com/rvben/husker/commit/acfc52e40fe7ba99772d72f95bc6a5866a59c461))
- **core**: bound concurrent relay tasks in the macOS port-forward proxy ([8103181](https://github.com/rvben/husker/commit/8103181ae781ac953f8a332ef88fa4b7218f0018))
- **agent**: cap captured exec output instead of discarding it on overflow ([86d1373](https://github.com/rvben/husker/commit/86d1373845a33a93324bc25d53a9bb7639337649))
- **api**: deny-by-default auth, constant-time token compare, bounded shutdown ([8c30d1c](https://github.com/rvben/husker/commit/8c30d1c163824f7b564d7cc47f716f9a678e23c1))
- **husker**: harden daemon startup, remote-bind auth, and destructive-op gates ([02c368e](https://github.com/rvben/husker/commit/02c368e3fdc05b575dfe3a58a7a43ee9b5d97305))
- **core**: validate fork name and agent-reported guest IP ([6263d09](https://github.com/rvben/husker/commit/6263d0913126ba5cc8cb513579131e4a0f28672c))
- **core**: gate idle test helpers behind linux-net so make test-macos is dead-code-clean ([396814a](https://github.com/rvben/husker/commit/396814ac991c822d2755e5d4d4020e5469eb6792))
- **core**: log idle-loop action failures, drop dead getter, reject idle flags with --pool ([2d36e26](https://github.com/rvben/husker/commit/2d36e261e4059543427b78a795d5e98ed45a61e6))
- **husker**: gate idle-policy loop spawn behind linux-net feature ([ac56e8f](https://github.com/rvben/husker/commit/ac56e8ffe9916ee9faa0a27e2da66e8396832e0e))
- **core**: gate resume network transition to suspended arm; dedup connect-resume metric ([291a396](https://github.com/rvben/husker/commit/291a3965e6b6f8d8fda679f77650761e2d9a6eb0))

### Performance

- **state**: pool SQLite connections instead of one shared mutex ([33a8177](https://github.com/rvben/husker/commit/33a817782d9d72be6b7e6320059158ac8d9d9d85))
- **core**: refresh VMs concurrently in list_vms_refreshed ([0726af6](https://github.com/rvben/husker/commit/0726af645dc8758e88734b31ed421ab8668b9e34))
- **state**: index port_forwards.vm_id and vms.service_id ([04bd3a0](https://github.com/rvben/husker/commit/04bd3a058972dfed4d3bcd0d9f73b39b3a7c0a49))


## [0.4.32](https://github.com/rvben/husker/compare/v0.4.31...v0.4.32) - 2026-07-01

### Fixed

- **core**: `husker doctor`'s `cgroup limits` readiness check now reads the daemon cgroup's `cgroup.controllers` instead of `cgroup.subtree_control`. Once `resource_limits` is enabled, `init()` moves the daemon into a `supervisor` leaf whose `subtree_control` is empty, which made the check falsely report the memory/cpu controllers as not delegated even while limits were being enforced ([18d0e60](https://github.com/rvben/husker/commit/18d0e60))


## [0.4.31](https://github.com/rvben/husker/compare/v0.4.30...v0.4.31) - 2026-07-01

### Added

- **vmm**: opt-in per-VM cgroup v2 resource limits on Linux (Firecracker and QEMU). Set `resource_limits = true` (default off, `HUSKER_RESOURCE_LIMITS`) to cap each VM's memory at `mem_size_mib + memory_overhead_mib` (default 256 MiB margin) with `memory.swap.max=0` and `memory.oom.group=1`, so a runaway guest OOMs in its own cgroup instead of the host; enable `cpu_limit` to also cap CPU at the VM's vCPU count. The daemon builds a delegated cgroup topology at startup (requires `Delegate=yes` on the unit) and fails closed if limits are requested but unavailable; each VMM process is placed in its own `vm-<id>` cgroup and reaped on exit, destroy, or create-time failure. `husker doctor` reports a `cgroup limits` readiness check ([b27a4a7](https://github.com/rvben/husker/commit/b27a4a7))


## [0.4.30](https://github.com/rvben/husker/compare/v0.4.29...v0.4.30) - 2026-07-01

### Added

- **api**: add an optional bearer token for the metrics listener (`metrics_token` / `HUSKER_METRICS_TOKEN`); when set, `/v1/metrics` requires `Authorization: Bearer` - defense in depth alongside a host firewall, independent of `api_token`. Unset keeps it unauthenticated ([ee96382](https://github.com/rvben/husker/commit/ee96382))


## [0.4.29](https://github.com/rvben/husker/compare/v0.4.28...v0.4.29) - 2026-07-01

### Added

- **api**: add an optional unauthenticated metrics listener (`metrics_listen` / `HUSKER_METRICS_LISTEN`) that serves ONLY GET /v1/metrics on a separate bind, so Prometheus can scrape without the API token while the main API stays authenticated/loopback ([6b99f7f](https://github.com/rvben/husker/commit/6b99f7f))


## [0.4.28](https://github.com/rvben/husker/compare/v0.4.27...v0.4.28) - 2026-07-01

### Added

- **core**: surface each `husker doctor` check in GET /v1/metrics as a `husker_diagnostic_check_status{check="..."}` gauge (0=ok, 1=warn, 2=fail), served from a 60s TTL cache shared with /v1/diagnostics ([ed78900](https://github.com/rvben/husker/commit/ed78900))


## [0.4.27](https://github.com/rvben/husker/compare/v0.4.26...v0.4.27) - 2026-07-01

### Added

- **core**: enrich `husker doctor` / GET /v1/diagnostics with host preflight checks (embedded agent, default boot images, state-dir free space, vhost_vsock, guest NAT egress, macOS backend) ([fbaf5a4](https://github.com/rvben/husker/commit/fbaf5a4265d2b4bfbaf12de4d934869a720d4ad2))

### Fixed

- **api**: GET /v1/diagnostics now reports the storage-mount check (it previously ignored the storage_volume config flag) ([fbaf5a4](https://github.com/rvben/husker/commit/fbaf5a4265d2b4bfbaf12de4d934869a720d4ad2))


## [0.4.26](https://github.com/rvben/husker/compare/v0.4.25...v0.4.26) - 2026-07-01

### Fixed

- **husker**: insert setup-storage config keys before the first TOML table ([093e5b0](https://github.com/rvben/husker/commit/093e5b0fc42b5ede4600b1b5882656da3934b8e3))

## [0.4.25](https://github.com/rvben/husker/compare/v0.4.24...v0.4.25) - 2026-07-01

### Added

- **husker**: add setup storage command to generate the migration script ([d0ccb97](https://github.com/rvben/husker/commit/d0ccb97ef233f477fdb09510e69748c6d4a65fe7))
- **husker**: validate and build the setup-storage plan from host facts ([9f869f3](https://github.com/rvben/husker/commit/9f869f3c46ac0e44ca989163cbfcdb9827de11e2))
- **husker**: render the setup-storage migration script from a template ([f2b35f2](https://github.com/rvben/husker/commit/f2b35f2010876ffe5263e4598c4642595ca72ef1))
- **husker**: add storage-setup plan types and systemd/fstab renderers ([602cd4e](https://github.com/rvben/husker/commit/602cd4e35223e8f20b26af8b73ea06c1ba4b892a))
- **husker**: add doctor command for host diagnostics ([b49fb9c](https://github.com/rvben/husker/commit/b49fb9c206026ee1e0a812831bd1b8381c8aa4af))
- **api**: add GET /v1/diagnostics host health endpoint ([947a074](https://github.com/rvben/husker/commit/947a074ac5222eb1f7ff234e2bdd70f761cd33ef))
- **husker**: guard daemon startup with flock and storage mount sentinel ([d4ed055](https://github.com/rvben/husker/commit/d4ed055c15212a567bea1d30bbed6ef7ea4d1bf4))
- **husker**: add daemon flock and storage mount-guard helpers ([35c027c](https://github.com/rvben/husker/commit/35c027ce567a64320c8fc05ff798a387a7dc0848))
- **husker**: add state_dir and storage_volume config with env overrides ([0f8b69f](https://github.com/rvben/husker/commit/0f8b69fc91fe8bb389c8d16808dc2235bb696b36))
- **core**: add host diagnostics model and build_diagnostics ([26c37ae](https://github.com/rvben/husker/commit/26c37ae33eb42c6978d6b92775fbc7c8a5042727))
- **storage**: add state_dir to StorageConfig with db/runtime/lock paths ([b5efaf9](https://github.com/rvben/husker/commit/b5efaf9f35ea3cc57bbfc7ec0bd50eb9113f4be4))
- **storage**: add empirical reflink probe for diagnostics ([6305155](https://github.com/rvben/husker/commit/630515553a6e87198c43ed500287266a747795d1))

### Fixed

- **husker**: treat ssh-tunneled contexts as remote in doctor and setup storage ([c7d36ad](https://github.com/rvben/husker/commit/c7d36ad113cf1e196155b8cceccc234abd04691f))
- **husker**: reject sub-minimum loopback size at generate time; e2e uses 1G ([9e0573e](https://github.com/rvben/husker/commit/9e0573e689d2d4e3cfc96a225d9a8a5c2b7022cf))
- **husker**: restore the DB in setup-storage rollback and derive api_addr from api_url ([1837c59](https://github.com/rvben/husker/commit/1837c59ed00d636c55e5600d8cc3000a35b4805a))
- **husker**: make setup-storage fstab target overridable so the e2e never touches real /etc/fstab ([b522dba](https://github.com/rvben/husker/commit/b522dba82aea7bf14caaa270c84a2c1f572b0fea))
- **husker**: exit gracefully on setup-storage --out write errors ([72f2b25](https://github.com/rvben/husker/commit/72f2b252596a700adf08604e21850ca296a4e409))
- **husker**: make the setup-storage verify failure-safe and simplify flush ([bb19bba](https://github.com/rvben/husker/commit/bb19bba8cf171dfac7d81fb548607e0096f35ad5))
- **api**: document /v1/diagnostics in OpenAPI and surface diagnostics probe panics ([28bd200](https://github.com/rvben/husker/commit/28bd200167786061025475b4198716c17936e108))

## [0.4.24](https://github.com/rvben/husker/compare/v0.4.23...v0.4.24) - 2026-06-28

### Added

- **husker-vmm**: send graceful flush before destroy_vm ([d941604](https://github.com/rvben/husker/commit/d94160412afc3f8fab43d7ef17d376de991ea057))
- **husker-agent**: auto-mount /dev/vdb at /data in the supervisor ([f33fb45](https://github.com/rvben/husker/commit/f33fb45d02d07e22cdeff4d4984931b750000af9))
- **husker-agent**: handle Shutdown request with sync and volume unmount ([4c80118](https://github.com/rvben/husker/commit/4c801183da93d604b0af47a4951b8d67794b6d0d))
- **husker-agent-proto**: add Shutdown request and ShuttingDown response ([1095580](https://github.com/rvben/husker/commit/10955801762469ae88087219040882e489ed24fb))

### Fixed

- **husker-vmm**: bound the whole shutdown-ack read so a guest hung in sync cannot block destroy (codex review) ([4474611](https://github.com/rvben/husker/commit/4474611fc0510c8ab7350e3dbc5d12c8e434002a))
- **husker-vmm**: wait for the sync ack (bounded) so large volume flushes complete before kill (codex review) ([7b7c30b](https://github.com/rvben/husker/commit/7b7c30b5e74b75163fc5bba7d91e2fab719be88a))
- **husker-vmm**: bound the whole graceful-flush attempt so a wedged VM cannot delay destroy (codex review) ([dc944c5](https://github.com/rvben/husker/commit/dc944c5bc2bc4e25d17591a84b454fc1949b4209))

## [0.4.23](https://github.com/rvben/husker/compare/v0.4.22...v0.4.23) - 2026-06-28

### Added

- **husker**: expose daemon profiles via GET /v1/profiles and husker profile list ([42d20af](https://github.com/rvben/husker/commit/42d20afd82dc6655ac83c80f2a106a522713304c))
- **husker**: add configurable daemon-level default memory and vCPU count ([e629283](https://github.com/rvben/husker/commit/e62928372d36f4da05953e317eb75f24b5dfcd59))

### Fixed

- **profiles**: distinguish daemon offline from daemon with zero profiles ([56e94e7](https://github.com/rvben/husker/commit/56e94e70c06a24059fe314501f9d4079317401c5))
- **husker**: surface auth/server errors from profiles fetch; annotate profile list in schema ([85ff808](https://github.com/rvben/husker/commit/85ff8082b8b277844eaa5212bec2bc8f90e80384))
- **husker-core**: apply daemon default resources on all non-linux-net create paths ([21b2260](https://github.com/rvben/husker/commit/21b226000117797b79a2f71217832620e491bc32))
- **profiles**: track merged-winner origin to fix daemon vs local path resolution ([8d5407c](https://github.com/rvben/husker/commit/8d5407cb0e9e917210973cc1304b7a515903ef5b))
- **husker**: two P2 correctness fixes for daemon profiles and snapshot restore ([b420ebb](https://github.com/rvben/husker/commit/b420ebb413c31e0e8183ee9cb9e41a2eab0e422f))

## [0.4.22](https://github.com/rvben/husker/compare/v0.4.21...v0.4.22) - 2026-06-27

### Fixed

- **husker-core**: auto-select qemu when host bind-mounts are present ([5123a19](https://github.com/rvben/husker/commit/5123a194134f2a8eae230e54aab8212077e6cfef))
- **guest**: symlink cat in initramfs so the virtiofs share-mount runs ([eeee01c](https://github.com/rvben/husker/commit/eeee01c390f772f6cfc38a4e14c1beb9cc16b94b))

## [0.4.21](https://github.com/rvben/husker/compare/v0.4.20...v0.4.21) - 2026-06-27

### Added

- **husker-vmm**: auto-select qemu when host shares present and vmm unset ([9f578c4](https://github.com/rvben/husker/commit/9f578c4ca346b14dcb0bb94912d5f570edb7be8d))
- **husker-api**: mounts request field + host-path allowlist + cmdline injection ([77cf44c](https://github.com/rvben/husker/commit/77cf44c8a5ef06c877622b0f1e99c7bb2dc01e87))
- **husker-agent**: mount virtiofs host shares from cmdline ([4b35149](https://github.com/rvben/husker/commit/4b35149d8ee3f5553c9bfe1d18b7bc6103ad3df0))
- **husker-vmm**: virtiofsd + vhost-user-fs device per host share ([403f186](https://github.com/rvben/husker/commit/403f1869fdd463de908e74ba1ec97295969b1d44))
- **husker-vmm**: qemu shared memory-backend when host shares present ([464a2fe](https://github.com/rvben/husker/commit/464a2fe02a19af4c9b590f771d14ddd337cfdb91))
- **husker-vmm**: firecracker rejects --mount host shares ([e2c4ce3](https://github.com/rvben/husker/commit/e2c4ce3bb1fa456c89dd8a62db6567b35fb0f2ed))
- **husker**: --mount flag + profile mounts ([af7f8c0](https://github.com/rvben/husker/commit/af7f8c060a8d3043f9af34f466c8662107431e01))
- **husker-vmm**: add HostShare + VmConfig.host_shares ([af847e6](https://github.com/rvben/husker/commit/af847e6f2bece5518bb1cb4018647d13ea5cba6e))

### Fixed

- **guest**: build a PVH-enabled microVM kernel so QEMU can direct-boot it ([7888b3a](https://github.com/rvben/husker/commit/7888b3a9765edc793bc1b5e1c612c6d5313b6663))
- **husker-core**: set mounts on CreateVmRequest literals in tests ([6439605](https://github.com/rvben/husker/commit/6439605f865f29df68ab4004fd20e929d9af382a))
- **husker**: propagate allowed_mount_host_paths to Config and ApiPolicy ([27b0441](https://github.com/rvben/husker/commit/27b044162f6de769b037f6c6dcd905cd5b90af91))

## [0.4.20](https://github.com/rvben/husker/compare/v0.4.19...v0.4.20) - 2026-06-25

### Fixed

- **net**: seed the in-memory IP allocator from persisted VMs at startup. The allocator reset to empty on every daemon restart, so it could re-hand-out an IP still recorded for an existing VM (bridge IP conflict) and fail to release a pre-restart IP. It now reserves existing VMs' addresses on startup, like the CID allocator. Also surface nftables port-forward cleanup failures at `warn` instead of swallowing them. ([379bab6](https://github.com/rvben/husker/commit/379bab6e77be7da0d931cf4bcc4ae9500eadd854))
- **vmm**: remove the boot and serial log files when a restore/fork times out waiting for the Firecracker socket (previously two files leaked per failed restore), and bound the vsock CONNECT handshake with a 10s timeout so a stuck VMM cannot hang an exec/shell request indefinitely. ([983e0f4](https://github.com/rvben/husker/commit/983e0f4d70279e7d4708d0d73df8ff5d20e2d992))
- **agent**: kill the interactive shell process when the client disconnects mid-session (it was orphaned in the guest), and report a failed file-mode change instead of returning success - an executable userdata script could otherwise be silently written non-executable. ([c33c3c9](https://github.com/rvben/husker/commit/c33c3c9ee18f3e57e026d0319652604f5655e749))

## [0.4.19](https://github.com/rvben/husker/compare/v0.4.18...v0.4.19) - 2026-06-25

### Fixed

- **api**: require an API token for volume create/delete. `/v1/volumes` was missing from the protected-route allowlist, so a daemon started with `--api-token` still accepted unauthenticated `POST /v1/volumes` and `DELETE /v1/volumes/{name}` (the latter destroys a persistent volume). ([5024ed2](https://github.com/rvben/husker/commit/5024ed2d5219aba433fedd8e10c5d136c907018d))
- **state**: surface real database-migration errors instead of swallowing them. The idempotent `ADD COLUMN` migrations discarded every error to ignore the expected duplicate-column case, which also hid genuine I/O or corruption failures behind a later cryptic "no such column" on the first query. ([a5e0de0](https://github.com/rvben/husker/commit/a5e0de00761aa763d865d66f565c243d0f4c2269))
- **storage**: harden the volume/clone/qcow2 paths. `qcow2_virtual_size` no longer blocks the async executor, volume images are created with `O_EXCL` so concurrent builders cannot corrupt each other, and a failed clone removes only a partial destination (never a pre-existing file). ([bb6c0a2](https://github.com/rvben/husker/commit/bb6c0a22c721080543f838f9adaf1052af3048a9))

## [0.4.18](https://github.com/rvben/husker/compare/v0.4.17...v0.4.18) - 2026-06-24

### Added

- **core**: hot pools - pre-warmed, suspended template VMs that `husker pool checkout` (and `run`/`job --pool`) fork into fresh, isolated VMs in about a second instead of a 6-8s cold boot, inheriting the template's warm guest state. A single template forks concurrently many times via Firecracker `vsock_override`. New `pool create/list/get/checkout/delete` (CLI + REST). ([b8df6f4](https://github.com/rvben/husker/commit/b8df6f40cba8a53892ce92003b602a037e057998))
- **cli**: `run --pool` / `job --pool` draw a VM from a hot pool for a sub-second pool-backed run or sandboxed job. ([5674e5b](https://github.com/rvben/husker/commit/5674e5bde630f7d872d7d1b118750e36f1d54a89))

### Fixed

- **vmm,net**: clean up qemu per-VM artifacts on a failed create, and log bridge/TAP/port-forward cleanup failures instead of swallowing them. ([eec7320](https://github.com/rvben/husker/commit/eec7320c7763757efc9d944b34e11c6e439c4f25))
- **core**: log rotation reads exactly the bytes to keep, fixing a rare truncation to fewer bytes than requested. ([161d9e2](https://github.com/rvben/husker/commit/161d9e2f202add092f86b38af52b38c03f3ae906))

## [0.4.17](https://github.com/rvben/husker/compare/v0.4.16...v0.4.17) - 2026-06-23

### Fixed

- **core**: reap an orphaned firecracker too, via one id-checked VMM reaper. Both backends orphan identically on an uncleaned daemon exit, so the startup reaper and the interrupted-suspend recovery now SIGKILL a surviving firecracker (not just qemu), gated on the VM id in the live process cmdline ([7721be0](https://github.com/rvben/husker/commit/7721be0e9158caccb399c8b06ae9076f3f3d6f5b))
- **core**: reap a firecracker orphaned by an interrupted suspend before recovery, so a later resume/fork cannot boot a second VMM against the same rootfs, vsock, CID, and TAP ([6b1b9e2](https://github.com/rvben/husker/commit/6b1b9e2f903e29def3fc20314f6f84dd3e8d25b2))

## [0.4.16](https://github.com/rvben/husker/compare/v0.4.15...v0.4.16) - 2026-06-23

### Fixed

- **deps**: bump quinn-proto to 0.11.15 (RUSTSEC-2026-0185) ([b7f0221](https://github.com/rvben/husker/commit/b7f0221aba27a0974f375f7f0f359544be1b4e85))
- **cli**: kill the ssh:// tunnel on process::exit so piped invocations don't hang ([c76e38a](https://github.com/rvben/husker/commit/c76e38a20412866073c2663ea85921713a3979ee))
- **core,vmm**: harden suspend/fork crash-safety and fork error handling ([05678e7](https://github.com/rvben/husker/commit/05678e7105b30f8eb2ba9f724a3426ef85abe647))

## [0.4.15] - 2026-06-15

### Added

- **`--secret` injects a stored secret into a command's environment.**
  `husker exec/job --secret NAME` (or `--secret ENVVAR=secret-name` to rename)
  exposes a secret from husker's encrypted store as an environment variable. The
  client sends only the secret name; the daemon (which holds the key) resolves it
  to plaintext and adds it to the exec environment, so the value never appears in
  argv, the host process table, or shell history. A secret overrides a plain
  `-e`/`--env-file` value on a key clash, the exec env allowlist is enforced
  against the resolved keys, and a missing secret fails before the VM is touched.
  This completes the secrets subsystem, which was previously encrypt-at-rest only
  with no guest injection.

### Fixed

- **Stale baked kernel modules are named in boot diagnostics.** A rootfs whose
  baked `.ko` files disagree with the running kernel (a kernel refresh
  invalidated them) brings up no vsock, so the only prior symptom was a generic
  "agent not ready" timeout. When the serial-console tail shows the ABI-mismatch
  signature, the boot-failure hint now says to rebuild the rootfs against the
  current kernel.

## [0.4.14] - 2026-06-14

A round of OCI/job usability fixes found while dogfooding the OCI-boot work.

### Added

- **`run`/`job` accept a catalog image name or an OCI reference, not just a
  path.** `husker job python:3.12-alpine -- ...` auto-imports the image on first
  use (cached afterwards), and `husker run myimg` resolves a catalog image by
  name - no need to know the on-disk catalog path. A bare unknown name now gives
  a clear error instead of a missing-file one.
- **`husker job <oci-image>` with no command runs the image default.** Like
  `docker run <image>`, omitting the command after `--` now runs the image's
  Entrypoint + Cmd instead of being a parse error; any args you pass are
  appended. A plain (non-OCI) rootfs with no default returns a clear error.
- **`--env-file <path>` for `run`, `job`, and `exec`.** Read environment
  variables from a `KEY=VALUE` file (repeatable) instead of `-e` flags that land
  in the host process table and shell history. Blank lines and `#` comments are
  skipped, a leading `export ` is tolerated, and a line without `=` fails loudly;
  an explicit `-e` overrides a file entry on a key collision.
- **Per-VM `--dns <ip>` and `--add-host name:ip` for `run` and `job`.** Override
  a single VM's DNS and `/etc/hosts` without the daemon-wide `dns_servers` change
  that affected every VM (including service runners). `--dns` replaces the VM's
  `/etc/resolv.conf` nameservers; `--add-host` merges entries into `/etc/hosts`
  idempotently. The `name:ip` split is on the first colon, so IPv6 values work.

### Fixed

- **Long execs honor `--timeout` and no longer lose their output.** Previously
  `--timeout` only bounded the daemon-side call while the guest agent capped
  every command at 600s and discarded the partial output on timeout. The timeout
  now propagates to the agent, and on timeout the command's output so far is
  returned with exit code 124 (the conventional timeout code) plus a note.
- **Boot and agent-readiness failures point at the guest serial log.** A VM that
  boots but whose guest never brings up the agent (and a `job` that times out
  waiting for boot) now include the tail of the guest serial console plus a
  `husker logs --source serial <name>` hint, instead of a bare "agent not ready".

### Changed

- **`husker image delete` is gated on confirmation like `husker destroy`:** it
  prompts on a TTY and requires `--yes` when stdin is not a TTY (and now accepts
  `--yes`, which it previously rejected).

## [0.4.13] - 2026-06-14

### Added

- **Boot and run any OCI/Docker image, not just busybox/alpine.** Images imported
  with `husker image import-oci` of any base (debian-slim, distroless, ...) now
  boot into the guest agent as PID 1 and run with the image's own environment: a
  bare `python3` resolves, `$PWD` matches the image's `WorkingDir`, and the network
  comes up with no `iproute2`/busybox in the rootfs (the agent loads the needed
  kernel modules and configures networking via netlink directly). Previously only
  busybox-init images booted; a debian-slim image panicked at `switch_root`.

### Fixed

- **`husker fork` works again.** Fork rebinds the guest NIC to a fresh host TAP on
  snapshot restore via Firecracker's `network_overrides` field, added in Firecracker
  1.12.0, but husker pinned 1.10.1, so fork failed with an opaque 400 and had never
  worked against the installed binary. The pinned Firecracker is bumped to 1.16.0,
  and a preflight now fails with a clear "requires Firecracker >= 1.12.0" message on
  older binaries.
- **Imported OCI VMs keep their configured DNS.** The agent supervisor no longer
  overwrites a `/etc/resolv.conf` the daemon seeded from its configured `dns_servers`.

### Changed

- Pinned Firecracker bumped from 1.10.1 to 1.16.0 (required for `husker fork`; no
  husker-used API field changed between the two versions).

## [0.4.12] - 2026-06-14

### Fixed

- **`husker service create` without explicit kernel/rootfs works again.** 0.4.11
  made the client omit unspecified image paths so the daemon resolves its own
  defaults, but `create_service` still required explicit kernel/rootfs and
  rejected the request before the daemon-side defaulting ran. It now resolves the
  daemon defaults in the service path too, matching `run`/`job`.

## [0.4.11] - 2026-06-14

### Added

- **macOS userspace port forwarding.** `husker port-forward` now works on macOS
  through a userspace GuestDialer proxy (no host nftables), with a `--bind` flag
  and a cross-platform `bind_addr` in the port-forward API.

### Fixed

- **Remote `run`/`job` over `ssh://` no longer send client-local image paths.**
  The client resolved default kernel/initrd/rootfs paths from its own filesystem
  and sent those absolute paths to the daemon, so a macOS client driving a Linux
  daemon asked it to boot `.../kernels/Image-virt` and an `initramfs-virt.gz` that
  do not exist there. The client now omits any path the user did not specify, and
  the daemon resolves them from its own configured defaults
  (`HuskerCore::with_default_images`). This also unifies initrd resolution to
  honor the daemon's default. `version`/`list` were unaffected (no files needed).
- **Port-forward removal is scoped to the owning VM**, with tightened conflict
  detection.

## [0.4.10] - 2026-06-13

### Fixed

- **`ssh://` daemon transport now works.** The tunnel set `ControlPersist`, which
  makes ssh background its master connection and exit the foreground process as
  soon as the forward is up; the readiness check read that exit as a failure and
  always aborted with "exited before it was ready", so `ssh://` (and any context
  pointing at one) never connected. The tunnel is now a dedicated foreground
  `ssh -N -L` that lives for the connection's lifetime, with its stdio quieted so
  a login banner/MOTD cannot corrupt command output.

## [0.4.9] - 2026-06-13

### Added

- **OCI-native sandbox images.** `husker image import-oci <ref>` imports a
  Docker/OCI image as a bootable rootfs (now including zstd-compressed layers).
  Imported images boot the guest agent as PID 1 - a minimal init/supervisor that
  mounts the pseudo-filesystems and device nodes, configures networking from the
  kernel `ip=`, and supervises the agent as a restartable child (an agent crash
  restarts the child instead of killing the VM). So any Dockerfile-defined
  toolchain becomes a sandbox. Validated end to end on Firecracker, with a gated
  boot e2e (`make test-oci-boot-e2e-gated`).
- **`husker job --sync-cwd` clean-room sandbox.** Syncs the git-aware working
  tree (tracked plus untracked-not-ignored files, build dirs excluded) into a
  throwaway VM and runs there, leaving the host untouched. `--out <path>` copies
  named artifacts back; `--write-back` applies the command's changes to the
  synced files (build pollution never returns).
- **`ssh://` daemon transport + capability-aware errors.** `--api-url
  ssh://[user@]host` reaches a remote daemon over an SSH tunnel (reusing your ssh
  config/keys, connection-multiplexed), so a macOS host can drive a remote Linux
  Firecracker daemon. `/v1/health` advertises the backend and its capability
  matrix; `fork`/`suspend`/`image import-oci` fail fast with a route hint when
  the targeted backend cannot run them.
- **Named contexts.** `husker context add/use/list/remove/show` saves named
  daemon targets (`http://` or `ssh://`) and switches between them; `-c/--context`
  (and `HUSKER_CONTEXT`) selects one per command.
- **Firecracker suspend/resume.** `husker suspend <vm>` captures a VM's full
  state (guest RAM + vCPU + devices) to a per-VM slot
  (`<data_dir>/suspend/<id>/{memory,vmstate,manifest.json}`) and frees the
  process; `husker resume <vm>` restores it in place with the same identity,
  networking, IP, and CID. Exposed via `POST /v1/vms/{name}/suspend` and the
  new `VmmBackend::snapshot_vm`/`restore_vm` methods (Firecracker `/snapshot/
  create` and `/snapshot/load`; QEMU and Apple VZ report unsupported). Adds a
  `suspended` VM state that survives daemon restarts; the rootfs and host
  networking are preserved across suspend so resume needs no disk copy or
  re-IP.

### Fixed

- **pause/resume against real Firecracker.** Firecracker's runtime VM-state
  endpoint is `PATCH /vm`, not `PUT /vm`; the previous `PUT` was rejected with
  HTTP 400, which broke `husker pause`/`husker resume` (and the new suspend,
  which pauses first) on real Firecracker.

## [0.4.8] - 2026-06-12

### Added

- **Cloud-image VMs on macOS (Apple Silicon).** `husker run --cloud-image
  ubuntu.img` now works on the Apple VZ backend: EFI boot with a per-VM
  variable store, automatic qcow2-to-raw conversion via `qemu-img`, a
  cloud-init seed with the embedded aarch64 agent and SSH keys, DHCP via the
  VZ NAT NIC, and agent-reported guest IPs. `--volume`, services, and
  `--balloon` with cloud images are rejected on macOS for now; Intel Macs are
  unsupported.
- **Memory balloon on Apple VZ.** `--balloon` attaches a virtio balloon
  device on macOS and `husker balloon <vm> <mib>` resizes it, at parity with
  the Firecracker and QEMU backends. Platform caveat: explicit targets
  reclaim memory, but memory freed inside the guest is not automatically
  returned to the host.
- **Modules-free microVM kernel.** Default images now ship a from-source
  Linux 6.12 kernel with every required driver built in (no loadable
  modules), built by `guest/build-microvm-kernel.sh`. Kernel/initramfs
  version pairing can no longer break, guests boot with or without an
  initramfs (`root=/dev/vda` is added automatically when no initrd is used),
  and agent-ready boot time on Firecracker drops about 3.5x (19.7s to 5.6s
  measured). The 128 MiB default VM memory is sufficient on all boot paths.
- **Guest agent memory self-limit.** The agent confines itself to a cgroup
  v2 leaf with a 128 MiB `memory.high` throttle at startup; exec, job, and
  userdata workloads are moved out of the leaf so they never inherit the
  limit.

### Fixed

- **Apple VZ disk attachments no longer corrupt sparse raw images on APFS.**
  All VZ disk images attach with explicit cached + fsync modes; the default
  modes returned zeros for evicted page re-reads, causing random guest
  failures 30-150s after boot.
- **`make update-rootfs` no longer fails silently.** The debugfs injection
  runs as a single session and verifies the injected files by reading them
  back and comparing against the sources.
- **Gated e2e suite runs on standard hosts.** `HUSKER_RUN_IGNORED_E2E=1`
  tests resolve fixtures via the production default-image paths (arch and
  data-dir aware, env-overridable), create and clean up their own VMs with
  self-healing pre-delete, and now exercise both Firecracker and Apple VZ.
- **The initramfs device wait is a real timeout.** The `/dev/vda` poll
  sleeps between iterations (5s budget) instead of busy-spinning, and a
  boot-critical module that is present but fails to load produces an
  explicit kernel/module mismatch warning.

## [0.4.7] - 2026-06-11

### Added

- **CLI Spec v0.2 compliance (24/24).** New `schema` subcommand emitting the
  clispec v0.2 contract (global args, typed command args, output fields,
  error kinds with exit codes, mutation markers), a three-valued
  `--output/-o` flag (auto/text/json) with auto-JSON when piped, structured
  error envelopes as the last line of stderr, `--yes` confirmation gates for
  destructive commands without a TTY, and `--limit/--offset/--fields` with
  item-envelope pagination on list commands.

## [0.4.6] - 2026-06-11

### Added

- **`husker volume get <name>`.** Volume details (name, size, backing file,
  creation time) as text or JSON, mirroring `secret get`. The CLI schema
  annotates it read-only with `status`/`action`/`volume` output fields.

### Fixed

- **Cloud-image and QEMU runs no longer require Firecracker on the client.**
  `husker run --cloud-image ...` (or `--vmm qemu`) failed client-side when the
  Firecracker binary was missing, even though the request is served by QEMU.
  The preflight now only runs for Firecracker-bound requests.
- **Volume-backed services are limited to one instance.** Creating or scaling
  a service with `--volume` and more than one instance is now rejected with a
  clear error. Volumes are exclusive-attach, so previously only the first
  replica could start while the reconciler retried the rest forever.

## [0.4.5] - 2026-06-10

### Added

- **Bridged LAN networking for cloud-image VMs (Linux).** With a host bridge
  configured (`lan_bridge` / `HUSKER_LAN_BRIDGE`), `husker run --cloud-image
  ... --net bridged` puts the VM's NIC directly on that bridge: the guest gets
  its address via the LAN's DHCP (cloud-init), making it a first-class LAN
  citizen. Bridged VMs reject port forwards (they are on the LAN already);
  microVMs stay NAT-only for now. `husker info` reports the network mode, and
  `config check` verifies the configured bridge exists.

### Fixed

- **Guest-initiated shutdown is now detected on macOS.** The Apple VZ backend
  queries the live virtual-machine state, so a guest that powers itself off
  shows `stopped` in `husker list`/`info` and `wait` fails fast, matching the
  Linux backends.

## [0.4.4] - 2026-06-10

### Added

- **Persistent volumes.** `husker volume create data --size 10G` makes a named,
  host-side ext4 disk; `--volume data` on `run`/`job`/`service create` attaches
  it as the VM's second disk (`/dev/vdb` in both boot modes). Volumes survive
  VM destruction, exactly one VM may hold a volume at a time, deletion is
  refused while attached (409), and the service reconciler reattaches the
  volume to replacement instances - stateful services on ephemeral VMs.
- Cloud-image VMs auto-mount an attached volume at `/data` via cloud-init
  (`nofail`); microVM guests mount `/dev/vdb` themselves.
- `husker volume list/delete`, volume display in `info`/`service get`, a
  `volume` profile key, and an `mkfs.ext4` check in `config check`.

## [0.4.3] - 2026-06-10

### Added

- **Cloud-image services.** `husker service create --cloud-image <name|path>`
  runs a self-healing pool of stock cloud-image VMs (with `--disk-size`), no
  custom rootfs needed. A guest that powers itself off is replaced by the
  reconciler; note that under QEMU a guest `reboot` reboots in place, so
  ephemeral-style instances should `poweroff`.
- **Opt-in memory balloon.** `--balloon` on `run`/`job`/`service create`
  attaches a virtio balloon; `husker balloon <vm> <mib>` resizes it at runtime
  (`amount` = MiB reclaimed from the guest, deflate with 0). Supported on
  Firecracker and QEMU; VMs created without the flag get a clear error. The
  microVM initramfs now ships `virtio_balloon` (included in the next images
  release; existing downloaded images need a refresh for ballooning microVMs).
- The service API/CLI surface (`service get`, responses) reports cloud image,
  disk size, and balloon settings; profiles gain a `balloon` key.

## [0.4.2] - 2026-06-10

### Added

- **`husker job` - one-shot VM jobs.** Boot a VM, run a single command, print
  its output, destroy the VM, and exit with the guest command's exit code:
  `husker job --cloud-image ubuntu-2404 -- sh -c 'make test'`. Progress lines
  go to stderr so stdout carries exactly the command's output; `--keep`
  preserves the VM for debugging, Ctrl-C cleans up, and `--output json` emits
  a single structured result.
- **Named VM profiles.** `[profiles.<name>]` sections in the config file
  (cloud_image/rootfs/kernel/initrd/cpus/memory/disk_size/ssh_keys/vmm/env)
  applied with `--profile <name>` on `run` and `job`; explicit flags always
  win. `husker config check` validates each profile.
- **Per-request exec timeouts.** `husker exec --timeout <secs>` (and the job
  default of 3600s) raise the command execution bound beyond the daemon's 30s
  default, clamped by the new `exec_timeout_max_secs` config option (default
  3600, env `HUSKER_EXEC_TIMEOUT_MAX_SECS`).
- **More `/v1/metrics` gauges:** `husker_build_info{version}`,
  `husker_vms_stopped`, `husker_vms_failed`, and per-service
  `husker_service_desired_instances` / `husker_service_current_instances`.

## [0.4.1] - 2026-06-10

### Fixed

- **Guest-initiated shutdown is now detected at runtime.** A guest that powers
  itself off or reboots (an ephemeral CI runner finishing its job, or `poweroff`
  inside a cloud VM) used to leave a defunct VM process and a stale `running`
  state forever; the service reconciler never replaced such instances, so a
  runner pool deadlocked after its first job. The reconciler now verifies each
  instance against the live process (reaping exited children) before deciding,
  and `husker list` / `info` / `wait` report `stopped` instead of lying -
  `wait` on a dead VM fails fast with a clear error rather than polling to its
  timeout. Linux backends (Firecracker/QEMU) only; Apple VZ does not yet detect
  self-terminated guests.

## [0.4.0] - 2026-06-10

### Added

- **Cloud-image boot (UEFI/OVMF).** `husker run --cloud-image <name|path>` boots a
  stock cloud image (e.g. Ubuntu 24.04 qcow2) as a full UEFI VM on the QEMU/KVM
  backend: copy-on-write qcow2 clone, optional `--disk-size 10G` grow (cloud-init
  expands the filesystem on first boot), per-VM OVMF variable store, and the
  image's own bootloader - no custom kernel or rootfs build required.
- **Self-contained cloud-init seed with the husker agent inside.** husker generates
  the NoCloud seed itself (new `husker-cloudinit` crate, no genisoimage/cloud-localds
  dependency) and injects the guest agent plus a static network config, so the whole
  existing control plane - `exec`, `cp`, `shell`, `wait`, `--userdata`, `logs`,
  services - works on cloud VMs unchanged over vsock. The agent is embedded in the
  daemon binary at build time (`make build-with-agent`; release Linux binaries ship
  with it).
- **SSH key injection.** Repeatable `husker run --ssh-key <path.pub>` authorizes
  keys for the image's default user via cloud-init (cloud-image VMs only).
- **Cloud images in the image catalog.** `husker image import <name> --source x.img
  --kind cloud-image` registers a qcow2 image (validated by magic bytes), and
  `--cloud-image <name>` resolves it by name; a direct path still works. Image
  listings and the API now report the image kind.
- **Boot-mode-aware readiness timeouts.** UEFI/cloud VMs boot slower than microVMs,
  so `husker wait`, the exec agent-connect default, and userdata execution now
  default to 180s for them (microVM defaults unchanged).
- **OVMF and disk-size configuration.** New `ovmf_code` / `ovmf_vars` /
  `default_disk_size` config options (env: `HUSKER_OVMF_CODE`, `HUSKER_OVMF_VARS`,
  `HUSKER_DEFAULT_DISK_SIZE`); `husker config check` verifies the OVMF firmware and
  `qemu-img` when relevant.
- `husker info` shows the VM's boot mode, kernel, and source image/rootfs; the
  VM API response carries `boot_mode`, `kernel_path`, and `rootfs_path`.

### Changed

- `kernel_path` / `rootfs_path` in the create-VM API are now optional (required
  only for direct-kernel boot). Cloud VMs persist the resolved source image path
  as provenance instead of fake kernel/rootfs values.

### Fixed

- SSH keys containing control characters are rejected when the seed is built
  (cloud-init YAML injection guard), and invalid keys submitted through the API
  return 400 instead of 500.

## [0.3.2] - 2026-06-09

### Added

- **Configurable CID base** (`cid_base` config / `HUSKER_CID_BASE` env, default 3).
  Two husker daemons on one host can now be given distinct bases so they hand out
  disjoint vsock CIDs and TAP device names, completing multi-daemon coexistence
  alongside the per-bridge nftables tables from 0.3.1.

### Fixed

- **Reap orphaned QEMU processes on daemon startup.** When a daemon exits without
  cleanup (SIGKILL/OOM), the VM processes it left behind are now killed on the
  next start - matched by the persisted pid plus a live `qemu-system` check, so a
  recycled PID is never touched - instead of lingering and holding their vsock CID.

### Changed

- Agent readiness in the QEMU end-to-end test is verified with a real ping/pong
  round trip; `LinuxVsockStream` forwards vectored writes to the inner stream.

## [0.3.1] - 2026-06-09

### Added

- **QEMU/KVM backend (Linux).** A second `VmmBackend` runs full VMs via
  `qemu-system` (q35, virtio-over-PCI, vhost-vsock) alongside Firecracker. Raw
  ext4 rootfs (`format=raw,if=virtio`); the guest kernel must support
  `CONFIG_VIRTIO_PCI`. `husker config check` verifies `qemu_bin`, `/dev/kvm`, and
  `/dev/vhost-vsock` when QEMU is selected.
- **Per-VM backend selection.** One daemon can run Firecracker microVMs and QEMU
  full VMs side by side. `husker run --vmm <firecracker|qemu>` chooses the backend
  per VM (default: the daemon's configured `vmm` / `HUSKER_VMM`); the chosen
  backend is recorded and reported by `husker list` and `husker info`.
- **`husker wait <name>`** blocks until a VM's guest agent is ready, backed by a
  fast `GET /v1/vms/{name}/ready` probe. Agent readiness is verified with a real
  ping/pong round trip and a bounded timeout, so `exec`/`shell` immediately after
  boot no longer race the agent bind.
- **`husker logs --source <serial|boot|userdata>`** selects the log stream
  (default `serial`; `--userdata` retained as an alias).

### Changed

- **nftables tables are namespaced per bridge** (`husker_<bridge>`), so two husker
  daemons on one host no longer clobber each other's NAT.
- On a failed VM boot, the error now includes the tail of the guest serial log and
  the backend boot log (e.g. a kernel panic such as `Cannot open root device`),
  instead of only a generic startup-timeout message. The backend process log is
  standardized as `{id}.boot.log`.

## [0.3.0] - 2026-06-09

### Added

- **Service reconciler.** `husker service` is now a real managed-workload
  primitive. A service carries a VM template, and the daemon keeps
  `desired_instances` VMs running, automatically replacing instances that stop or
  fail. Instances are ordinary VMs named `<service>-<N>` and work with
  `husker list`/`exec`/`logs`/`cp`.
  - `husker service create` takes a full instance template: `--image`/`--rootfs`,
    `--kernel`, `--initrd`, `--vcpus`, `--memory`, `--userdata`, `--env`
    (plus `--instances`, `--host-group`).
  - `husker service scale` (including scale-to-zero to pause a workload) and
    `husker service delete` now create and destroy the underlying VMs.
  - `husker service get` lists each instance's name, ordinal, and state;
    `husker service list` shows running/desired counts.
  - A periodic self-healing reconciler runs in the daemon, configurable via the new
    `[service]` config (`reconcile_interval_secs`, `enabled`) and the
    `HUSKER_SERVICE_RECONCILE_INTERVAL` / `HUSKER_SERVICE_RECONCILE_ENABLED`
    environment variables.
- **Machine-readable CLI contract.** `husker schema` emits the full
  command/argument/output-field/exit-code contract for agent introspection, with
  structured exit codes (1 general, 2 not-found, 3 conflict, 4 denied,
  5 daemon-unreachable; `exec`/`shell` pass through the guest exit code) and a
  stable `code` field in `--output json` errors.
- `husker exec` gains `--env KEY=VALUE` and `--connect-timeout`; `husker run`
  accepts a bare image name; userdata output is captured and viewable with
  `husker logs <vm> --userdata`.
- The guest configures `eth0` from the kernel `ip=` cmdline at boot, and the guest
  agent now reports a clear message when a vsock bind fails due to missing kernel
  modules.
- `husker` warns once when a rootfs clone falls back to a full copy because the
  filesystem lacks reflink/copy-on-write support.

### Fixed

- Serial-log error codes are preserved; the newly structured userdata error codes
  no longer overwrite them.

## [0.2.1] - 2026-06-08

### Fixed

- Destroying a VM that produced no serial output no longer logs a spurious
  "failed to remove serial log" warning during cleanup.

### Internal

- Stabilized the `run_userdata` integration tests under parallel (nextest)
  execution by serializing them across processes, so they no longer
  intermittently clobber a shared host path.

## [0.2.0] - 2026-06-05

### Changed (BREAKING)

- Renamed the project from `shuck` to `husker` (the old name collided with an
  existing shell linter). The binary, crates, Python package, env vars, and
  data directories all change. There is no automatic migration.

  One-time migration for existing installs:

      mv ~/.local/share/shuck ~/.local/share/husker
      mv ~/.config/shuck      ~/.config/husker
      sudo mv /var/lib/shuck  /var/lib/husker      # if used
      sudo mv /etc/shuck      /etc/husker          # if used
      # Linux host networking: drop stale kernel state
      sudo nft delete table ip shuck   # recreated on next run
      sudo ip link del shuck0          # old default bridge, if present
      # systemd: replace contrib/shuck.service with contrib/husker.service

  All `SHUCK_*` environment variables are now `HUSKER_*`.

## [0.1.4] - 2026-04-21

### Added

- `SHUCK_API_URL` environment variable for pointing CLI commands at a
  remote daemon without `--api-url` on every call.
- `shuck run` now logs which kernel, rootfs, and initrd were selected
  before it POSTs to the daemon, making first-run debugging easier.

### Fixed

- `SHUCK_DATA_DIR` now cascades to `default_kernel`, `default_rootfs`,
  and `default_initrd` unless those are set explicitly, so relocating
  the data dir no longer requires overriding four separate variables.
- Linux data dir falls back to the XDG data home (`~/.local/share/shuck`)
  when `/var/lib/shuck` is not writable, so `pip install --user`-style
  flows work without `sudo`.
- Daemon now resolves `firecracker_bin` from `{data_dir}/bin/` when it
  is neither absolute nor on `PATH`, so the auto-installed binary is
  picked up on first run.
- Daemon-connect errors now include the URL and a hint to start the
  daemon, instead of a bare hyper error.
- Exec requests issued right after `shuck run` retry against the guest
  agent with exponential backoff, eliminating the first-boot 503 race.
- Alpine rootfs no longer floods the serial log with `hvc0` open
  errors on Firecracker guests — the getty line now guards on
  `[ -c /dev/hvc0 ]`. Apple VZ guests still get their serial console.

## [0.1.3] - 2026-04-21

### Added

- POSIX installer script: `curl -sSfL https://raw.githubusercontent.com/rvben/shuck/main/install.sh | sh`. Verifies SHA-256, respects `SHUCK_VERSION` and `SHUCK_PREFIX`.
- Homebrew tap publishing: releases now push `rvben/homebrew-tap/Formula/shuck.rb` so `brew install rvben/tap/shuck` works.
- `shuck run` prompts on a TTY to download Firecracker when it's missing from `PATH`; non-interactive callers (CI, scripts) keep using `SHUCK_AUTO_INSTALL_FIRECRACKER=1`.
- `SECURITY.md`, `CONTRIBUTING.md`, issue and pull-request templates; README gains alternatives, security, and troubleshooting sections.

### Fixed

- Compile with `--no-default-features` on Linux: the daemon start path no longer reaches for the macOS-gated `shuck_vmm::apple_vz` module, so `make test-contracts` builds cleanly on Linux.
- Rust 1.95 compatibility: `openpty` winsize pointer uses `addr_of_mut!` to satisfy the `unnecessary_mut_passed` clippy lint without breaking BSD/macOS signatures.
- Graceful-shutdown CI drill: pre-builds the daemon outside the health-check window and pins `RUST_LOG` so the `shuck_api` shutdown log is captured.

## [0.1.2] - 2026-04-21

### Fixed

- `shuck images pull` now resolves the latest `images-YYYY-MM-DD` release via the GitHub API instead of `releases/latest/download`, which GitHub redirects to the highest semver tag and therefore skipped over the image releases once v0.1.1 shipped. Pinning `images_base_url` at a `.../releases/download/<tag>` URL still short-circuits the resolver.

## [0.1.1] - 2026-04-21

### Fixed

- `shuck images pull` (plural) now resolves — the `image` subcommand carries visible aliases `images` and `img`, matching the README and the wording used in `shuck run`'s missing-default-image error hints.

## [0.1.0] - 2026-04-20

First release where `pip install shuck && shuck run` works without bring-your-own kernel or rootfs.

### Added

- `shuck images pull` subcommand that fetches the latest signed kernel, initramfs, and rootfs from the `images-YYYY-MM-DD` GitHub Releases and verifies SHA-256 digests.
- `shuck run` now falls back to the pulled default rootfs, kernel, and initramfs when `--rootfs` is omitted, with actionable hints if they are missing.
- Firecracker auto-install on Linux when `firecracker` isn't on `PATH` — downloads the pinned release tarball into the data dir on first use.
- Arch-aware guest agent + rootfs build pipeline: `make build-agent-aarch64`, arch-suffixed initramfs, and a reproducible Alpine rootfs with `shuck-agent` baked in.
- `build-images.yml` workflow that builds and publishes the default image set monthly (or on manual dispatch).
- `default_rootfs`, `default_initrd`, and `images_base_url` Config fields with env-var overrides.
- API policy controls for exec/file operations (allowlists, denylists, timeouts, payload limits).
- Sensitive endpoint rate limiting and Prometheus-style metrics endpoint.
- Request correlation IDs (`x-request-id`) in API middleware/logs.
- Startup reconciliation for persisted Linux port forwards.
- Shared Firecracker vsock CONNECT handshake helper.
- CLI `--output json` mode for command responses.
- OpenAPI contract tests and perf baseline test.
- Core failure-injection lifecycle tests.
- CI lanes for contracts, coverage, perf baseline, graceful shutdown drill, and gated ignored e2e suites.
- Nightly quality workflow for chaos/perf/soak checks.
- Security, operations, ADR, compatibility, performance, testing, release, and debt register docs.

### Changed

- README quickstart rewritten around `pip install shuck` + `shuck images pull`; BYO kernel/rootfs moved to a secondary section.
- API error envelope standardized with machine-readable fields (`code`, `message`, `hint`, `details`) while retaining `error` alias.
- Log follow handling hardened for truncation/rotation behavior.
- `shuck doctor` strengthened to flag missing default images and kernel/initrd mismatches.

# Docker and container runtimes

Husker's default modules-free kernel supports Docker, containerd, runc, and
other conventional OCI runtimes inside a guest. This is nested containers, not
nested virtualization: Firecracker, QEMU, or Apple VZ provides the VM boundary,
and the guest kernel provides container namespaces and cgroups.

## Choosing between Husker jobs and nested Docker

Use `husker job <oci-image>` when one OCI image already contains the command you
want to run. Husker imports the image into a bootable rootfs and gives the job a
dedicated VM without starting a container daemon. An import is bounded: the
registry may send at most 2 GiB of compressed blobs, and the layers may unpack
to at most 8 GiB between them. A pull that crosses either limit fails with an
error naming the limit.

Use Docker inside a VM when the workload itself needs Docker-compatible APIs,
builds container images, launches multiple containers, or tests Compose and
container networking.

## Example

The baseline rootfs is intentionally small, so grow the disposable VM disk and
allocate more than the 128 MiB lightweight-job default:

```bash
husker run alpine:latest \
  --name docker-host \
  --cpus 2 \
  --memory 1024 \
  --disk-size 4G

husker exec docker-host -- apk add --no-cache docker
husker shell docker-host

# Inside the VM:
dockerd >/var/log/dockerd.log 2>&1 &
docker run --rm alpine:latest echo container-ok
```

For a persistent daemon, configure the guest's init system to supervise
`dockerd`. The stock Alpine rootfs uses BusyBox init; imported distro images may
use OpenRC or systemd.

## Kernel contract

The authoritative built-in option set is
[`guest/container-kernel.config`](../guest/container-kernel.config). The kernel
builder applies the fragment after removing modular `defconfig` entries, runs
`olddefconfig`, and fails if Linux drops any requested option because of a
missing dependency or renamed symbol.

The running configuration is available at `/proc/config.gz`. Docker's upstream
[`check-config.sh`](https://github.com/moby/moby/blob/master/contrib/check-config.sh)
can inspect it directly:

```sh
curl -fsSL https://raw.githubusercontent.com/moby/moby/master/contrib/check-config.sh \
  | sh
```

The release kernel supports both nftables and legacy iptables compatibility.
Current Alpine Docker packages use the iptables-nft frontend by default; no
alternatives switch or `dockerd --iptables=false` workaround is required.

## Rootless Docker

The kernel includes TUN, which RootlessKit needs for the slirp4netns or pasta
network of a rootless daemon. The stock Alpine rootfs, and `husker-agent` when it
is the init of an imported image, open `/dev/net/tun` and `/dev/fuse` to all
users (mode 0666), as udev's default rules do on a distribution that boots with
systemd.

Give the daemon's user a home, 65536 subordinate IDs in both `/etc/subuid` and
`/etc/subgid`, and a private `XDG_RUNTIME_DIR`, then start the daemon as that
user. On Alpine:

```sh
apk add docker-rootless-extras
adduser -D -u 1000 builder
echo builder:200000:65536 >>/etc/subuid
echo builder:200000:65536 >>/etc/subgid
install -d -o builder -g builder -m 0700 /run/user/1000
su builder -c 'XDG_RUNTIME_DIR=/run/user/1000 dockerd-rootless' &
su builder -c 'DOCKER_HOST=unix:///run/user/1000/docker.sock docker run --rm alpine echo ok'
```

Docker CE installs the launcher as `dockerd-rootless.sh`. Its
`dockerd-rootless-setuptool.sh` looks for an `nf_tables` module, which a
modules-free kernel does not have, so start the launcher directly instead of
passing `--skip-iptables`: that flag disables the daemon's firewall handling.

## Custom and Kubernetes kernels

Custom kernels must provide the same container-runtime feature set or Docker
may fail in stages: nftables/bridge omissions prevent `dockerd` from starting,
while missing cgroup BPF allows the daemon to start but makes runc fail every
container creation.

`make build-k3s-kernel` layers
[`guest/k3s-kernel.config`](../guest/k3s-kernel.config) over the default kernel
for kube-proxy IPVS and flannel VXLAN support. It uses the same pinned kernel,
virtio drivers, Docker feature set, validation, and architecture handling as
the release image builder.

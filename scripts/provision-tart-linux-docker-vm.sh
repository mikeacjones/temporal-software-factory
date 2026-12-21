#!/usr/bin/env bash
# Reproducible provisioning script for the pinned ARM64 Linux Tart base VM image
# (`tsf-linux-docker-arm64`) used by `TartLinuxRunner` / `TartLinuxRunnerBackend`
# (ADR-0021, Phase 4 Spec §3.1, §3.4).
#
# Guarantees:
# - Clean ARM64 Ubuntu Linux guest with `tart-guest-agent` over `AF_VSOCK` (`tart exec`, zero IP/SSH)
# - Official Docker Engine (`dockerd`) + Docker Buildx (`docker buildx`) usable by `admin` (UID 1000)
# - Essential verification tools (`bash`, `curl`, `git`, `tar`, `gzip`, `awk`, `sed`, `sudo`, `ca-certificates`, `jq`)
# - Public DNS (`1.1.1.1`, `8.8.8.8`) ignoring DHCP gateway DNS so blocking 100% of `out @host` in
#   Softnet still allows public registry pulls when egress is permitted
# - ZERO host Docker socket mounts, ZERO VirtioFS host mounts, ZERO factory credentials,
#   ZERO registry push tokens, ZERO Apple signing identities, ZERO SSH keys
# - Emits verified `<tart-vm-dir>/tsf-capabilities.json` sidecar ONLY after live verification passes
#   and prints the full-file `disk.img` SHA-256 digest after clean shutdown.

set -euo pipefail

VM_NAME="tsf-linux-docker-arm64"
SOURCE_IMAGE="ghcr.io/cirruslabs/ubuntu:latest"
DISK_SIZE_GB="35"
DEFAULT_CPUS="6"
DEFAULT_MEMORY_MIB="12288"
FORCE_RECLONE="0"
SKIP_CLONE="0"
MIN_FREE_GIB="80"

usage() {
  cat <<'EOF'
Usage: provision-tart-linux-docker-vm.sh [options]

Options:
  --vm-name <name>         Target local Tart VM name (default: tsf-linux-docker-arm64)
  --source-image <ref>     Source OCI/local Tart image (default: ghcr.io/cirruslabs/ubuntu:latest)
  --disk-size <gb>         Sparse virtual disk size in GB (default: 35)
  --cpus <n>               Default VM vCPU count (default: 6)
  --memory <mib>           Default VM RAM in MiB (default: 12288)
  --force                  Delete and re-clone existing VM if present
  --skip-clone             Provision an already-cloned local VM in place
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vm-name) VM_NAME="$2"; shift 2 ;;
    --source-image) SOURCE_IMAGE="$2"; shift 2 ;;
    --disk-size) DISK_SIZE_GB="$2"; shift 2 ;;
    --cpus) DEFAULT_CPUS="$2"; shift 2 ;;
    --memory) DEFAULT_MEMORY_MIB="$2"; shift 2 ;;
    --force) FORCE_RECLONE="1"; shift ;;
    --skip-clone) SKIP_CLONE="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

export TART_NO_AUTO_PRUNE=1

command -v tart >/dev/null 2>&1 || { echo "ERROR: tart CLI not found in PATH" >&2; exit 1; }
command -v shasum >/dev/null 2>&1 || { echo "ERROR: shasum not found in PATH" >&2; exit 1; }

TART_HOME_DIR="${TART_HOME:-$HOME/.tart}"
VM_BUNDLE_DIR="${TART_HOME_DIR}/vms/${VM_NAME}"

check_free_ssd() {
  local avail_kb avail_gib
  avail_kb="$(df -k / | awk 'NR==2 {print $4}')"
  avail_gib=$(( avail_kb / 1024 / 1024 ))
  echo "==> Host free SSD: ${avail_gib} GiB (floor: ${MIN_FREE_GIB} GiB)"
  if (( avail_gib < MIN_FREE_GIB )); then
    echo "ERROR: Free SSD (${avail_gib} GiB) is below ${MIN_FREE_GIB} GiB floor." >&2
    exit 1
  fi
}

RUN_PID=""
cleanup() {
  if [[ -n "$RUN_PID" ]]; then
    tart stop --timeout 5 "$VM_NAME" >/dev/null 2>&1 || true
    wait "$RUN_PID" 2>/dev/null || true
    RUN_PID=""
  fi
}
trap cleanup EXIT

boot_and_wait_vsock() {
  echo "==> Booting ${VM_NAME} headless over Softnet (no graphics/audio/clipboard, zero VirtioFS mounts)"
  tart run --no-graphics --no-audio --no-clipboard --net-softnet "$VM_NAME" >/tmp/tsf-provision-tart.log 2>&1 &
  RUN_PID=$!

  local ready=0
  for i in $(seq 1 90); do
    if ! kill -0 "$RUN_PID" 2>/dev/null; then
      echo "ERROR: tart run exited prematurely:" >&2
      cat /tmp/tsf-provision-tart.log >&2 || true
      exit 1
    fi
    if tart exec "$VM_NAME" true >/dev/null 2>&1; then
      echo "==> tart-guest-agent ready over AF_VSOCK after ${i}s"
      ready=1
      break
    fi
    sleep 1
  done
  if [[ "$ready" != "1" ]]; then
    echo "ERROR: Timed out waiting for tart exec on ${VM_NAME}" >&2
    cat /tmp/tsf-provision-tart.log >&2 || true
    exit 1
  fi
}

stop_vm_cleanly() {
  echo "==> Stopping ${VM_NAME} cleanly"
  tart exec "$VM_NAME" sudo sync >/dev/null 2>&1 || true
  tart stop --timeout 15 "$VM_NAME" >/dev/null 2>&1 || true
  if [[ -n "$RUN_PID" ]]; then
    wait "$RUN_PID" 2>/dev/null || true
    RUN_PID=""
  fi
}

check_free_ssd

if [[ "$SKIP_CLONE" == "0" ]]; then
  if tart list -q | grep -qx "$VM_NAME"; then
    if [[ "$FORCE_RECLONE" == "1" ]]; then
      echo "==> Removing existing ${VM_NAME} (--force)"
      tart stop --timeout 3 "$VM_NAME" >/dev/null 2>&1 || true
      tart delete "$VM_NAME"
    else
      echo "ERROR: Tart VM '${VM_NAME}' already exists. Pass --force to recreate or --skip-clone to provision in place." >&2
      exit 1
    fi
  fi
  echo "==> Cloning ${SOURCE_IMAGE} -> ${VM_NAME}"
  tart clone "$SOURCE_IMAGE" "$VM_NAME"
fi

echo "==> Configuring disk=${DISK_SIZE_GB}GB, cpu=${DEFAULT_CPUS}, memory=${DEFAULT_MEMORY_MIB}MiB"
tart set "$VM_NAME" --disk-size "$DISK_SIZE_GB" --cpu "$DEFAULT_CPUS" --memory "$DEFAULT_MEMORY_MIB"

boot_and_wait_vsock

echo "==> Provisioning Docker Engine, Buildx, essential tools, public DNS, and workspace inside ${VM_NAME}"
tart exec -i "$VM_NAME" sudo bash -s <<'GUEST_SCRIPT'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# 1. Ensure root filesystem is grown to the resized virtual disk.
if command -v growpart >/dev/null 2>&1 && command -v resize2fs >/dev/null 2>&1; then
  growpart /dev/vda 1 || true
  resize2fs /dev/vda1 || true
fi

# 2. Configure public DNS (1.1.1.1 / 8.8.8.8) and ignore DHCP gateway DNS so blocking 100%
#    of `out @host` in Softnet still permits public container registry pulls when egress is allowed.
mkdir -p /etc/cloud/cloud.cfg.d /etc/systemd/resolved.conf.d /etc/netplan
cat > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg <<'EOF'
network: {config: disabled}
EOF

cat > /etc/netplan/50-cloud-init.yaml <<'EOF'
network:
  version: 2
  ethernets:
    all:
      match:
        name: "en*"
      dhcp-identifier: "mac"
      dhcp4: true
      dhcp4-overrides:
        use-dns: false
      dhcp6: false
      nameservers:
        addresses:
          - 1.1.1.1
          - 8.8.8.8
EOF
chmod 0600 /etc/netplan/50-cloud-init.yaml

cat > /etc/systemd/resolved.conf.d/99-tsf-public-dns.conf <<'EOF'
[Resolve]
DNS=1.1.1.1 8.8.8.8
FallbackDNS=
Domains=~.
DNSStubListener=yes
EOF

netplan apply || true
systemctl restart systemd-resolved

# 3. Install base verification tools + official Docker Engine & Buildx plugin.
apt-get update -y
apt-get install -y --no-install-recommends \
  bash \
  ca-certificates \
  curl \
  gawk \
  git \
  gnupg \
  gzip \
  iproute2 \
  iputils-ping \
  jq \
  lsb-release \
  netcat-openbsd \
  sed \
  sudo \
  tar

install -m 0755 -d /etc/apt/keyrings
if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
fi

ARCH="$(dpkg --print-architecture)"
CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
cat > /etc/apt/sources.list.d/docker.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${CODENAME} stable
EOF

apt-get update -y
apt-get install -y --no-install-recommends \
  docker-ce \
  docker-ce-cli \
  containerd.io \
  docker-buildx-plugin

# 4. Configure guest Docker daemon with explicit public DNS & clean overlay2 storage.
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "dns": ["1.1.1.1", "8.8.8.8"],
  "features": {
    "buildkit": true
  },
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOF

# 5. Grant `admin` (UID 1000) docker group membership and prepare writable /workspace.
usermod -aG docker admin
mkdir -p /workspace /home/admin/.tsf-run
chown -R admin:admin /workspace /home/admin/.tsf-run
chmod 0755 /workspace
chmod 0700 /home/admin/.tsf-run

# Ensure passwordless sudo for admin (used by verify-container.sh cleanup if needed).
echo 'admin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-tsf-admin
chmod 0440 /etc/sudoers.d/90-tsf-admin

systemctl enable containerd docker tart-guest-agent
systemctl restart containerd docker

# 6. Scrub any credentials, SSH keys, caches, and temp files for a clean golden base image.
rm -rf /root/.docker /home/admin/.docker /root/.ssh /home/admin/.ssh /home/admin/.git-credentials /root/.git-credentials
rm -rf /tmp/* /var/tmp/*
apt-get autoremove -y
apt-get clean -y
rm -rf /var/lib/apt/lists/*
rm -f /home/admin/.bash_history /root/.bash_history
sync
GUEST_SCRIPT

# Reboot VM once so `tart-guest-agent` starts fresh with `admin`'s `docker` group membership
# AND cloud-init/netplan/resolved public-DNS config is verified across a cold boot!
stop_vm_cleanly
boot_and_wait_vsock

echo "==> Verifying cold-boot guest readiness, Docker Engine, Buildx, public DNS, and zero credentials"
tart exec "$VM_NAME" bash -euo pipefail -c '
  echo "user=$(id)"
  test "$(id -u)" = "1000"
  docker info --format "docker_server={{.ServerVersion}} arch={{.Architecture}}"
  docker buildx version
  for bin in bash curl git tar gzip awk sed sudo; do
    command -v "$bin" >/dev/null
  done
  test -d /workspace && test -w /workspace
  resolvectl dns | tee /tmp/dns-check.txt
  grep -q "1.1.1.1" /tmp/dns-check.txt
  rm -f /tmp/dns-check.txt
  # Confirm zero VirtioFS mounts, zero SSH keys, zero Docker auth credentials.
  if mount | grep -qi virtiofs; then
    echo "ERROR: unexpected virtiofs mount found" >&2
    exit 1
  fi
  test ! -e /home/admin/.docker/config.json
  test ! -e /root/.docker/config.json
  test ! -d /home/admin/.ssh
  echo "GUEST_PROVISION_VERIFIED_OK"
'

stop_vm_cleanly

echo "==> Writing verified capability sidecar to ${VM_BUNDLE_DIR}/tsf-capabilities.json"
cat > "${VM_BUNDLE_DIR}/tsf-capabilities.json" <<'EOF'
{
  "schema_version": 1,
  "capabilities": [
    "linux",
    "arm64",
    "docker-build",
    "docker-run",
    "container-verify"
  ]
}
EOF

echo "==> Computing full-file SHA-256 of ${VM_BUNDLE_DIR}/disk.img"
DISK_SHA256="$(shasum -a 256 "${VM_BUNDLE_DIR}/disk.img" | awk '{print $1}')"
echo "==> Done! Base VM '${VM_NAME}' ready."
echo "    disk.img SHA-256: sha256:${DISK_SHA256}"
tart list
tart get "$VM_NAME" --format json
check_free_ssd

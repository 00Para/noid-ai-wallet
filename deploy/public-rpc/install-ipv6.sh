#!/usr/bin/env bash
set -euo pipefail

# One-shot hardened Ubuntu 24.04 bootstrap for an IPv6-only Parano1d HTTPS RPC node (e.g. Kyun Danbo).
# Sets up DNS64/NAT64 for IPv4-only origins (GitHub/APT/NodeSource), downloads & SHA-256 verifies
# official parano1d-core, locks SSH to key-only, configures dual-stack/IPv6 P2P, and runs install.sh.
#
# Usage: sudo bash install-ipv6.sh rpc2.no1dwallet.tech

RPC_DOMAIN="${1:-}"
if [[ -z "$RPC_DOMAIN" ]]; then
  echo "Usage: sudo bash install-ipv6.sh <rpc-domain>"
  exit 1
fi
if [[ ! "$RPC_DOMAIN" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]{1,252}[a-zA-Z0-9]$ ]]; then
  echo "Error: pass a bare hostname without https:// (e.g. rpc2.no1dwallet.tech)"
  exit 1
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Error: run as root"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[0/3] Checking IPv4 route; enabling public NAT64/DNS64 (nat64.net) if IPv6-only..."
if ! ip -4 route show default | grep -q .; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/nat64.conf <<'EOF'
[Resolve]
DNS=2a01:4f8:c2c:123f::1 2a00:1098:2b::1 2a01:4f9:c010:3f02::1
FallbackDNS=2606:4700:4700::64 2001:4860:4860::6464
EOF
  systemctl restart systemd-resolved || true
  # Also ensure /etc/resolv.conf uses NAT64 if resolved isn't managing it
  if [[ ! -L /etc/resolv.conf ]]; then
    printf 'nameserver 2a01:4f8:c2c:123f::1\nnameserver 2a00:1098:2b::1\n' > /etc/resolv.conf
  fi
  echo "  OK: NAT64/DNS64 configured for IPv6-only host"
  # Patch parano1d.toml for IPv6 P2P listener
  sed -i 's|listen = "0.0.0.0:9600"|listen = "/ip6/::/tcp/9600"|' "$SCRIPT_DIR/parano1d.toml"
fi

echo "[1/3] Downloading & SHA-256 verifying latest official parano1d-core release..."
if [[ ! -x /usr/local/bin/parano1d ]]; then
  apt-get update -y
  apt-get install -y curl ca-certificates
  WORKDIR="$(mktemp -d)"
  trap 'rm -rf "$WORKDIR"' EXIT
  cd "$WORKDIR"
  TAG="$(curl -fsSL https://api.github.com/repos/proof-native/parano1d/releases/latest | grep -m1 '"tag_name"' | cut -d'"' -f4)"
  echo "  Latest Parano1d release: $TAG"
  curl -fLO "https://github.com/proof-native/parano1d/releases/download/${TAG}/parano1d-core-${TAG}-linux-x86_64.tar.gz"
  curl -fLO "https://github.com/proof-native/parano1d/releases/download/${TAG}/SHA256SUMS"
  grep "  parano1d-core-${TAG}-linux-x86_64.tar.gz$" SHA256SUMS | sha256sum --check
  tar -xzf "parano1d-core-${TAG}-linux-x86_64.tar.gz"
  ./parano1d --check-hardware
  install -m 0755 parano1d parano1d-cli /usr/local/bin/
fi

echo "[2/3] Hardening SSH to key-only (if authorized_keys present)..."
if [[ -s /root/.ssh/authorized_keys ]]; then
  sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
  systemctl reload ssh || systemctl reload sshd || true
fi

echo "[3/3] Running hardened public RPC installer for $RPC_DOMAIN..."
bash "$SCRIPT_DIR/install.sh" "$RPC_DOMAIN"

#!/usr/bin/env bash
set -euo pipefail

# One-shot hardened Ubuntu 24.04 bootstrap for an IPv6-only Parano1d HTTPS RPC node (e.g. Kyun Danbo).
# Sets up an IPv4-only Cloudflare WARP WireGuard split tunnel (AllowedIPs = 0.0.0.0/0 over native IPv6
# endpoint [2606:4700:d0::a29f:c001]:2408) so GitHub, NodeSource, Caddy repos, and IPv4 Parano1d P2P
# peers work natively while leaving inbound IPv6 SSH and Caddy HTTPS 100% direct on Kyun IPv6.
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

echo "[0/3] Checking IPv4 route; configuring IPv4-only Cloudflare WARP split tunnel if IPv6-only..."
rm -f /etc/systemd/resolved.conf.d/nat64.conf
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/cf-dns.conf <<'EOF'
[Resolve]
DNS=2606:4700:4700::1111 2001:4860:4860::8888 1.1.1.1
EOF
systemctl restart systemd-resolved || true

if ! ip -4 route show default | grep -q .; then
  apt-get update -y
  apt-get install -y wireguard-tools python3 curl ca-certificates

  if [[ ! -s /etc/wireguard/warp4.conf ]]; then
    echo "  Registering anonymous IPv4-only Cloudflare WARP WireGuard tunnel over IPv6..."
    WG_PRIV="$(wg genkey)"
    WG_PUB="$(printf '%s' "$WG_PRIV" | wg pubkey)"
    TOS="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
    REG_JSON="$(curl -6 -fsSL -X POST https://api.cloudflareclient.com/v0a2158/reg \
      -H 'Content-Type: application/json' \
      -H 'CF-Client-Version: a-6.11-2223' \
      -H 'User-Agent: okhttp/3.12.1' \
      -d "{\"key\":\"${WG_PUB}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"${TOS}\",\"model\":\"Linux\",\"serial_number\":\"\",\"locale\":\"en_US\"}")"

    WARP_V4="$(printf '%s' "$REG_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["config"]["interface"]["addresses"]["v4"])')"
    PEER_PUB="$(printf '%s' "$REG_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["config"]["peers"][0]["public_key"])')"

    mkdir -p /etc/wireguard
    chmod 0700 /etc/wireguard
    cat > /etc/wireguard/warp4.conf <<EOF
[Interface]
PrivateKey = ${WG_PRIV}
Address = ${WARP_V4}/32
MTU = 1280

[Peer]
PublicKey = ${PEER_PUB}
AllowedIPs = 0.0.0.0/0
Endpoint = [2606:4700:d0::a29f:c001]:2408
PersistentKeepalive = 25
EOF
    chmod 0600 /etc/wireguard/warp4.conf
  fi

  systemctl enable --now wg-quick@warp4
  sleep 2
  echo "  Verifying outbound IPv4 via WARP split tunnel:"
  curl -4 -fsSL --max-time 10 https://api.github.com/zen && echo ""
  # Use IPv6 P2P listener on native Kyun IPv6 while outbound IPv4/IPv6 peers both work
  sed -i 's|listen = "0.0.0.0:9600"|listen = "/ip6/::/tcp/9600"|' "$SCRIPT_DIR/parano1d.toml"
fi

echo "[1/3] Downloading & SHA-256 verifying pinned official parano1d-core release..."
if [[ ! -x /usr/local/bin/parano1d ]]; then
  apt-get update -y
  apt-get install -y curl ca-certificates
  WORKDIR="$(mktemp -d)"
  trap 'rm -rf "$WORKDIR"' EXIT
  cd "$WORKDIR"
  TAG="${PARANO1D_TAG:-v2.1.0}"
  ARCH="$(uname -m)"
  if [[ "$TAG" != "v2.1.0" ]]; then
    echo "ERROR: Pinned SHA-256 only verified for v2.1.0; update pinned digest before upgrading TAG."
    exit 1
  fi
  if [[ "$ARCH" == "x86_64" ]]; then
    TARBALL="parano1d-core-${TAG}-linux-x86_64.tar.gz"
    EXPECTED_SHA256="f7c0ca22899e6a157fd61d0e140ba67b8c69c5a60d5bad19c6d2269adc6973fa"
  elif [[ "$ARCH" == "aarch64" ]]; then
    TARBALL="parano1d-core-${TAG}-linux-aarch64.tar.gz"
    EXPECTED_SHA256="c776772eda80ba33bbb6c06d74b9c5a96c790daf60ef5e02605ee368131e789f"
  else
    echo "ERROR: Unsupported architecture: $ARCH"
    exit 1
  fi
  echo "  Parano1d release: $TAG ($ARCH)"
  curl -fLO "https://github.com/proof-native/parano1d/releases/download/${TAG}/${TARBALL}"
  printf '%s  %s\n' "$EXPECTED_SHA256" "$TARBALL" | sha256sum --check
  tar -xzf "$TARBALL"
  ./parano1d --check-hardware
  install -m 0755 parano1d parano1d-cli /usr/local/bin/
fi

echo "[2/3] Hardening SSH to key-only via sshd_config.d/00-noid.conf (if authorized_keys present)..."
if [[ -s /root/.ssh/authorized_keys ]]; then
  install -d -m 0755 /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/00-noid.conf <<'SSHEOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin prohibit-password
SSHEOF
  chmod 0644 /etc/ssh/sshd_config.d/00-noid.conf
  sshd -t
  systemctl reload ssh || systemctl reload sshd || true
fi

echo "[3/3] Running hardened public RPC installer for $RPC_DOMAIN..."
bash "$SCRIPT_DIR/install.sh" "$RPC_DOMAIN"

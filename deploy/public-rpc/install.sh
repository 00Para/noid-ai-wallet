#!/usr/bin/env bash
set -euo pipefail

# Hardened Ubuntu 24.04 installer for a public Parano1d HTTPS RPC node.
# Usage: sudo bash install.sh rpc1.yourdomain.com

RPC_DOMAIN="${1:-}"
if [[ -z "$RPC_DOMAIN" ]]; then
  echo "Usage: sudo bash install.sh <rpc-domain>"
  echo "Example: sudo bash install.sh rpc1.yourdomain.com"
  exit 1
fi
if [[ ! "$RPC_DOMAIN" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]{1,252}[a-zA-Z0-9]$ ]]; then
  echo "Error: pass a bare hostname without https:// (e.g. rpc1.yourdomain.com)"
  exit 1
fi

if [[ "$EUID" -ne 0 ]]; then
  echo "Error: run with sudo (sudo bash install.sh $RPC_DOMAIN)"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/7] Checking CPU instruction floor for Parano1d..."
ARCH="$(uname -m)"
if [[ "$ARCH" == "x86_64" ]]; then
  if ! grep -m1 '^flags' /proc/cpuinfo | grep -qw sse4_1 || ! grep -m1 '^flags' /proc/cpuinfo | grep -qw pclmulqdq; then
    echo "ERROR: CPU lacks SSE4.1 or PCLMULQDQ required by Parano1d. Switch VPS plan/CPU profile."
    exit 1
  fi
  echo "  OK: x86_64 with SSE4.1 + PCLMULQDQ"
elif [[ "$ARCH" == "aarch64" ]]; then
  if ! grep -m1 '^Features' /proc/cpuinfo | grep -qw pmull; then
    echo "ERROR: ARM64 CPU lacks PMULL required by Parano1d. Switch VPS plan."
    exit 1
  fi
  echo "  OK: ARM64 with NEON + PMULL"
else
  echo "ERROR: Unsupported architecture: $ARCH"
  exit 1
fi

echo "[2/7] Checking parano1d binary..."
if [[ ! -x /usr/local/bin/parano1d ]]; then
  echo "ERROR: /usr/local/bin/parano1d not found."
  echo "Download & verify the official Linux release from https://github.com/proof-native/parano1d/releases first:"
  echo "  ./parano1d --check-hardware   # must print NODE READY"
  echo "  sudo install -m 0755 parano1d parano1d-cli /usr/local/bin/"
  exit 1
fi
/usr/local/bin/parano1d --check-hardware | tail -n 5

echo "[3/7] Installing Caddy + Node.js 22 LTS + UFW..."
apt-get update -y
apt-get install -y curl gnupg ca-certificates debian-keyring debian-archive-keyring apt-transport-https ufw

if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 20 ]]; then
  # L-4: Signed NodeSource apt keyring install (never pipe curl into bash as root)
  install -d -m 0755 /usr/share/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | gpg --dearmor --yes -o /usr/share/keyrings/nodesource.gpg
  chmod 0644 /usr/share/keyrings/nodesource.gpg
  printf 'deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main\n' \
    > /etc/apt/sources.list.d/nodesource.list
  apt-get update -y
  apt-get install -y nodejs
fi

if ! command -v caddy >/dev/null 2>&1; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  apt-get update -y
  apt-get install -y caddy
fi

echo "[4/7] Creating unprivileged service users and directories..."
id -u parano1d >/dev/null 2>&1 || useradd --system --home-dir /var/lib/parano1d --create-home --shell /usr/sbin/nologin parano1d
id -u noidrpc >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin noidrpc

install -d -o parano1d -g parano1d -m 0700 /var/lib/parano1d
install -d -o root -g parano1d -m 0750 /etc/parano1d
install -d -o root -g noidrpc -m 0750 /opt/noid-rpc

install -o root -g parano1d -m 0640 "$SCRIPT_DIR/parano1d.toml" /etc/parano1d/parano1d.toml
install -o root -g noidrpc -m 0640 "$SCRIPT_DIR/rpc-proxy.js" /opt/noid-rpc/rpc-proxy.js

echo "[5/7] Configuring systemd units & Caddy HTTPS for $RPC_DOMAIN..."
install -o root -g root -m 0644 "$SCRIPT_DIR/parano1d.service" /etc/systemd/system/parano1d.service
install -o root -g root -m 0644 "$SCRIPT_DIR/noid-rpc-proxy.service" /etc/systemd/system/noid-rpc-proxy.service

# L-5 + M-3: Write isolated site block into /etc/caddy/sites/ so co-hosted sites (e.g. no1dwallet.tech)
# are NEVER wiped on re-run, and ensure global Caddy read timeouts + sites import are configured.
install -d -m 0755 /etc/caddy/sites
sed "s/__RPC_DOMAIN__/${RPC_DOMAIN}/g" "$SCRIPT_DIR/Caddyfile.template" > "/etc/caddy/sites/noid-rpc-${RPC_DOMAIN}.caddy"
chmod 0644 "/etc/caddy/sites/noid-rpc-${RPC_DOMAIN}.caddy"

if [[ ! -f /etc/caddy/Caddyfile ]] || ! grep -qF 'import /etc/caddy/sites/*.caddy' /etc/caddy/Caddyfile; then
  cat > /etc/caddy/Caddyfile <<'CADDYEOF'
{
	servers {
		timeouts {
			read_header 10s
			read_body 20s
		}
	}
}

import /etc/caddy/sites/*.caddy
CADDYEOF
  chmod 0644 /etc/caddy/Caddyfile
fi
caddy validate --config /etc/caddy/Caddyfile

echo "[6/7] Locking down UFW firewall (SSH 22, HTTPS 80/443, P2P 9600 ONLY — RPC 9601/9602 blocked)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow 80/tcp comment 'Caddy ACME HTTP'
ufw allow 443/tcp comment 'Caddy HTTPS RPC'
ufw allow 9600/tcp comment 'Parano1d P2P'
ufw --force enable

echo "[7/7] Starting services..."
systemctl daemon-reload
systemctl enable --now parano1d
systemctl enable --now noid-rpc-proxy
systemctl reload caddy || systemctl restart caddy

echo ""
echo "DONE! Wait ~10s for TLS cert issuance and node startup, then verify:"
echo "  1) Allowed read call (expect HTTP 200 + block count):"
echo "     curl -sS -X POST https://${RPC_DOMAIN} -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"paranoid_blockCount\",\"params\":[]}'"
echo "  2) Banned wallet call (MUST return HTTP 403):"
echo "     curl -i -sS -X POST https://${RPC_DOMAIN} -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"paranoid_walletBalance\",\"params\":[]}'"
echo "  3) Check sync progress:"
echo "     sudo -u parano1d parano1d-cli status"

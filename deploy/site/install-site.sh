#!/usr/bin/env bash
set -euo pipefail

# Safely installs the static NOID AI Wallet landing page + /llms.txt + /SKILL.md + /.well-known/mcp/server.json
# onto an existing Caddy server WITHOUT modifying or disrupting the rpc1.no1dwallet.tech block.

if [[ "$EUID" -ne 0 ]]; then
  echo "Error: run as root (bash install-site.sh)"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/4] Publishing read-only static files to /var/www/no1dwallet..."
rm -rf /var/www/no1dwallet.new /var/www/no1dwallet.old
install -d -m 0755 /var/www/no1dwallet.new
cp -R "$SCRIPT_DIR/www/." /var/www/no1dwallet.new/
chown -R root:root /var/www/no1dwallet.new
find /var/www/no1dwallet.new -type d -exec chmod 0755 {} +
find /var/www/no1dwallet.new -type f -exec chmod 0644 {} +
if [[ -d /var/www/no1dwallet ]]; then
  mv /var/www/no1dwallet /var/www/no1dwallet.old
fi
mv /var/www/no1dwallet.new /var/www/no1dwallet
rm -rf /var/www/no1dwallet.old

echo "[2/4] Installing isolated Caddy site block (/etc/caddy/sites/no1dwallet-site.caddy)..."
install -d -m 0755 /etc/caddy/sites
install -o root -g root -m 0644 "$SCRIPT_DIR/Caddyfile.site" /etc/caddy/sites/no1dwallet-site.caddy

if ! grep -qF 'import /etc/caddy/sites/*.caddy' /etc/caddy/Caddyfile; then
  printf '\nimport /etc/caddy/sites/*.caddy\n' >> /etc/caddy/Caddyfile
fi

echo "[3/4] Validating Caddyfile before reload (protects rpc1.no1dwallet.tech)..."
caddy validate --config /etc/caddy/Caddyfile

echo "[4/4] Reloading Caddy gracefully..."
systemctl reload caddy

echo ""
echo "DONE! Verify in ~10s after TLS cert issuance:"
echo "  curl -sS https://no1dwallet.tech/llms.txt | head -n 5"
echo "  curl -sS https://no1dwallet.tech/SKILL.md | head -n 5"
echo "  curl -sS https://no1dwallet.tech/.well-known/mcp/server.json | head -n 8"

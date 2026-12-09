# Hardened Public HTTPS Parano1d RPC Deployment Kit

Deploy **2 independent public HTTPS Parano1d JSON-RPC nodes** (on 2 separate VPS providers) so **NOID AI Wallet** and **No1d Swap** work zero-setup with dual-RPC anti-eclipse verification for both humans and autonomous AI agents in the wild.

## Security Architecture

```text
Internet (HTTPS :443)
   │
   ▼
Caddy TLS (auto Let's Encrypt, TLS 1.2+, 1 MiB body limit)
   │ 127.0.0.1:9602
   ▼
noid-rpc-proxy (zero-dep Node.js allowlist + per-IP rate limit + no batches)
   │ 127.0.0.1:9601 (firewalled — NEVER exposed publicly)
   ▼
parano1d (non-mining MDBX verification node, P2P :9600)
```

### Strictly Allowlisted RPC Methods
- **NOID AI Wallet (8 methods):** `paranoid_blockCount`, `paranoid_getNodeStatus`, `paranoid_getBlockHeader`, `paranoid_getEpochAnchor`, `paranoid_getObjectInstances`, `paranoid_estimateFeeDetailed`, `paranoid_getTx`, `paranoid_submitTxIntent`
- **No1d Swap & light-client safe read helpers (15 methods):** `paranoid_getBlockHash`, `paranoid_estimateFee`, `paranoid_getSlotHints`, `paranoid_getSlotHintsSalted`, `paranoid_validateAddress`, `paranoid_verifyObjectReceipt`, `paranoid_exportObjectReceipt`, `paranoid_getMempoolEntry`, `paranoid_getChainInfo`, `paranoid_getContractProtocol`, `paranoid_getPeerCount`, `paranoid_getSlotsByOwner`, `paranoid_getObjectStatus`, `paranoid_getMempoolStats`, `paranoid_getMempoolInfo`
- **Hard-blocked (HTTP 403):** all `paranoid_wallet*`, `paranoid_createObject`, `paranoid_stop`, mining, peer/admin methods, and all JSON-RPC batch arrays.

---

## 10-Minute Setup (Repeat on Both Independent VPSes)

### 1. Provision 2 Independent Ubuntu 24.04 VPSes
- **Provider A:** Hetzner Cloud `CX33` (4 vCPU x86-64 / 8 GB RAM / 80 GB NVMe, EU)
- **Provider B:** OVHcloud VPS (4 vCPU x86-64 / 8 GB RAM / 75 GB+ NVMe, Canada or US-East)

### 2. Point DNS `A` Records
- `rpc1.yourdomain.com` → Provider A IPv4 (DNS-only / gray cloud if using Cloudflare so Caddy handles TLS directly, or Cloudflare Full Strict)
- `rpc2.yourdomain.com` → Provider B IPv4

### 3. Install Official `parano1d` Binary on Each Server
Download the latest `parano1d-core-vVERSION-linux-x86_64.tar.gz` and `SHA256SUMS` from [Parano1d Releases](https://github.com/proof-native/parano1d/releases):

```sh
grep '  parano1d-core-vVERSION-linux-x86_64.tar.gz$' SHA256SUMS | sha256sum --check
tar -xzf parano1d-core-vVERSION-linux-x86_64.tar.gz
./parano1d --check-hardware   # MUST end with: NODE READY
sudo install -m 0755 parano1d parano1d-cli /usr/local/bin/
```

### 4. Copy This Folder & Run Installer
From your Mac:
```sh
scp -r deploy/public-rpc root@<VPS_IP>:/root/public-rpc
ssh root@<VPS_IP> "bash /root/public-rpc/install.sh rpc1.yourdomain.com"
```

### 5. Verify Security & Sync
```sh
# 1. Allowed read call -> HTTP 200 with block height
curl -sS -X POST https://rpc1.yourdomain.com \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"paranoid_blockCount","params":[]}'

# 2. Banned wallet method -> MUST return HTTP 403
curl -i -sS -X POST https://rpc1.yourdomain.com \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"paranoid_walletBalance","params":[]}'

# 3. Direct RPC port 9601 -> MUST time out / be refused externally
curl --max-time 3 http://<VPS_IP>:9601 || echo "GOOD: 9601 blocked externally"
```

### 6. Wire Both URLs into NOID AI Wallet
- **Desktop app:** Click the topbar Node pill → paste `https://rpc1.yourdomain.com` and `https://rpc2.yourdomain.com` → Save.
- **Wild AI agents (`mcp/setup.js`):** Set `NOID_DEFAULT_RPCS=https://rpc1.yourdomain.com,https://rpc2.yourdomain.com` (or update the default constant once both endpoints are live and synced).

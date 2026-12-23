# VibeShield × Nym — Private BNB Chain Security Guard & CSP-Enforced Agent

> **Live Strictly-CSP Browser Demo:** [https://zcoldwater.github.io/vibeshield-nym-bsc/](https://zcoldwater.github.io/vibeshield-nym-bsc/)  
> **Live Measured Nym Routing Report:** [`ROUTING_REPORT.md`](./ROUTING_REPORT.md)

Built for **BNB Privacy Hackathon — Nym Track: Network Privacy for Wallets, Apps and Agents** using `@nymproject/mix-fetch` (`3.1.2`), `ethers` (`6.17.0`), `viem` (`2.21.0`), and `Node.js >= 22.17.0`.

## Why It Exists

Every time a BNB Chain wallet or autonomous AI agent queries a BSC RPC node (`eth_getCode`, `eth_getStorageAt`, `allowance`, `eth_estimateGas`) or inspects a dApp URL before signing a transaction, ordinary HTTPS leaks:
1. The caller's real IP address to both RPC providers and third-party security APIs;
2. The correlation between IP address, queried BNB Smart Chain contract addresses, and targeted dApp domains.

**VibeShield × Nym** removes network-layer metadata leakage across both **Node.js agents** and **Browser/WebView frontends**:
- **100% Mixnet-Routed BSC RPC (`src/nym-transport.mjs`, `src/policy.mjs`, `src/bsc-guard.mjs`)**: Routes `ethers` (`FetchRequest` via `mixGetUrlWithRetry`) and `viem` (`http(..., { fetchFn: mixFetchWithRetry })`) requests over the 3-hop Nym Sphinx mixnet to BNB Smart Chain Mainnet (`56`) and BSC Testnet (`97`).
- **Anonymous Pre-Sign Security Gate & Simulation (`https://api.shipbastion.com/v1/quick-score`)**: Screens companion dApp endpoints alongside on-chain bytecode, EIP-1967 proxy slots, BEP-20 `allowance()` checks, and `eth_estimateGas` simulations inside the same Nym mixnet session — refusing (`BLOCK`) unsafe approvals fail-closed unless explicitly overridden while permitting safe `revoke` (`approve 0`) offline EIP-155 signatures.
- **Automated `net.client.socket` Bypass Verification (`src/bypass-monitor.mjs`, `src/routing-report.mjs`)**: Subscribes to Node `22.17+` diagnostics channels before tunnel bring-up, tags `'setup'` vs `'app'` vs `'baseline'` phases, enforces exact `host:port` parity on tunnel sockets, fails closed if any non-tunnel TCP/UDP socket leaves `'app'` mode directly, and generates a redacted 4-part Nym [`ROUTING_REPORT.md`](./ROUTING_REPORT.md).
- **Browser Content-Security-Policy & Leak Guard (`web/index.html`, `web/browser-app.mjs`, `web/leak-guard.mjs`, `src/server.mjs`)**: Enforces `connect-src 'self' wss: https://validator.nymtech.net; worker-src 'self' blob:`, omitting all BSC RPC, DoH, IP-echo, and security-API origins so accidental direct clearnet requests fail closed both in JS and at the browser network boundary while `smolmix-wasm` succeeds with shared isomorphic `src/policy.mjs` parity.

---

## Architecture & Network Flows

```text
Node Agent / Browser UI
  │
  ├─[clearnet: setup only]──▶ https://validator.nymtech.net (topology & exit discovery)
  ├─[clearnet: setup only]──▶ wss://<entry-gateway>:9001    (encrypted Sphinx packet tunnel)
  │
  └─[mixnet: 3 hops -> IPR]──▶ End-to-end TLS & DoH (8.8.8.8 / 1.1.1.1) inside smolmix-wasm
        ├── https://bsc-testnet-rpc.publicnode.com    (BSC Testnet chainId 97, port 443)
        ├── https://bsc-rpc.publicnode.com            (BSC Mainnet chainId 56, port 443)
        ├── https://api.shipbastion.com/v1/quick-score (Pre-sign dApp risk intelligence)
        └── https://icanhazip.com / api.ipify.org     (Exit IP verification echo check)
```

> **Privacy & Exit Reliability Note:** Non-443 endpoints such as `:8545` (`data-seed-prebsc-1-s1.bnbchain.org:8545`) suffer slow routing or exit-policy rejections over general Nym IPRs. Using HTTPS `:443` RPC endpoints (`https://bsc-testnet-rpc.publicnode.com` and `https://bsc-rpc.publicnode.com`) and fast DoH rotation inside WASM (`dnsTimeoutMs: 18000`) succeeds reliably over Nym IPR exits.

---

## How to Run

### Prerequisites

- **Node.js** `>= 22.17.0` (verified on `22.18.0`, required for full `net.client.socket` coverage)

### 1. Install & Run Offline Unit + Bypass-Trap + CSP Tests

```bash
npm install
npm test
```

### 2. Run Live 4-Part Nym Routing Report (Mixnet vs Baseline + Leak Self-Test)

Generates a privacy-redacted [`ROUTING_REPORT.md`](./ROUTING_REPORT.md) and `reports/latest-routing-report.json` with source-IP echo comparison, `net.client.socket` socket audit, negative bypass trap verification, and 3-run median latencies across 5 real flows:

```bash
npm run report
```

### 3. Run Privacy-Preserving BSC Security Scan Over Nym Mixnet

```bash
# Scan BSC Testnet WBNB + owner/spender allowance + eth_estimateGas simulation + safe revoke offline sign over Nym
npm run scan -- wbnb-testnet --domain https://shipbastion.com --owner 0x1111111111111111111111111111111111111111 --spender 0xD99D1c33F9fC3444f8101754aBC46c52416550D1 --sign-offline

# Scan BSC Mainnet USDT + PancakeSwap security score over Nym
npm run scan -- usdt --domain https://pancakeswap.finance
```

### 4. Build & Launch Strict-CSP Browser Console

```bash
npm run build:web
npm run serve
# Open http://127.0.0.1:4330
```

Inside the browser UI, **"Verify Nym Exit IP"** and **"Run Private BSC + Domain Scan"** route through `@nymproject/mix-fetch` WebWorker WASM, while **"Test Direct Clearnet Block"** proves both `installLeakGuard` and browser `Content-Security-Policy` block accidental direct `fetch()` calls.

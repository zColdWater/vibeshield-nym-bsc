# Nym Routing Report — VibeShield × Nym (BNB Chain)

- **Generated:** `2026-12-20T21:26:46.703Z`
- **Runtime:** `Node.js 22.18.0` (`net.client.socket` diagnostics enabled)
- **Mixnet Tunnel Bootstrap:** `14928 ms` (single-process singleton via `@nymproject/mix-fetch`)
- **Overall Routing Proof:** **PASS**

## 1. Outbound Flows

| Flow | Destination | Route | Reason (if clearnet) |
|---|---|---|---|
| Nym topology & exit discovery | `https://validator.nymtech.net` | **clearnet** | Required by Nym mix-tunnel to discover topology & gateways before packets enter mixnet. |
| Nym entry gateway WebSocket | `wss://<entry-gateway>:9001` | **clearnet** | Encrypted Sphinx mixnet packet transport to entry node (sees caller IP, never HTTP target). |
| DoH DNS resolution inside WASM | `https://8.8.8.8/dns-query (fallback 1.1.1.1 / 9.9.9.9)` | **mixnet** | Executed inside smolmix-wasm over the IPR exit IP; prevents local OS UDP :53 DNS leaks. |
| IP echo check | `https://icanhazip.com` | **mixnet** | Routed over Nym mixnet IPR |
| BSC Testnet RPC (ethers mixGetUrl) | `https://bsc-testnet-rpc.publicnode.com` | **mixnet** | Routed over Nym mixnet IPR |
| BSC Mainnet RPC (viem/ethers mixnet) | `https://bsc-rpc.publicnode.com` | **mixnet** | Routed over Nym mixnet IPR |
| Pre-sign dApp security intelligence | `https://api.shipbastion.com/v1/quick-score` | **mixnet** | Routed over Nym mixnet IPR |
| Clearnet latency & IP baseline (--report) | `same destinations during baseline phase only` | **clearnet** | Explicit measurement baseline marked phase=baseline outside normal app mode. |

## 2. Source IP Check (`https://icanhazip.com`)

| Path | Observed IP | Verification |
|---|---|---|
| Mixnet (`mixFetch`) | `89.36.162.71` | Real Nym IPR exit IP |
| Direct Baseline (`fetch`) | `REDACTED (direct IP verified != Nym exit IP)` | Redacted per Nym privacy checklist; verified `mixnet !== direct`: **true** |

## 3. Bypass Check (`net.client.socket`)

| Host : Port (Phase) | TCP Connection Attempts |
|---|---:|
| `validator.nymtech.net:443 (setup)` | 3 |
| `ae1.oceanus-nym-vpn-exit.ch:9001 (setup)` | 2 |
| `icanhazip.com:443 (baseline)` | 2 |
| `bsc-testnet-rpc.publicnode.com:443 (baseline)` | 1 |
| `bsc-rpc.publicnode.com:443 (baseline)` | 3 |
| `api.shipbastion.com:443 (baseline)` | 1 |

- **Result:** **PASS** — `bypassHosts=[]`, `appUdpCount=0`
- **Negative Self-Test:** Deliberate clearnet leak trigger caught: **PASS**
- **Limits:** Node net.client.socket sees new TCP socket attempts in this thread; tunnel hosts observed during setup remain allowlisted for topology refresh; pooled/reused sockets, child processes, and OS getaddrinfo calls are outside net.client.socket.

## 4. Latency Benchmarks (Median of 3 Runs)

| Real Flow | Mixnet (median / runs) | Direct Baseline (median / runs) | Overhead |
|---|---:|---:|---:|
| Echo IP (https://icanhazip.com) | 880 ms (694, 880, 2746) | 163 ms (163, 12, 620) | 5.4× |
| BSC Testnet eth_blockNumber (ethers) | 1477 ms (17310, 1477, 1214) | 410 ms (710, 410, 206) | 3.6× |
| BSC Mainnet eth_blockNumber (viem) | 4212 ms (11700, 4212, 1848) | 408 ms (408, 618, 288) | 10.3× |
| BSC Mainnet USDT eth_getCode + block (viem+ethers) | 7238 ms (4110, 7238, 8076) | 630 ms (871, 593, 630) | 11.5× |
| ShipBastion quick-score API | 2188 ms (19437, 1234, 2188) | 849 ms (2895, 284, 849) | 2.6× |

## 5. End-to-End Live BNB Chain Security Scan & Tx Gate Sample

- **Network:** `BNB Smart Chain Testnet` (`chainId=97`, blk `149648465`)
- **Target Contract:** `0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd` (`bytecodeBytes=3124`, token=`WBNB`, proxy=`none`)
- **Pre-Sign Call Simulation (`eth_estimateGas` via Nym):** `ok (selector=0x095ea7b3, gas=26422)`
- **Companion dApp Security (`api.shipbastion.com` via Nym):** `score=83/100` (`B`), `criticals=0`
- **Policy Verdict:** **ALLOW** (`policyScore=90/100`)
- **Policy-Gated Offline EIP-155 Tx:** `action=revoke`, `txHash=0x6ee69ad4fa98a4b5de1feb4f0ea7c67f0edd4046c5d801fbbf14a6d26b61cc22`, `verified=true`

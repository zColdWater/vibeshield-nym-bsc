# Nym Routing Report — VibeShield × Nym (BNB Chain)

- **Generated:** `2026-12-17T06:28:58.540Z`
- **Runtime:** `Node.js 22.18.0` (`net.client.socket` diagnostics enabled)
- **Mixnet Tunnel Bootstrap:** `12127 ms` (single-process singleton via `@nymproject/mix-fetch`)
- **Overall Routing Proof:** **PASS**

## 1. Outbound Flows

| Flow | Destination | Route | Reason (if clearnet) |
|---|---|---|---|
| Nym topology & exit discovery | `https://validator.nymtech.net` | **clearnet** | Required by Nym mix-tunnel to discover topology & gateways before packets enter mixnet. |
| Nym entry gateway WebSocket | `wss://<entry-gateway>:9001` | **clearnet** | Encrypted Sphinx mixnet packet transport to entry node (sees caller IP, never HTTP target). |
| IP echo check | `https://api.ipify.org` | **mixnet** | Routed over Nym mixnet IPR |
| BSC Testnet RPC (ethers mixGetUrl) | `https://bsc-testnet-dataseed.bnbchain.org` | **mixnet** | Routed over Nym mixnet IPR |
| BSC Mainnet RPC (viem/ethers mixnet) | `https://bsc-dataseed.bnbchain.org` | **mixnet** | Routed over Nym mixnet IPR |
| Pre-sign dApp security intelligence | `https://api.shipbastion.com/v1/quick-score` | **mixnet** | Routed over Nym mixnet IPR |
| Clearnet latency & IP baseline (--report) | `same destinations during baseline phase only` | **clearnet** | Explicit measurement baseline marked phase=baseline outside normal app mode. |

## 2. Source IP Check (`https://api.ipify.org`)

| Path | Observed IP | Verification |
|---|---|---|
| Mixnet (`mixFetch`) | `185.100.86.115` | Real Nym IPR exit IP |
| Direct Baseline (`fetch`) | `REDACTED (direct IP verified != Nym exit IP)` | Redacted per Nym privacy checklist; verified `mixnet !== direct`: **true** |

## 3. Bypass Check (`net.client.socket`)

| Host : Port (Phase) | TCP Connection Attempts |
|---|---:|
| `validator.nymtech.net:443 (setup)` | 3 |
| `nym-exit.node17.vinlexnodes.xyz:9001 (setup)` | 2 |

- **Result:** **PASS** — `bypassHosts=[]`, `appUdpCount=0`
- **Negative Self-Test:** Deliberate clearnet leak trigger caught: **PASS**
- **Limits:** Node net.client.socket sees new TCP socket attempts in this thread; tunnel hosts observed during setup remain allowlisted for topology refresh; pooled/reused sockets, child processes, and OS getaddrinfo calls are outside net.client.socket.

## 4. Latency Benchmarks (Median of 3 Runs)

| Real Flow | Mixnet (median / runs) | Direct Baseline (median / runs) | Overhead |
|---|---:|---:|---:|
| Echo IP (https://api.ipify.org) | 832 ms (2326, 832, 794) | 633 ms (633, 698, 217) | 1.3× |
| BSC Testnet eth_blockNumber (ethers) | 1189 ms (9906, 1189, 941) | 377 ms (926, 200, 377) | 3.2× |
| BSC Mainnet eth_blockNumber (viem) | 1230 ms (10060, 1230, 929) | 396 ms (2428, 317, 396) | 3.1× |
| BSC Mainnet USDT eth_getCode + block (viem+ethers) | 4068 ms (2051, 4068, 4268) | 1128 ms (2028, 583, 1128) | 3.6× |
| ShipBastion quick-score API | 1313 ms (15765, 916, 1313) | 245 ms (2776, 245, 217) | 5.4× |

## 5. End-to-End Live BNB Chain Security Scan Sample

- **Network:** `BNB Smart Chain Testnet` (`chainId=97`, blk `148954529`)
- **Target Contract:** `0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd` (`bytecodeBytes=3124`, token=`WBNB`)
- **Companion dApp Security (`api.shipbastion.com` via Nym):** `score=83/100` (`B`), `criticals=0`
- **Policy Verdict:** **ALLOW** (`policyScore=90/100`)

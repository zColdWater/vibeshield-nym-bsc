import {
  BSC_NETWORKS,
  BSC_PRESETS,
  buildPolicyGatedOfflineBscTx,
  inspectBscTarget,
} from './bsc-guard.mjs';
import { SocketBypassMonitor } from './bypass-monitor.mjs';
import {
  closeTunnel,
  createBscViemClient,
  createDirectEthersProvider,
  createNymEthersProvider,
  ensureTunnel,
  fetchJsonWith,
  mixFetch,
  mixFetchWithRetry,
  probeSourceIp,
  redactClientIp,
} from './nym-transport.mjs';

/** Computes the exact median of a non-empty numeric array. */
export function median(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

async function withRetry(label, fn, retries = 2) {
  let lastErr;
  for (let i = 0; i <= retries; i += 1) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (i < retries) {
        console.error(`[nym-retry ${i + 1}/${retries}] ${label}: ${err.message}`);
      }
    }
  }
  throw lastErr;
}

async function timeCalls(label, runs, fn) {
  const durations = [];
  let lastResult = null;
  for (let i = 0; i < runs; i += 1) {
    const start = performance.now();
    lastResult = await withRetry(`${label}#${i + 1}`, fn);
    const ms = Math.round(performance.now() - start);
    durations.push(ms);
    console.error(`[bench] ${label}#${i + 1}: ${ms}ms`);
  }
  return { runsMs: durations, medianMs: median(durations), lastResult };
}

/**
 * Formats a privacy-redacted 4-part Nym Routing Report in Markdown matching Nym's official checklist.
 * Never outputs personal client IP addresses or wallet private keys.
 * @param {any} report
 * @returns {string}
 */
export function formatRoutingReportMarkdown(report) {
  const flowRows = report.outboundFlows
    .map((f) => `| ${f.flow} | \`${f.destination}\` | **${f.route}** | ${f.reason || 'Routed over Nym mixnet IPR'} |`)
    .join('\n');

  const socketRows = Object.entries(report.bypassCheck.countsByHostPhase)
    .map(([hostPhase, count]) => `| \`${hostPhase}\` | ${count} |`)
    .join('\n');

  const benchRows = report.latencyBenchmarks
    .map(
      (b) =>
        `| ${b.flow} | ${b.mixnetMedianMs} ms (${b.mixnetRunsMs.join(', ')}) | ${b.directMedianMs} ms (${b.directRunsMs.join(', ')}) | ${(b.mixnetMedianMs / Math.max(1, b.directMedianMs)).toFixed(1)}× |`
    )
    .join('\n');

  return `# Nym Routing Report — VibeShield × Nym (BNB Chain)

- **Generated:** \`${report.generatedAt}\`
- **Runtime:** \`Node.js ${report.nodeVersion}\` (\`net.client.socket\` diagnostics enabled)
- **Mixnet Tunnel Bootstrap:** \`${report.tunnelSetupMs} ms\` (single-process singleton via \`@nymproject/mix-fetch\`)
- **Overall Routing Proof:** **${report.passed ? 'PASS' : 'FAIL'}**

## 1. Outbound Flows

| Flow | Destination | Route | Reason (if clearnet) |
|---|---|---|---|
${flowRows}

## 2. Source IP Check (\`${report.sourceIp.echoUrl}\`)

| Path | Observed IP | Verification |
|---|---|---|
| Mixnet (\`mixFetch\`) | \`${report.sourceIp.mixnetIp}\` | Real Nym IPR exit IP |
| Direct Baseline (\`fetch\`) | \`${report.sourceIp.directIpRedacted}\` | Redacted per Nym privacy checklist; verified \`mixnet !== direct\`: **${report.sourceIp.differ}** |

## 3. Bypass Check (\`net.client.socket\`)

| Host : Port (Phase) | TCP Connection Attempts |
|---|---:|
${socketRows}

- **Result:** **${report.bypassCheck.passed ? 'PASS' : 'FAIL'}** — \`bypassHosts=[${report.bypassCheck.bypassHosts.join(', ')}]\`, \`appUdpCount=${report.bypassCheck.appUdpCount}\`
- **Negative Self-Test:** Deliberate clearnet leak trigger caught: **${report.leakSelfTestPassed ? 'PASS' : 'FAIL'}**
- **Limits:** ${report.bypassCheck.limits}

## 4. Latency Benchmarks (Median of ${report.iterations} Runs)

| Real Flow | Mixnet (median / runs) | Direct Baseline (median / runs) | Overhead |
|---|---:|---:|---:|
${benchRows}

## 5. End-to-End Live BNB Chain Security Scan & Tx Gate Sample

- **Network:** \`${report.sampleScan.network.name}\` (\`chainId=${report.sampleScan.network.chainId}\`, blk \`${report.sampleScan.blockNumber}\`)
- **Target Contract:** \`${report.sampleScan.target.address}\` (\`bytecodeBytes=${report.sampleScan.target.bytecodeBytes}\`, token=\`${report.sampleScan.token.symbol ?? 'N/A'}\`, proxy=\`${report.sampleScan.target.proxyImplementation ?? 'none'}\`)
- **Pre-Sign Call Simulation (\`eth_estimateGas\` via Nym):** \`${report.sampleScan.simulation ? (report.sampleScan.simulation.ok ? `ok (selector=${report.sampleScan.simulation.selector}, gas=${report.sampleScan.simulation.gasEstimate})` : `reverted (${report.sampleScan.simulation.error})`) : 'skipped'}\`
- **Companion dApp Security (\`api.shipbastion.com\` via Nym):** \`score=${report.sampleScan.domainSecurity?.overallScore ?? 'N/A'}/100\` (\`${report.sampleScan.domainSecurity?.grade ?? 'N/A'}\`), \`criticals=${report.sampleScan.domainSecurity?.criticalIssues ?? 0}\`
- **Policy Verdict:** **${report.sampleScan.policy.verdict}** (\`policyScore=${report.sampleScan.policy.policyScore}/100\`)${report.sampleSignedTx ? `\n- **Policy-Gated Offline EIP-155 Tx:** \`action=${report.sampleSignedTx.action}\`, \`txHash=${report.sampleSignedTx.txHash}\`, \`verified=${report.sampleSignedTx.signatureVerified}\`` : ''}
`;
}

/**
 * Runs an isolated clearnet leak simulation to verify `SocketBypassMonitor` fails closed
 * when a non-mixnet TCP socket opens during the `'app'` phase.
 */
export async function verifyBypassDetectorCatchesLeak(probeUrl = 'https://api.ipify.org') {
  const monitor = new SocketBypassMonitor();
  monitor.start();
  try {
    monitor.setPhase('app');
    await fetch(probeUrl, { signal: AbortSignal.timeout(10_000) });
    const summary = monitor.summary();
    return {
      caught: !summary.passed && summary.bypassHosts.length > 0,
      bypassHosts: summary.bypassHosts,
    };
  } finally {
    monitor.stop();
  }
}

/**
 * Executes all 4 parts of the official Nym Routing Report live against BSC Testnet/Mainnet,
 * ShipBastion quick-score, and public IP echo services, then disconnects cleanly.
 */
export async function generateLiveRoutingReport({ iterations = 3, preferredGateway, preferredIpr } = {}) {
  const monitor = new SocketBypassMonitor();
  monitor.start();

  try {
    monitor.setPhase('setup');
    const tunnelOpts = {
      ...(preferredGateway ? { preferredGateway } : {}),
      ...(preferredIpr ? { preferredIpr } : {}),
    };
    const { setupMs } = await ensureTunnel(tunnelOpts);

    monitor.setPhase('app');
    const bscMain = BSC_NETWORKS['bsc-mainnet'];
    const bscTest = BSC_NETWORKS['bsc-testnet'];

    const nymMainEthers = createNymEthersProvider(bscMain.rpcUrl, bscMain.chainId);
    const nymTestEthers = createNymEthersProvider(bscTest.rpcUrl, bscTest.chainId);
    const nymMainViem = createBscViemClient({ ...bscMain, fetchFn: mixFetch });
    const nymTestViem = createBscViemClient({ ...bscTest, fetchFn: mixFetch });

    const mixnetEcho = await withRetry('initial_echo', () => probeSourceIp(mixFetch), 0);

    const mixnetFlows = {
      echoIp: await timeCalls('mixnet_echo', iterations, () => probeSourceIp(mixFetchWithRetry, [mixnetEcho.url])),
      bscTestnetBlock: await timeCalls('mixnet_bsc_testnet', iterations, () => nymTestEthers.send('eth_blockNumber', [])),
      bscMainnetBlock: await timeCalls('mixnet_bsc_mainnet', iterations, () =>
        nymMainViem.request({ method: 'eth_blockNumber' })
      ),
      bscUsdtReadAndCode: await timeCalls('mixnet_bsc_usdt_code', iterations, async () => {
        const balance = await nymMainEthers.getBalance(BSC_PRESETS.usdt.address);
        const code = await nymMainEthers.getCode(BSC_PRESETS.usdt.address);
        return { balance: balance.toString(), codeLen: code.length };
      }),
      shipbastionQuickScore: await timeCalls('mixnet_shipbastion', iterations, () =>
        fetchJsonWith(mixFetch, 'https://api.shipbastion.com/v1/quick-score?domain=https://shipbastion.com', {
          timeoutMs: 45_000,
          retries: 1,
        })
      ),
    };

    const sampleScan = await inspectBscTarget({
      networkKey: 'bsc-testnet',
      address: BSC_PRESETS['wbnb-testnet'].address,
      domain: 'https://shipbastion.com',
      owner: '0x1111111111111111111111111111111111111111',
      spender: BSC_PRESETS['pancake-testnet'].address,
      fetchImpl: mixFetchWithRetry,
      ethersProvider: nymTestEthers,
      viemClient: nymTestViem,
    });
    const sampleSignedTx = await buildPolicyGatedOfflineBscTx({
      scanResult: sampleScan,
      action: 'revoke',
      spender: BSC_PRESETS['pancake-testnet'].address,
    });

    monitor.assertNoAppBypass();

    monitor.setPhase('baseline');
    const directMainEthers = createDirectEthersProvider(bscMain.rpcUrl, bscMain.chainId);
    const directTestEthers = createDirectEthersProvider(bscTest.rpcUrl, bscTest.chainId);
    const directMainViem = createBscViemClient({ ...bscMain, fetchFn: fetch });

    const directEcho = await probeSourceIp(fetch, [mixnetEcho.url]);
    const directFlows = {
      echoIp: await timeCalls('direct_echo', iterations, () => probeSourceIp(fetch, [mixnetEcho.url])),
      bscTestnetBlock: await timeCalls('direct_bsc_testnet', iterations, () =>
        directTestEthers.send('eth_blockNumber', [])
      ),
      bscMainnetBlock: await timeCalls('direct_bsc_mainnet', iterations, () =>
        directMainViem.request({ method: 'eth_blockNumber' })
      ),
      bscUsdtReadAndCode: await timeCalls('direct_bsc_usdt_code', iterations, async () => {
        const balance = await directMainEthers.getBalance(BSC_PRESETS.usdt.address);
        const code = await directMainEthers.getCode(BSC_PRESETS.usdt.address);
        return { balance: balance.toString(), codeLen: code.length };
      }),
      shipbastionQuickScore: await timeCalls('direct_shipbastion', iterations, () =>
        fetchJsonWith(fetch, 'https://api.shipbastion.com/v1/quick-score?domain=https://shipbastion.com')
      ),
    };

    // Snapshot after baseline so baselineConnectionCount and countsByHostPhase capture direct baseline traffic.
    const bypassCheck = monitor.assertNoAppBypass();
    const leakSelfTest = await verifyBypassDetectorCatchesLeak(mixnetEcho.url);

    const ipDiffer = mixnetEcho.ip !== directEcho.ip;
    const report = {
      generatedAt: new Date().toISOString(),
      nodeVersion: process.versions.node,
      tunnelSetupMs: setupMs,
      iterations,
      passed: Boolean(bypassCheck.passed && ipDiffer && leakSelfTest.caught),
      outboundFlows: [
        { flow: 'Nym topology & exit discovery', destination: 'https://validator.nymtech.net', route: 'clearnet', reason: 'Required by Nym mix-tunnel to discover topology & gateways before packets enter mixnet.' },
        { flow: 'Nym entry gateway WebSocket', destination: 'wss://<entry-gateway>:9001', route: 'clearnet', reason: 'Encrypted Sphinx mixnet packet transport to entry node (sees caller IP, never HTTP target).' },
        { flow: 'DoH DNS resolution inside WASM', destination: 'https://8.8.8.8/dns-query (fallback 1.1.1.1 / 9.9.9.9)', route: 'mixnet', reason: 'Executed inside smolmix-wasm over the IPR exit IP; prevents local OS UDP :53 DNS leaks.' },
        { flow: 'IP echo check', destination: mixnetEcho.url, route: 'mixnet', reason: '' },
        { flow: 'BSC Testnet RPC (ethers mixGetUrl)', destination: bscTest.rpcUrl, route: 'mixnet', reason: '' },
        { flow: 'BSC Mainnet RPC (viem/ethers mixnet)', destination: bscMain.rpcUrl, route: 'mixnet', reason: '' },
        { flow: 'Pre-sign dApp security intelligence', destination: 'https://api.shipbastion.com/v1/quick-score', route: 'mixnet', reason: '' },
        { flow: 'Clearnet latency & IP baseline (--report)', destination: 'same destinations during baseline phase only', route: 'clearnet', reason: 'Explicit measurement baseline marked phase=baseline outside normal app mode.' },
      ],
      sourceIp: {
        echoUrl: mixnetEcho.url,
        mixnetIp: mixnetEcho.ip,
        directIpRedacted: redactClientIp(directEcho.ip),
        differ: ipDiffer,
      },
      bypassCheck,
      leakSelfTestPassed: leakSelfTest.caught,
      latencyBenchmarks: [
        { flow: `Echo IP (${mixnetEcho.url})`, mixnetMedianMs: mixnetFlows.echoIp.medianMs, mixnetRunsMs: mixnetFlows.echoIp.runsMs, directMedianMs: directFlows.echoIp.medianMs, directRunsMs: directFlows.echoIp.runsMs },
        { flow: 'BSC Testnet eth_blockNumber (ethers)', mixnetMedianMs: mixnetFlows.bscTestnetBlock.medianMs, mixnetRunsMs: mixnetFlows.bscTestnetBlock.runsMs, directMedianMs: directFlows.bscTestnetBlock.medianMs, directRunsMs: directFlows.bscTestnetBlock.runsMs },
        { flow: 'BSC Mainnet eth_blockNumber (viem)', mixnetMedianMs: mixnetFlows.bscMainnetBlock.medianMs, mixnetRunsMs: mixnetFlows.bscMainnetBlock.runsMs, directMedianMs: directFlows.bscMainnetBlock.medianMs, directRunsMs: directFlows.bscMainnetBlock.runsMs },
        { flow: 'BSC Mainnet USDT eth_getCode + block (viem+ethers)', mixnetMedianMs: mixnetFlows.bscUsdtReadAndCode.medianMs, mixnetRunsMs: mixnetFlows.bscUsdtReadAndCode.runsMs, directMedianMs: directFlows.bscUsdtReadAndCode.medianMs, directRunsMs: directFlows.bscUsdtReadAndCode.runsMs },
        { flow: 'ShipBastion quick-score API', mixnetMedianMs: mixnetFlows.shipbastionQuickScore.medianMs, mixnetRunsMs: mixnetFlows.shipbastionQuickScore.runsMs, directMedianMs: directFlows.shipbastionQuickScore.medianMs, directRunsMs: directFlows.shipbastionQuickScore.runsMs },
      ],
      sampleScan,
      sampleSignedTx,
    };

    if (ipDiffer && directEcho.ip && JSON.stringify(report).includes(directEcho.ip)) {
      throw new Error('Privacy redaction guard triggered: raw direct IP detected in generated report.');
    }

    return report;
  } finally {
    monitor.stop();
    await closeTunnel().catch(() => {});
  }
}

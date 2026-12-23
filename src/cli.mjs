import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BSC_NETWORKS,
  buildOfflineSignedBscDemoTx,
  buildPolicyGatedOfflineBscTx,
  inspectBscTarget,
  resolveScanTarget,
} from './bsc-guard.mjs';
import { SocketBypassMonitor } from './bypass-monitor.mjs';
import {
  DEFAULT_VERIFIED_GATEWAYS,
  DEFAULT_VERIFIED_IPRS,
  closeTunnel,
  createBscViemClient,
  createNymEthersProvider,
  ensureTunnel,
  mixFetchWithRetry,
} from './nym-transport.mjs';
import {
  formatRoutingReportMarkdown,
  generateLiveRoutingReport,
  verifyBypassDetectorCatchesLeak,
} from './routing-report.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
  const [command = 'help', ...rest] = argv;
  const flags = {};
  const positional = [];
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = rest[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { command, positional, flags };
}

async function runScan(positional, flags) {
  const target = resolveScanTarget({
    chain: typeof flags.chain === 'string' ? flags.chain : undefined,
    target: positional[0] || 'wbnb-testnet',
    domain: typeof flags.domain === 'string' ? flags.domain : undefined,
  });
  const network = BSC_NETWORKS[target.networkKey];
  if (!network) throw new Error(`Unsupported chain: ${target.networkKey}`);

  const monitor = new SocketBypassMonitor();
  monitor.start();
  try {
    monitor.setPhase('setup');
    const tunnelOpts = {
      ...(typeof flags.gateway === 'string' ? { preferredGateway: flags.gateway } : {}),
      ...(typeof flags.ipr === 'string' ? { preferredIpr: flags.ipr } : {}),
    };
    const { setupMs } = await ensureTunnel(tunnelOpts);

    monitor.setPhase('app');
    const rpcUrl = typeof flags['rpc-url'] === 'string' ? flags['rpc-url'] : network.rpcUrl;
    const ethersProvider = createNymEthersProvider(rpcUrl, network.chainId);
    const viemClient = createBscViemClient({ ...network, rpcUrl, fetchFn: mixFetchWithRetry });
    const result = await inspectBscTarget({
      networkKey: target.networkKey,
      address: target.address,
      domain: target.domain,
      owner: typeof flags.owner === 'string' ? flags.owner : null,
      spender: typeof flags.spender === 'string' ? flags.spender : null,
      fetchImpl: mixFetchWithRetry,
      ethersProvider,
      viemClient,
    });
    const bypass = monitor.assertNoAppBypass();
    const signedDemo = flags['sign-offline']
      ? await buildPolicyGatedOfflineBscTx({
          scanResult: result,
          chainId: network.chainId,
          to: target.address,
          action: typeof flags.action === 'string' ? flags.action : 'revoke',
          spender: typeof flags.spender === 'string' ? flags.spender : null,
          amountWei: typeof flags.amount === 'string' ? BigInt(flags.amount) : 0n,
          overrideBlock: Boolean(flags['override-block']),
        })
      : null;

    console.log(
      JSON.stringify(
        {
          tunnelSetupMs: setupMs,
          bypassCheckPassed: bypass.passed,
          tunnelHosts: bypass.tunnelHosts,
          scan: result,
          offlineSignedDemoTx: signedDemo,
        },
        null,
        2
      )
    );
  } finally {
    monitor.stop();
    await closeTunnel().catch(() => {});
  }
}

async function runReport(flags) {
  const iterations = Number(flags.iterations || 3);
  const preferredGateway = typeof flags.gateway === 'string' ? flags.gateway : undefined;
  const preferredIpr = typeof flags.ipr === 'string' ? flags.ipr : undefined;

  if (!preferredGateway && !preferredIpr && !flags['no-fallback']) {
    const profiles = DEFAULT_VERIFIED_GATEWAYS.map((gateway, idx) => ({
      gateway,
      ipr: DEFAULT_VERIFIED_IPRS[idx] || 'auto',
    }));
    profiles.push({ gateway: 'auto', ipr: 'auto' });

    const selfPath = fileURLToPath(import.meta.url);
    for (let i = 0; i < profiles.length; i += 1) {
      const { gateway, ipr } = profiles[i];
      console.error(`[nym-report] trying profile ${i + 1}/${profiles.length}: gw=${gateway.slice(0, 10)}`);
      const res = spawnSync(
        process.execPath,
        [
          selfPath,
          'routing-report',
          '--iterations',
          String(iterations),
          '--gateway',
          gateway,
          '--ipr',
          ipr,
          '--no-fallback',
        ],
        { stdio: 'inherit', cwd: ROOT }
      );
      if (res.status === 0) return;
      console.error(`[nym-report] profile ${i + 1} failed (exit=${res.status}); rotating to next verified Nym exit...`);
    }
    throw new Error('All verified Nym gateway/IPR profiles failed during routing-report.');
  }

  const report = await generateLiveRoutingReport({ iterations, preferredGateway, preferredIpr });
  const md = formatRoutingReportMarkdown(report);
  mkdirSync(join(ROOT, 'reports'), { recursive: true });
  writeFileSync(join(ROOT, 'ROUTING_REPORT.md'), md, 'utf8');
  writeFileSync(join(ROOT, 'reports', 'latest-routing-report.json'), JSON.stringify(report, null, 2), 'utf8');
  console.log(md);
}

async function runLeakCheck() {
  const res = await verifyBypassDetectorCatchesLeak();
  console.log(JSON.stringify(res, null, 2));
  if (!res.caught) process.exit(1);
}

async function main() {
  const { command, positional, flags } = parseArgs(process.argv.slice(2));
  if (command === 'scan') {
    await runScan(positional, flags);
    process.exit(0);
  }
  if (command === 'routing-report') {
    await runReport(flags);
    process.exit(0);
  }
  if (command === 'leak-check') {
    await runLeakCheck();
    process.exit(0);
  }
  if (command === 'sign-offline') {
    const out = await buildOfflineSignedBscDemoTx();
    console.log(JSON.stringify(out, null, 2));
    process.exit(0);
  }
  console.log(`Usage:
  node src/cli.mjs scan [preset-or-0xAddress] [--chain bsc-testnet|bsc-mainnet] [--domain https://...] [--sign-offline]
  node src/cli.mjs routing-report [--iterations 3]
  node src/cli.mjs leak-check
  node src/cli.mjs sign-offline`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

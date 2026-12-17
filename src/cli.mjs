import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BSC_NETWORKS,
  buildOfflineSignedBscDemoTx,
  inspectBscTarget,
  resolveScanTarget,
} from './bsc-guard.mjs';
import { SocketBypassMonitor } from './bypass-monitor.mjs';
import {
  closeTunnel,
  createBscViemClient,
  createNymEthersProvider,
  ensureTunnel,
  mixFetch,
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
    const ethersProvider = createNymEthersProvider(network.rpcUrl, network.chainId);
    const viemClient = createBscViemClient({ ...network, fetchFn: mixFetch });
    const result = await inspectBscTarget({
      networkKey: target.networkKey,
      address: target.address,
      domain: target.domain,
      owner: typeof flags.owner === 'string' ? flags.owner : null,
      spender: typeof flags.spender === 'string' ? flags.spender : null,
      fetchImpl: mixFetch,
      ethersProvider,
      viemClient,
    });
    const bypass = monitor.assertNoAppBypass();
    const signedDemo = flags['sign-offline']
      ? await buildOfflineSignedBscDemoTx({ chainId: network.chainId, to: target.address })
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

import { FetchRequest, JsonRpcProvider, keccak256 } from 'ethers';
import { installLeakGuard } from './leak-guard.mjs';

const ROUTED_HOSTS = [
  'api.ipify.org',
  'icanhazip.com',
  'checkip.amazonaws.com',
  'bsc-testnet-dataseed.bnbchain.org',
  'bsc-testnet-rpc.publicnode.com',
  'bsc-dataseed.bnbchain.org',
  'api.shipbastion.com',
];

const NETWORKS = {
  'bsc-testnet': { chainId: 97, rpcUrl: 'https://bsc-testnet-dataseed.bnbchain.org' },
  'bsc-mainnet': { chainId: 56, rpcUrl: 'https://bsc-dataseed.bnbchain.org' },
};

const leakEvents = [];
installLeakGuard({
  globalScope: window,
  routedHosts: ROUTED_HOSTS,
  failClosed: true,
  onLeak: (ev) => leakEvents.push(ev),
});

let tunnelPromise;
let mixModulePromise;

async function loadMixFetch() {
  mixModulePromise ??= import('@nymproject/mix-fetch');
  return mixModulePromise;
}

async function ensureBrowserTunnel(statusEl) {
  if (!tunnelPromise) {
    statusEl.textContent = 'Mixnet: Bootstrapping topology...';
    const started = performance.now();
    tunnelPromise = loadMixFetch()
      .then(async (m) => {
        const qs = new URLSearchParams(window.location.search);
        const gwParam = qs.get('gateway');
        const iprParam = qs.get('ipr');
        const opts = {
          disableCoverTraffic: true,
          disablePoissonTraffic: true,
          connectTimeoutMs: 25_000,
          iprAttemptTimeoutMs: 25_000,
          ...(gwParam === 'auto'
            ? {}
            : { preferredGateway: gwParam || '4i5nf3okg2dxVkSrewkVBpKcpuJoyTTrhiithXaUvu1Y' }),
          ...(iprParam && iprParam !== 'auto' ? { preferredIpr: iprParam } : {}),
        };
        await m.setupMixTunnel(opts);
        statusEl.textContent = `Mixnet: Ready (${Math.round(performance.now() - started)} ms)`;
        statusEl.classList.add('status-ok');
        return m;
      })
      .catch((err) => {
        tunnelPromise = undefined;
        statusEl.textContent = `Mixnet: Error (${err.message})`;
        statusEl.classList.add('status-bad');
        throw err;
      });
  }
  return tunnelPromise;
}

async function init() {
  const statusEl = document.getElementById('tunnel-status');
  const echoOut = document.getElementById('echo-output');
  const scanOut = document.getElementById('scan-output');
  const reportOut = document.getElementById('report-output');

  statusEl.textContent = 'Mixnet: CSP & LeakGuard Armed (Click button to connect)';

  try {
    const r = await window.fetch('./latest-routing-report.json');
    if (r.ok) {
      reportOut.textContent = await r.text();
    } else {
      reportOut.textContent = 'Run `npm run report` locally to generate latest-routing-report.json.';
    }
  } catch {
    reportOut.textContent = 'No cached local report artifact found yet.';
  }

  document.getElementById('btn-echo').addEventListener('click', async () => {
    echoOut.textContent = 'Routing https://api.ipify.org through Nym smolmix-wasm...';
    try {
      const m = await ensureBrowserTunnel(statusEl);
      const t0 = performance.now();
      const resp = await m.mixFetch('https://api.ipify.org', { signal: AbortSignal.timeout(30_000) });
      const ip = (await resp.text()).trim();
      echoOut.textContent = JSON.stringify(
        {
          path: 'mixFetch -> Nym mixnet -> IPR exit',
          exitIp: ip,
          latencyMs: Math.round(performance.now() - t0),
          clearnetLeaksIntercepted: leakEvents.length,
        },
        null,
        2
      );
    } catch (err) {
      echoOut.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById('btn-leak').addEventListener('click', async () => {
    try {
      await window.fetch('https://bsc-dataseed.bnbchain.org');
      echoOut.textContent = 'FAIL: Clearnet fetch unexpectedly succeeded!';
    } catch (err) {
      echoOut.textContent = JSON.stringify(
        {
          expectedTrap: 'BLOCKED_DIRECT_CLEARNET_REQUEST',
          message: err.message,
          cspPolicyActive: true,
          interceptedLeakEvents: leakEvents.length,
        },
        null,
        2
      );
    }
  });

  document.getElementById('btn-scan').addEventListener('click', async () => {
    const netKey = document.getElementById('network').value;
    const addr = document.getElementById('contract').value.trim();
    const domain = document.getElementById('domain').value.trim();
    const cfg = NETWORKS[netKey];
    scanOut.textContent = `Scanning ${addr} on ${netKey} + ${domain} over Nym mixnet...`;

    try {
      const m = await ensureBrowserTunnel(statusEl);
      const req = new FetchRequest(cfg.rpcUrl);
      req.timeout = 25_000;
      req.getUrlFunc = m.mixGetUrl;
      const provider = new JsonRpcProvider(req, cfg.chainId, { staticNetwork: true });

      const t0 = performance.now();
      const blockNumber = await provider.getBlockNumber();
      const codeHex = await provider.getCode(addr);
      const quickRes = domain
        ? await m.mixFetch(`https://api.shipbastion.com/v1/quick-score?url=${encodeURIComponent(domain)}`, {
            headers: { accept: 'application/json' },
            signal: AbortSignal.timeout(30_000),
          })
        : null;

      const domainJson = quickRes ? await quickRes.json() : null;
      scanOut.textContent = JSON.stringify(
        {
          network: netKey,
          chainId: cfg.chainId,
          blockNumber,
          target: addr,
          isContract: Boolean(codeHex && codeHex !== '0x'),
          bytecodeBytes: codeHex && codeHex !== '0x' ? (codeHex.length - 2) / 2 : 0,
          bytecodeKeccak256: codeHex && codeHex !== '0x' ? keccak256(codeHex) : null,
          domainScore: domainJson?.overall?.score ?? null,
          domainGrade: domainJson?.overall?.grade ?? null,
          elapsedMs: Math.round(performance.now() - t0),
          clearnetLeaksIntercepted: leakEvents.length,
        },
        null,
        2
      );
    } catch (err) {
      scanOut.textContent = `Scan failed: ${err.message}`;
    }
  });
}

init();

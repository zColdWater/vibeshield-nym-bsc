import { FetchRequest, JsonRpcProvider } from 'ethers';
import {
  BSC_NETWORKS,
  BSC_PRESETS,
  buildPolicyGatedOfflineBscTx,
  inspectBscTarget,
  resolveScanTarget,
} from '../src/policy.mjs';
import { installLeakGuard } from './leak-guard.mjs';

const ROUTED_HOSTS = [
  'api.ipify.org',
  'icanhazip.com',
  'ifconfig.me',
  'checkip.amazonaws.com',
  'bsc-testnet-dataseed.bnbchain.org',
  'bsc-testnet-rpc.publicnode.com',
  'data-seed-prebsc-1-s1.bnbchain.org',
  'bsc-rpc.publicnode.com',
  'bsc-dataseed.bnbchain.org',
  'api.shipbastion.com',
];

const BROWSER_ECHO_URLS = ['https://icanhazip.com', 'https://api.ipify.org', 'https://ifconfig.me/ip'];
const BROWSER_DOH_ENDPOINTS = [
  'https://8.8.8.8/dns-query',
  'https://1.1.1.1/dns-query',
  'https://9.9.9.9/dns-query',
];

const NYM_PROFILES = {
  ch2: {
    gateway: '5k434EhsMhrsFJVnupQzmjx8bK5qRqBtEhR4pv1EGLdi',
    ipr: 'FesqhBptu1UJRGZVcvqkGxg6MKPjzPSbr5NiUX4hZnA3.3GAMzQ9sBFykV8jV82Bz3U7QYoGrNz2bYoUeofn5BkMK@5k434EhsMhrsFJVnupQzmjx8bK5qRqBtEhR4pv1EGLdi',
  },
  nymte3: {
    gateway: '2xU4CBE6QiiYt6EyBXSALwxkNvM7gqJfjHXaMkjiFmYW',
    ipr: 'EHd4ateeBymST92RBwtDzZRCzUt4wtiyP2zHMmUbSXgA.EzYvbcTnW834VuzsfED1d19GuARLkPKdXMRq8dC3UjBn@2xU4CBE6QiiYt6EyBXSALwxkNvM7gqJfjHXaMkjiFmYW',
  },
  ae1: {
    gateway: '5XjrYTRu5j5npwtMenq5vanVtDBREu3iX5yymS8qxnu9',
    ipr: 'AnSgua8vSzD5Tw6XB5AocTgAS4NCNA4pSuXNsWVjPBEw.CoPyxt8nbgEmWibEtysMkqQkaWJuXUk5DiEyxpkqVHoW@5XjrYTRu5j5npwtMenq5vanVtDBREu3iX5yymS8qxnu9',
  },
  auto: { gateway: undefined, ipr: undefined },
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
let activeProfileKey = null;
let lastScanResult = null;

async function loadMixFetch() {
  mixModulePromise ??= import('@nymproject/mix-fetch');
  return mixModulePromise;
}

async function mixFetchWithRetry(mixFetchFn, url, opts = {}) {
  const { retries = 2, timeoutMs = 30_000, ...init } = opts;
  let lastErr;
  for (let i = 0; i <= retries; i += 1) {
    try {
      return await mixFetchFn(url, {
        ...init,
        signal: init.signal ?? AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

function getTunnelConfig(profileSelect) {
  const qs = new URLSearchParams(window.location.search);
  const gwParam = qs.get('gateway');
  const iprParam = qs.get('ipr');
  if (gwParam || iprParam) {
    return {
      key: `query:${gwParam || 'default'}`,
      preferredGateway: gwParam === 'auto' ? undefined : gwParam || undefined,
      preferredIpr: iprParam === 'auto' ? undefined : iprParam || undefined,
    };
  }
  const key = profileSelect?.value || 'ae1';
  const prof = NYM_PROFILES[key] || NYM_PROFILES.ae1;
  return { key, preferredGateway: prof.gateway, preferredIpr: prof.ipr };
}

async function ensureBrowserTunnel(statusEl, profileSelect) {
  const cfg = getTunnelConfig(profileSelect);
  if (tunnelPromise && activeProfileKey === cfg.key) {
    return tunnelPromise;
  }
  // Note: @nymproject/mix-tunnel WASM supports one tunnel per page session; switching profiles after bootstrap triggers page reload.
  if (tunnelPromise && activeProfileKey && activeProfileKey !== cfg.key) {
    window.location.search = cfg.preferredGateway
      ? `?gateway=${encodeURIComponent(cfg.preferredGateway)}${cfg.preferredIpr ? `&ipr=${encodeURIComponent(cfg.preferredIpr)}` : ''}`
      : '?gateway=auto';
    return tunnelPromise;
  }

  activeProfileKey = cfg.key;
  statusEl.className = 'badge';
  statusEl.textContent = 'Mixnet: Bootstrapping topology...';
  const started = performance.now();

  tunnelPromise = loadMixFetch()
    .then(async (m) => {
      const opts = {
        disableCoverTraffic: true,
        disablePoissonTraffic: true,
        connectTimeoutMs: 25_000,
        iprAttemptTimeoutMs: 25_000,
        dohEndpoints: BROWSER_DOH_ENDPOINTS,
        dnsTimeoutMs: 18_000,
        ...(cfg.preferredGateway ? { preferredGateway: cfg.preferredGateway } : {}),
        ...(cfg.preferredIpr ? { preferredIpr: cfg.preferredIpr } : {}),
      };
      await m.setupMixTunnel(opts);
      statusEl.textContent = `Mixnet: Ready (${Math.round(performance.now() - started)} ms)`;
      statusEl.classList.add('status-ok');
      return m;
    })
    .catch((err) => {
      tunnelPromise = undefined;
      activeProfileKey = null;
      statusEl.textContent = `Mixnet: Error (${err.message})`;
      statusEl.classList.add('status-bad');
      throw err;
    });
  return tunnelPromise;
}

function updateVerdictBadge(badgeEl, policy) {
  badgeEl.className = 'badge';
  if (!policy) {
    badgeEl.textContent = 'Policy: Awaiting Scan';
    return;
  }
  badgeEl.textContent = `Policy: ${policy.verdict} (${policy.policyScore}/100)`;
  if (policy.verdict === 'ALLOW') badgeEl.classList.add('status-ok');
  else if (policy.verdict === 'WARN') badgeEl.classList.add('status-warn');
  else badgeEl.classList.add('status-bad');
}

async function runLiveBrowserScan({ statusEl, profileSelect, verdictBadge, scanOut }) {
  const netKey = document.getElementById('network').value;
  const addr = document.getElementById('contract').value.trim();
  const domain = document.getElementById('domain').value.trim();
  const owner = document.getElementById('owner').value.trim();
  const spender = document.getElementById('spender').value.trim();
  const cfg = BSC_NETWORKS[netKey];
  if (!cfg) throw new Error(`Unsupported network ${netKey}`);

  scanOut.textContent = `Scanning ${addr} on ${netKey}${domain ? ` + ${domain}` : ''} over Nym mixnet...`;
  const m = await ensureBrowserTunnel(statusEl, profileSelect);

  const req = new FetchRequest(cfg.rpcUrl);
  req.timeout = 25_000;
  req.getUrlFunc = async (r, signal) => {
    const ethersError = (message, code) => Object.assign(new Error(message), { code });
    let lastErr;
    for (let attempt = 0; attempt <= 2; attempt += 1) {
      if (signal?.cancelled) throw ethersError('request cancelled', 'CANCELLED');
      const abort = new AbortController();
      let userCancelled = false;
      signal?.addListener(() => {
        userCancelled = true;
        abort.abort(ethersError('request cancelled', 'CANCELLED'));
      });
      const timer = setTimeout(
        () => abort.abort(ethersError('request timed out after 25000 ms', 'TIMEOUT')),
        25_000
      );
      try {
        const res = await m.mixFetch(r.url, {
          method: r.method,
          headers: r.headers,
          body: r.body ?? undefined,
          signal: abort.signal,
        });
        const headers = {};
        res.headers.forEach((value, name) => {
          headers[name] = headers[name] === undefined ? value : `${headers[name]}, ${value}`;
        });
        return {
          statusCode: res.status,
          statusMessage: res.statusText,
          headers,
          body: new Uint8Array(await res.arrayBuffer()),
        };
      } catch (err) {
        lastErr = err;
        if (userCancelled || signal?.cancelled) throw err;
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastErr;
  };
  const provider = new JsonRpcProvider(req, cfg.chainId, { staticNetwork: true });

  const t0 = performance.now();
  const wrappedFetch = (url, opts) => mixFetchWithRetry(m.mixFetch, url, opts);
  const scan = await inspectBscTarget({
    networkKey: netKey,
    address: addr,
    domain: domain || null,
    owner: owner || null,
    spender: spender || null,
    fetchImpl: wrappedFetch,
    ethersProvider: provider,
  });

  lastScanResult = scan;
  updateVerdictBadge(verdictBadge, scan.policy);
  scanOut.textContent = JSON.stringify(
    {
      ...scan,
      elapsedMs: Math.round(performance.now() - t0),
      clearnetLeaksIntercepted: leakEvents.length,
    },
    null,
    2
  );
  return scan;
}

async function init() {
  const statusEl = document.getElementById('tunnel-status');
  const profileSelect = document.getElementById('nym-profile');
  const presetSelect = document.getElementById('preset');
  const networkSelect = document.getElementById('network');
  const contractInput = document.getElementById('contract');
  const domainInput = document.getElementById('domain');
  const spenderInput = document.getElementById('spender');
  const verdictBadge = document.getElementById('verdict-badge');
  const echoOut = document.getElementById('echo-output');
  const scanOut = document.getElementById('scan-output');
  const txOut = document.getElementById('tx-output');
  const reportOut = document.getElementById('report-output');

  statusEl.textContent = 'Mixnet: CSP & LeakGuard Armed (Click button to connect)';

  presetSelect.addEventListener('change', () => {
    const val = presetSelect.value;
    if (val === 'custom') return;
    const resolved = resolveScanTarget({ target: val });
    networkSelect.value = resolved.networkKey;
    contractInput.value = resolved.address;
    domainInput.value = resolved.domain || 'https://shipbastion.com';
    spenderInput.value =
      resolved.networkKey === 'bsc-mainnet'
        ? BSC_PRESETS['pancake-v2'].address
        : BSC_PRESETS['pancake-testnet'].address;
    lastScanResult = null;
    updateVerdictBadge(verdictBadge, null);
  });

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
    echoOut.textContent = 'Routing IP echo lookup through Nym smolmix-wasm...';
    try {
      const m = await ensureBrowserTunnel(statusEl, profileSelect);
      const t0 = performance.now();
      const errors = [];
      let matched = null;
      for (const echoUrl of BROWSER_ECHO_URLS) {
        try {
          const resp = await mixFetchWithRetry(m.mixFetch, echoUrl, { timeoutMs: 28_000, retries: 1 });
          if (resp.ok) {
            matched = { echoUrl, exitIp: (await resp.text()).trim() };
            break;
          }
          errors.push(`${echoUrl}: HTTP ${resp.status}`);
        } catch (e) {
          errors.push(`${echoUrl}: ${e.message}`);
        }
      }
      if (!matched) throw new Error(errors.join('; '));
      echoOut.textContent = JSON.stringify(
        {
          path: 'mixFetch -> Nym mixnet -> IPR exit',
          echoUrl: matched.echoUrl,
          exitIp: matched.exitIp,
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
      await window.fetch('https://bsc-rpc.publicnode.com');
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
    try {
      await runLiveBrowserScan({ statusEl, profileSelect, verdictBadge, scanOut });
    } catch (err) {
      scanOut.textContent = `Scan failed: ${err.message}`;
    }
  });

  document.getElementById('btn-sign').addEventListener('click', async () => {
    const action = document.getElementById('tx-action').value;
    const overrideBlock = document.getElementById('override-block').checked;
    const spender = spenderInput.value.trim();

    try {
      const scan =
        lastScanResult ||
        (await runLiveBrowserScan({ statusEl, profileSelect, verdictBadge, scanOut }));
      const txResult = await buildPolicyGatedOfflineBscTx({
        scanResult: scan,
        action,
        spender: spender || null,
        amountWei: action === 'approve' ? 1_000_000_000_000_000_000n : 0n,
        overrideBlock,
      });
      txOut.textContent = JSON.stringify(txResult, null, 2);
    } catch (err) {
      txOut.textContent = `Policy tx step failed: ${err.message}`;
    }
  });
}

init();

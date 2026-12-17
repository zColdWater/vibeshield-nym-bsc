import { disconnectMixTunnel, mixFetch, mixGetUrl, setupMixTunnel } from '@nymproject/mix-fetch';
import { FetchRequest, JsonRpcProvider } from 'ethers';
import { createPublicClient, http } from 'viem';
import { bsc, bscTestnet } from 'viem/chains';

const IP_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:.]+$/i;

export const DEFAULT_ECHO_URLS = [
  'https://api.ipify.org',
  'https://icanhazip.com',
  'https://checkip.amazonaws.com',
];

export const DEFAULT_VERIFIED_GATEWAYS = [
  '4i5nf3okg2dxVkSrewkVBpKcpuJoyTTrhiithXaUvu1Y',
  'F71XSwstAbp1iciiyHZDGSuXZ1GFxzYtPzPLJ8DGCSor',
];

export const DEFAULT_VERIFIED_IPRS = [
  'mtXqLpCZkncMP92AtMuf7YY1f5MvdsgG3TbFWQnHiR7.9vTQwTN8z4PfoGakGYEYnDnituCe41muykNFADJCvU7B@GTtg1mUX3dYC41FF5551d4pk9DPxycuVURCQMFevfYJa',
  'AAZxhEHECMNaM9pyDjZsuqdFhkgP1ipgAqeWDdKeHSCC.27Eg3yHsgzMsRUVA12bJhC8uEFud7K4CnPLGQAZypSvN@2PBsVbunvBDgSk8ZNpJ5fns5eDKeEjmuDbHq5hXoSH7T',
];

let tunnelPromise;
let eventLoopKeepAlive = null;

/**
 * Initializes the shared `@nymproject/mix-tunnel` singleton at most once per process.
 * Maintains an active timer during async WASM registration so Node 22 does not exit
 * with an unsettled-promise check if a gateway handshake pauses.
 * @param {import('@nymproject/mix-fetch').SetupMixTunnelOpts} [opts]
 * @returns {Promise<{ setupMs: number, gateway: string | 'auto', ipr: string | 'auto' }>}
 */
export function ensureTunnel(opts = {}) {
  if (!tunnelPromise) {
    const gatewayChoice =
      opts.preferredGateway === 'auto'
        ? undefined
        : opts.preferredGateway ?? process.env.NYM_GATEWAY ?? DEFAULT_VERIFIED_GATEWAYS[0];

    const iprChoice =
      opts.preferredIpr === 'auto' ? undefined : opts.preferredIpr ?? process.env.NYM_IPR ?? undefined;

    const mergedOpts = {
      disableCoverTraffic: true,
      disablePoissonTraffic: true,
      connectTimeoutMs: 25_000,
      iprAttemptTimeoutMs: 25_000,
      ...opts,
      ...(gatewayChoice ? { preferredGateway: gatewayChoice } : {}),
      ...(iprChoice ? { preferredIpr: iprChoice } : {}),
    };
    if (opts.preferredGateway === 'auto') delete mergedOpts.preferredGateway;
    if (opts.preferredIpr === 'auto') delete mergedOpts.preferredIpr;

    const startedAt = performance.now();
    if (!eventLoopKeepAlive) {
      eventLoopKeepAlive = setInterval(() => {}, 5_000);
    }
    tunnelPromise = setupMixTunnel(mergedOpts)
      .then(() => ({
        setupMs: Math.round(performance.now() - startedAt),
        gateway: gatewayChoice || 'auto',
        ipr: iprChoice || 'auto',
      }))
      .catch((err) => {
        tunnelPromise = undefined;
        if (eventLoopKeepAlive) {
          clearInterval(eventLoopKeepAlive);
          eventLoopKeepAlive = null;
        }
        throw err;
      });
  }
  return tunnelPromise;
}

/** Disconnects the shared Nym mixnet tunnel and releases event-loop keepalive. */
export async function closeTunnel() {
  try {
    await disconnectMixTunnel();
  } finally {
    tunnelPromise = undefined;
    if (eventLoopKeepAlive) {
      clearInterval(eventLoopKeepAlive);
      eventLoopKeepAlive = null;
    }
  }
}

/**
 * Fetches JSON via any standard `fetch`-compatible transport (`mixFetch` or clearnet `fetch`).
 * Shared across mixnet and baseline comparison callers to avoid transport drift.
 * @param {typeof fetch} fetchImpl
 * @param {string} url
 * @param {{ timeoutMs?: number, headers?: Record<string, string>, method?: string, body?: string }} [opts]
 */
export async function fetchJsonWith(fetchImpl, url, opts = {}) {
  const { timeoutMs = 30_000, headers = {}, method = 'GET', body } = opts;
  const response = await fetchImpl(url, {
    method,
    headers: { accept: 'application/json', ...headers },
    body,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: response.status, ok: response.ok, text, json };
}

/**
 * Creates an `ethers` v6 `JsonRpcProvider` whose RPC requests route via `mixGetUrl`
 * with `staticNetwork: true` so startup does not add extra round-trips.
 * @param {string} rpcUrl
 * @param {number} chainId
 * @param {number} [timeoutMs]
 */
export function createNymEthersProvider(rpcUrl, chainId, timeoutMs = 30_000) {
  const request = new FetchRequest(rpcUrl);
  request.timeout = timeoutMs;
  request.getUrlFunc = mixGetUrl;
  return new JsonRpcProvider(request, chainId, { staticNetwork: true, cacheTimeout: -1 });
}

/**
 * Creates a clearnet baseline `ethers` v6 `JsonRpcProvider` strictly for latency benchmarking.
 * @param {string} rpcUrl
 * @param {number} chainId
 * @param {number} [timeoutMs]
 */
export function createDirectEthersProvider(rpcUrl, chainId, timeoutMs = 15_000) {
  const request = new FetchRequest(rpcUrl);
  request.timeout = timeoutMs;
  return new JsonRpcProvider(request, chainId, { staticNetwork: true, cacheTimeout: -1 });
}

/**
 * Creates a `viem` PublicClient for BSC Mainnet (56) or Testnet (97) using an explicit `fetchFn`.
 * @param {{ chainId: number, rpcUrl: string, fetchFn?: typeof fetch, timeoutMs?: number }} cfg
 */
export function createBscViemClient({ chainId, rpcUrl, fetchFn = mixFetch, timeoutMs = 30_000 }) {
  const chain = chainId === 97 ? bscTestnet : bsc;
  return createPublicClient({
    chain,
    cacheTime: 0,
    transport: http(rpcUrl, { fetchFn, timeout: timeoutMs, retryCount: 0 }),
  });
}

/**
 * Queries public IP echo services through the supplied `fetch`-compatible transport.
 * @param {typeof fetch} fetchImpl
 * @param {string[]} [echoUrls]
 */
export async function probeSourceIp(fetchImpl, echoUrls = DEFAULT_ECHO_URLS) {
  const errors = [];
  for (const url of echoUrls) {
    try {
      const started = performance.now();
      const response = await fetchImpl(url, { signal: AbortSignal.timeout(25_000) });
      if (!response.ok) {
        errors.push(`${url}: HTTP ${response.status}`);
        continue;
      }
      const ip = (await response.text()).trim();
      if (!IP_REGEX.test(ip)) {
        errors.push(`${url}: non-IP payload "${ip.slice(0, 48)}"`);
        continue;
      }
      return { url, ip, latencyMs: Math.round(performance.now() - started) };
    } catch (err) {
      errors.push(`${url}: ${err.message}`);
    }
  }
  throw new Error(`All IP echo services failed (${errors.join('; ')})`);
}

/** Fully redacts direct client IPs in published reports per Nym Routing Report hygiene rules. */
export function redactClientIp(ip) {
  if (!ip) return 'REDACTED';
  return 'REDACTED (direct IP verified != Nym exit IP)';
}

export { mixFetch, mixGetUrl };

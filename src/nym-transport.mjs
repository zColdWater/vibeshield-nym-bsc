import { disconnectMixTunnel, mixFetch, mixGetUrl, setupMixTunnel } from '@nymproject/mix-fetch';
import { FetchRequest, JsonRpcProvider } from 'ethers';
import { createPublicClient, http } from 'viem';
import { bsc, bscTestnet } from 'viem/chains';
import { fetchJsonWith } from './policy.mjs';

const IP_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:.]+$/i;

export const DEFAULT_ECHO_URLS = [
  'https://icanhazip.com',
  'https://api.ipify.org',
];

export const DEFAULT_DOH_ENDPOINTS = [
  'https://8.8.8.8/dns-query',
  'https://1.1.1.1/dns-query',
  'https://9.9.9.9/dns-query',
];

export const DEFAULT_VERIFIED_GATEWAYS = [
  '5XjrYTRu5j5npwtMenq5vanVtDBREu3iX5yymS8qxnu9',
  '5k434EhsMhrsFJVnupQzmjx8bK5qRqBtEhR4pv1EGLdi',
  '2xU4CBE6QiiYt6EyBXSALwxkNvM7gqJfjHXaMkjiFmYW',
];

export const DEFAULT_VERIFIED_IPRS = [
  'AnSgua8vSzD5Tw6XB5AocTgAS4NCNA4pSuXNsWVjPBEw.CoPyxt8nbgEmWibEtysMkqQkaWJuXUk5DiEyxpkqVHoW@5XjrYTRu5j5npwtMenq5vanVtDBREu3iX5yymS8qxnu9',
  'FesqhBptu1UJRGZVcvqkGxg6MKPjzPSbr5NiUX4hZnA3.3GAMzQ9sBFykV8jV82Bz3U7QYoGrNz2bYoUeofn5BkMK@5k434EhsMhrsFJVnupQzmjx8bK5qRqBtEhR4pv1EGLdi',
  'EHd4ateeBymST92RBwtDzZRCzUt4wtiyP2zHMmUbSXgA.EzYvbcTnW834VuzsfED1d19GuARLkPKdXMRq8dC3UjBn@2xU4CBE6QiiYt6EyBXSALwxkNvM7gqJfjHXaMkjiFmYW',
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
      opts.preferredIpr === 'auto'
        ? undefined
        : opts.preferredIpr ??
          process.env.NYM_IPR ??
          (gatewayChoice === DEFAULT_VERIFIED_GATEWAYS[0] ? DEFAULT_VERIFIED_IPRS[0] : undefined);

    const mergedOpts = {
      disableCoverTraffic: true,
      disablePoissonTraffic: true,
      connectTimeoutMs: 25_000,
      iprAttemptTimeoutMs: 25_000,
      dohEndpoints: DEFAULT_DOH_ENDPOINTS,
      dnsTimeoutMs: 18_000,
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
 * Retries transient Nym mixFetch failures caused by Sphinx packet drops on cold TLS handshakes.
 * @param {string} url
 * @param {RequestInit & { retries?: number, timeoutMs?: number }} [opts]
 */
export async function mixFetchWithRetry(url, opts = {}) {
  const { retries = 2, timeoutMs = 40_000, ...init } = opts;
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      return await mixFetch(url, {
        ...init,
        signal: init.signal ?? AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

/**
 * Retries transient ethers JSON-RPC timeouts over Nym using an isolated per-attempt AbortController
 * so a single timed-out attempt does not permanently poison ethers' FetchCancelSignal.
 * @param {import('ethers').FetchRequest} req
 * @param {import('ethers').FetchCancelSignal} [cancelSignal]
 * @param {number} [retries]
 */
export async function mixGetUrlWithRetry(req, cancelSignal, retries = 2) {
  const ethersError = (message, code) => Object.assign(new Error(message), { code });
  if (cancelSignal?.cancelled) throw ethersError('request cancelled', 'CANCELLED');
  const protocol = req.url.split(':')[0].toLowerCase();
  if (protocol !== 'https' && req.credentials && !req.allowInsecureAuthentication) {
    throw ethersError('insecure authorized connections unsupported', 'UNSUPPORTED_OPERATION');
  }
  const perAttemptMs = Math.min(req.timeout || 25_000, 28_000);
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    if (cancelSignal?.cancelled) throw ethersError('request cancelled', 'CANCELLED');
    const abort = new AbortController();
    let userCancelled = false;
    cancelSignal?.addListener(() => {
      userCancelled = true;
      abort.abort(ethersError('request cancelled', 'CANCELLED'));
    });
    const timer = setTimeout(
      () => abort.abort(ethersError(`request timed out after ${perAttemptMs} ms`, 'TIMEOUT')),
      perAttemptMs
    );
    try {
      const res = await mixFetch(req.url, {
        method: req.method,
        headers: req.headers,
        body: req.body ?? undefined,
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
      if (userCancelled || cancelSignal?.cancelled) throw err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr;
}

export { fetchJsonWith };

/**
 * Creates an `ethers` v6 `JsonRpcProvider` whose RPC requests route via `mixGetUrlWithRetry`
 * with `staticNetwork: true` so startup does not add extra round-trips.
 * @param {string} rpcUrl
 * @param {number} chainId
 * @param {number} [timeoutMs]
 */
export function createNymEthersProvider(rpcUrl, chainId, timeoutMs = 25_000) {
  const request = new FetchRequest(rpcUrl);
  request.timeout = timeoutMs;
  request.getUrlFunc = (req, signal) => mixGetUrlWithRetry(req, signal, 2);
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
export function createBscViemClient({
  chainId,
  rpcUrl,
  fetchFn = mixFetchWithRetry,
  timeoutMs = 40_000,
}) {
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
export async function probeSourceIp(fetchImpl, echoUrls = DEFAULT_ECHO_URLS, timeoutMs = 22_000) {
  const errors = [];
  for (const url of echoUrls) {
    try {
      const started = performance.now();
      const response = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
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

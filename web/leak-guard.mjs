/**
 * Browser/WebView leak guard for Nym mixnet enforcement.
 * Wraps `fetch` and `XMLHttpRequest.prototype.open` on startup so any accidental
 * clearnet request to a host reserved for Nym mixnet routing is logged and (when
 * `failClosed: true`) thrown before leaving JS.
 * @param {{ globalScope?: typeof globalThis, routedHosts: string[], failClosed?: boolean, onLeak?: (ev: { url: string, host: string, transport: string, timestamp: string }) => void }} opts
 */
export function installLeakGuard({
  globalScope = globalThis,
  routedHosts,
  failClosed = true,
  onLeak,
} = {}) {
  const hostSet = new Set((routedHosts || []).map((h) => String(h).toLowerCase()));
  const events = [];

  const checkUrl = (rawUrl, transport) => {
    const baseHref = globalScope.location?.href ?? 'https://localhost/';
    let parsed;
    try {
      parsed = new URL(String(rawUrl), baseHref);
    } catch {
      return;
    }
    const hostname = parsed.hostname.toLowerCase();
    if (!hostSet.has(hostname)) return;

    const event = {
      url: parsed.href,
      host: hostname,
      transport,
      timestamp: new Date().toISOString(),
    };
    events.push(event);
    console.error('nym leak guard: direct request to routed host', event.url);
    if (typeof onLeak === 'function') onLeak(event);
    if (failClosed) {
      throw new Error(`nym leak guard blocked direct ${transport} request to ${event.host}`);
    }
  };

  const nativeFetch = globalScope.fetch;
  if (typeof nativeFetch === 'function') {
    globalScope.fetch = function guardedFetch(input, init) {
      const url = typeof Request !== 'undefined' && input instanceof Request ? input.url : String(input);
      checkUrl(url, 'fetch');
      return nativeFetch.call(this, input, init);
    };
  }

  let nativeXhrOpen = null;
  if (globalScope.XMLHttpRequest?.prototype?.open) {
    nativeXhrOpen = globalScope.XMLHttpRequest.prototype.open;
    globalScope.XMLHttpRequest.prototype.open = function guardedXhrOpen(method, url, ...rest) {
      checkUrl(url, 'xhr');
      return nativeXhrOpen.call(this, method, url, ...rest);
    };
  }

  return {
    getEvents: () => [...events],
    restore: () => {
      if (nativeFetch) globalScope.fetch = nativeFetch;
      if (nativeXhrOpen && globalScope.XMLHttpRequest?.prototype) {
        globalScope.XMLHttpRequest.prototype.open = nativeXhrOpen;
      }
    },
  };
}

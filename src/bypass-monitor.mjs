import dc from 'node:diagnostics_channel';

/**
 * Checks whether the current Node.js runtime emits all HTTP/HTTPS/WebSocket
 * sockets onto `net.client.socket` (requires Node 22.17+, 24.2+, or 25+).
 * @param {string} [nodeVersion]
 * @returns {boolean}
 */
export function supportsSocketChannel(nodeVersion = process.versions.node) {
  const [major, minor] = String(nodeVersion).split('.').map(Number);
  if (major === 22) return minor >= 17;
  if (major === 24) return minor >= 2;
  return major >= 25;
}

/**
 * Tracks all outbound TCP (and optional UDP) socket creation attempts across
 * `'setup'`, `'app'`, and `'baseline'` phases so any clearnet bypass during
 * mixnet execution fails closed.
 */
export class SocketBypassMonitor {
  constructor({ allowTunnelHostsAfterSetup = true } = {}) {
    this.allowTunnelHostsAfterSetup = allowTunnelHostsAfterSetup;
    this.phase = 'setup';
    this.connections = [];
    this.udpSockets = [];
    this._subscribed = false;
    this._onTcpSocket = this._handleTcpSocket.bind(this);
    this._onUdpSocket = this._handleUdpSocket.bind(this);
  }

  /** Starts subscribing to Node diagnostics channels before tunnel bring-up. */
  start() {
    if (!supportsSocketChannel()) {
      throw new Error(
        `Node.js ${process.versions.node} does not emit full net.client.socket telemetry (need 22.17.0+, 24.2.0+, or 25+).`
      );
    }
    if (this._subscribed) return;
    dc.subscribe('net.client.socket', this._onTcpSocket);
    try {
      dc.subscribe('udp.socket', this._onUdpSocket);
    } catch {
      // Older Node 22 builds may not expose udp.socket; TCP channel remains primary.
    }
    this._subscribed = true;
  }

  /** Detaches diagnostics channel listeners. */
  stop() {
    if (!this._subscribed) return;
    dc.unsubscribe('net.client.socket', this._onTcpSocket);
    try {
      dc.unsubscribe('udp.socket', this._onUdpSocket);
    } catch {
      // Ignore if not subscribed.
    }
    this._subscribed = false;
  }

  /** Updates the attribution phase (`'setup'`, `'app'`, or `'baseline'`). */
  setPhase(phase) {
    if (!['setup', 'app', 'baseline'].includes(phase)) {
      throw new Error(`Invalid SocketBypassMonitor phase: ${phase}`);
    }
    this.phase = phase;
  }

  _handleTcpSocket({ socket }) {
    const openedIn = this.phase;
    let resolvedHost;
    let recorded = false;
    socket.once('lookup', (_err, _addr, _family, hostname) => {
      if (hostname) resolvedHost = hostname;
    });
    socket.on('connectionAttempt', (ip, port) => {
      if (recorded) return;
      recorded = true;
      this.connections.push({
        phase: openedIn,
        host: resolvedHost ?? ip,
        port,
        hasHostname: Boolean(resolvedHost),
        timestampMs: Math.round(performance.now()),
      });
    });
  }

  _handleUdpSocket() {
    this.udpSockets.push({ phase: this.phase, timestampMs: Math.round(performance.now()) });
  }

  /** Summarizes socket telemetry and flags any unexpected `'app'` host connections. */
  summary() {
    const tunnelHosts = new Set(
      this.connections.filter((c) => c.phase === 'setup').map((c) => `${c.host}:${c.port}`)
    );
    const tunnelHostNames = new Set(
      this.connections.filter((c) => c.phase === 'setup').map((c) => c.host)
    );
    const appConnections = this.connections.filter((c) => c.phase === 'app');
    const baselineConnections = this.connections.filter((c) => c.phase === 'baseline');
    const bypassConnections = appConnections.filter((c) =>
      this.allowTunnelHostsAfterSetup ? !tunnelHostNames.has(c.host) : !tunnelHosts.has(`${c.host}:${c.port}`)
    );
    const appUdp = this.udpSockets.filter((u) => u.phase === 'app');

    const byHostPhase = new Map();
    for (const c of this.connections) {
      const key = `${c.host}:${c.port} (${c.phase})`;
      byHostPhase.set(key, (byHostPhase.get(key) ?? 0) + 1);
    }

    return {
      nodeVersion: process.versions.node,
      tunnelHosts: [...tunnelHosts],
      countsByHostPhase: Object.fromEntries(byHostPhase.entries()),
      appConnectionCount: appConnections.length,
      baselineConnectionCount: baselineConnections.length,
      bypassHosts: [...new Set(bypassConnections.map((c) => `${c.host}:${c.port}`))],
      appUdpCount: appUdp.length,
      passed: bypassConnections.length === 0 && appUdp.length === 0,
      limits:
        'Node net.client.socket sees new TCP socket attempts in this thread; tunnel hosts observed during setup remain allowlisted for topology refresh; pooled/reused sockets, child processes, and OS getaddrinfo calls are outside net.client.socket.',
    };
  }

  /** Throws a detailed error if any `'app'` phase socket bypassed the mixnet. */
  assertNoAppBypass() {
    const s = this.summary();
    if (!s.passed) {
      throw new Error(
        `ROUTING BYPASS DETECTED during app phase: tcp=[${s.bypassHosts.join(', ')}] udp=${s.appUdpCount}`
      );
    }
    return s;
  }
}

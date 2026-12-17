import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  BSC_PRESETS,
  buildOfflineSignedBscDemoTx,
  evaluateSecurityPolicy,
  inspectBscTarget,
  resolveScanTarget,
} from '../src/bsc-guard.mjs';
import { SocketBypassMonitor, supportsSocketChannel } from '../src/bypass-monitor.mjs';
import { createCspStaticServer, STRICT_CSP_HEADER } from '../src/server.mjs';
import { redactClientIp } from '../src/nym-transport.mjs';
import { formatRoutingReportMarkdown, median } from '../src/routing-report.mjs';
import { installLeakGuard } from '../web/leak-guard.mjs';

test('supportsSocketChannel detects supported Node.js versions accurately', () => {
  assert.equal(supportsSocketChannel('22.18.0'), true);
  assert.equal(supportsSocketChannel('22.16.9'), false);
  assert.equal(supportsSocketChannel('24.2.0'), true);
  assert.equal(supportsSocketChannel('24.1.0'), false);
  assert.equal(supportsSocketChannel('25.0.0'), true);
});

test('SocketBypassMonitor fails closed when a direct TCP socket connects during app phase', async () => {
  const localServer = http.createServer((_req, res) => {
    res.writeHead(200);
    res.end('ok');
  });
  await new Promise((resolve) => localServer.listen(0, '127.0.0.1', resolve));
  const { port } = localServer.address();

  const monitor = new SocketBypassMonitor();
  monitor.start();
  try {
    monitor.setPhase('app');
    const resp = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(resp.status, 200);

    const summary = monitor.summary();
    assert.equal(summary.passed, false);
    assert.ok(summary.bypassHosts.includes(`127.0.0.1:${port}`));
    assert.throws(() => monitor.assertNoAppBypass(), /ROUTING BYPASS DETECTED/);
  } finally {
    monitor.stop();
    await new Promise((resolve) => localServer.close(resolve));
  }
});

test('SocketBypassMonitor permits setup tunnel hosts while rejecting other app hosts', () => {
  const monitor = new SocketBypassMonitor();
  monitor.connections.push({ phase: 'setup', host: 'validator.nymtech.net', port: 443 });
  monitor.connections.push({ phase: 'setup', host: 'gw.example.net', port: 9001 });
  monitor.connections.push({ phase: 'app', host: 'validator.nymtech.net', port: 443 });
  monitor.connections.push({ phase: 'baseline', host: 'bsc-dataseed.bnbchain.org', port: 443 });

  const cleanSummary = monitor.summary();
  assert.equal(cleanSummary.passed, true);
  assert.deepEqual(cleanSummary.bypassHosts, []);

  monitor.connections.push({ phase: 'app', host: 'bsc-dataseed.bnbchain.org', port: 443 });
  const leakySummary = monitor.summary();
  assert.equal(leakySummary.passed, false);
  assert.deepEqual(leakySummary.bypassHosts, ['bsc-dataseed.bnbchain.org:443']);
});

test('installLeakGuard blocks clearnet fetch and XHR to Nym-routed hosts', async () => {
  const scope = {
    location: { href: 'https://app.example.local/' },
    fetch: async () => ({ status: 200 }),
    XMLHttpRequest: { prototype: { open: () => {} } },
  };
  const caught = [];
  const guard = installLeakGuard({
    globalScope: scope,
    routedHosts: ['bsc-dataseed.bnbchain.org', 'api.shipbastion.com'],
    failClosed: true,
    onLeak: (ev) => caught.push(ev),
  });

  await assert.rejects(
    async () => scope.fetch('https://bsc-dataseed.bnbchain.org/'),
    /nym leak guard blocked direct fetch request/
  );
  assert.throws(
    () => scope.XMLHttpRequest.prototype.open('GET', 'https://api.shipbastion.com/v1/quick-score'),
    /nym leak guard blocked direct xhr request/
  );
  // Allowed local self call passes
  const okRes = await scope.fetch('/latest-routing-report.json');
  assert.equal(okRes.status, 200);
  assert.equal(caught.length, 2);
  guard.restore();
});

test('BSC security policy and inspector block EOA, unlimited allowance, and critical domain risk', async () => {
  assert.equal(resolveScanTarget({ target: 'usdt' }).address, BSC_PRESETS.usdt.address);
  assert.equal(
    evaluateSecurityPolicy({
      isContract: true,
      proxyImplementation: null,
      unlimitedAllowance: false,
      domainSecurity: { overallScore: 85, grade: 'B', criticalIssues: 0 },
    }).verdict,
    'ALLOW'
  );
  const blocked = evaluateSecurityPolicy({
    isContract: false,
    proxyImplementation: null,
    unlimitedAllowance: true,
    domainSecurity: { overallScore: 30, grade: 'F', criticalIssues: 2 },
  });
  assert.equal(blocked.verdict, 'BLOCK');
  assert.ok(blocked.findings.some((f) => f.code === 'EOA_TARGET_NO_BYTECODE'));
  assert.ok(blocked.findings.some((f) => f.code === 'UNLIMITED_BEP20_ALLOWANCE'));
  assert.ok(blocked.findings.some((f) => f.code === 'DOMAIN_CRITICAL_SECURITY_ISSUES'));

  const mockProvider = {
    getBlockNumber: async () => 148950000,
    getCode: async () => '0x6080604052',
    getStorage: async () => '0x' + '0'.repeat(64),
  };
  const mockViem = {
    getGasPrice: async () => 1_000_000_000n,
    readContract: async ({ functionName }) =>
      functionName === 'symbol'
        ? 'WBNB'
        : functionName === 'decimals'
          ? 18
          : functionName === 'totalSupply'
            ? 1000n
            : functionName === 'name'
              ? 'Wrapped BNB'
              : 10n ** 60n,
  };
  const mockFetch = async () =>
    new Response(
      JSON.stringify({ ok: true, domain: 'example.com', overall: { score: 82, grade: 'B' }, criticalIssues: 0 }),
      { status: 200 }
    );

  const inspected = await inspectBscTarget({
    networkKey: 'bsc-testnet',
    address: BSC_PRESETS['wbnb-testnet'].address,
    domain: 'https://example.com',
    owner: '0x1111111111111111111111111111111111111111',
    spender: '0x2222222222222222222222222222222222222222',
    fetchImpl: mockFetch,
    ethersProvider: mockProvider,
    viemClient: mockViem,
  });
  assert.equal(inspected.token.symbol, 'WBNB');
  assert.equal(inspected.policy.verdict, 'BLOCK');

  const signed = await buildOfflineSignedBscDemoTx();
  assert.equal(signed.signatureVerified, true);
  assert.equal(signed.chainId, 97);
});

test('RoutingReport formatting redacts direct IP and CSP server enforces strict directives', async () => {
  assert.equal(median([110, 900, 320]), 320);
  assert.equal(redactClientIp('203.0.113.7'), 'REDACTED (direct IP verified != Nym exit IP)');
  assert.equal(STRICT_CSP_HEADER.includes('https://validator.nymtech.net'), true);
  assert.equal(STRICT_CSP_HEADER.includes('bsc-dataseed'), false);

  const md = formatRoutingReportMarkdown({
    generatedAt: '2026-12-17T06:00:00Z',
    nodeVersion: '22.18.0',
    tunnelSetupMs: 12000,
    iterations: 3,
    passed: true,
    outboundFlows: [{ flow: 'BSC RPC', destination: 'https://bsc-dataseed.bnbchain.org', route: 'mixnet', reason: '' }],
    sourceIp: { echoUrl: 'https://api.ipify.org', mixnetIp: '185.46.70.123', directIpRedacted: 'REDACTED (198.x.x.1)', differ: true },
    bypassCheck: { countsByHostPhase: { 'validator.nymtech.net:443 (setup)': 2 }, passed: true, bypassHosts: [], appUdpCount: 0, limits: 'limit text' },
    leakSelfTestPassed: true,
    latencyBenchmarks: [{ flow: 'BSC Mainnet', mixnetMedianMs: 750, mixnetRunsMs: [1200, 750, 710], directMedianMs: 110, directRunsMs: [120, 110, 105] }],
    sampleScan: { network: { name: 'BSC Testnet', chainId: 97 }, blockNumber: 1, target: { address: '0x00', bytecodeBytes: 10 }, token: { symbol: 'WBNB' }, domainSecurity: { overallScore: 83, grade: 'B', criticalIssues: 0 }, policy: { verdict: 'ALLOW', policyScore: 90 } },
  });
  assert.ok(md.includes('185.46.70.123'));
  assert.ok(md.includes('REDACTED (198.x.x.1)'));

  const server = createCspStaticServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const res = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(res.status, 200);
    assert.ok((res.headers.get('content-security-policy') || '').includes("worker-src 'self' blob:"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

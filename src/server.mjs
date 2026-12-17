import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = join(ROOT, 'docs');

export const STRICT_CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "connect-src 'self' wss: https://validator.nymtech.net",
  "worker-src 'self' blob:",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'self'",
].join('; ');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

/**
 * Serves the static browser bundle under strict Nym CSP headers with zero
 * server-side proxy endpoints to external RPCs or APIs.
 */
export function createCspStaticServer({ docsDir = DOCS } = {}) {
  return createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    if (reqUrl.pathname === '/health') {
      res.writeHead(200, { 'content-type': 'application/json', 'content-security-policy': STRICT_CSP_HEADER });
      res.end(JSON.stringify({ ok: true, csp: STRICT_CSP_HEADER }));
      return;
    }

    const rel = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.replace(/^\/+/, '');
    const candidate = resolve(docsDir, rel);
    if (!candidate.startsWith(resolve(docsDir)) || !existsSync(candidate)) {
      res.writeHead(404, { 'content-type': 'text/plain', 'content-security-policy': STRICT_CSP_HEADER });
      res.end('Not Found');
      return;
    }

    const ext = extname(candidate);
    res.writeHead(200, {
      'content-type': MIME_TYPES[ext] || 'application/octet-stream',
      'content-security-policy': STRICT_CSP_HEADER,
      'x-content-type-options': 'nosniff',
    });
    res.end(readFileSync(candidate));
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 4330);
  const host = process.env.HOST || '127.0.0.1';
  const server = createCspStaticServer();
  server.listen(port, host, () => {
    console.log(`VibeShield x Nym CSP server listening at http://${host}:${port}`);
  });
}

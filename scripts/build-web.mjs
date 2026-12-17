import { copyFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = join(ROOT, 'docs');

mkdirSync(DOCS, { recursive: true });
copyFileSync(join(ROOT, 'web', 'index.html'), join(DOCS, 'index.html'));

const optionalArtifacts = [
  [join(ROOT, 'reports', 'latest-routing-report.json'), join(DOCS, 'latest-routing-report.json')],
  [join(ROOT, 'ROUTING_REPORT.md'), join(DOCS, 'ROUTING_REPORT.md')],
];
for (const [src, dest] of optionalArtifacts) {
  if (existsSync(src)) copyFileSync(src, dest);
}

await esbuild.build({
  entryPoints: [join(ROOT, 'web', 'browser-app.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  minify: false,
  outfile: join(DOCS, 'app.bundle.js'),
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

console.log('Built static CSP-protected Nym browser bundle into docs/app.bundle.js');

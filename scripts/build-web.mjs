import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = join(ROOT, 'docs');
const ASSETS = join(DOCS, 'assets');
const CHUNK_COUNT = 10;

mkdirSync(DOCS, { recursive: true });
writeFileSync(join(DOCS, '.nojekyll'), '', 'utf8');
rmSync(ASSETS, { recursive: true, force: true });
mkdirSync(ASSETS, { recursive: true });

copyFileSync(join(ROOT, 'web', 'index.html'), join(DOCS, 'index.html'));

const optionalArtifacts = [
  [join(ROOT, 'reports', 'latest-routing-report.json'), join(DOCS, 'latest-routing-report.json')],
  [join(ROOT, 'ROUTING_REPORT.md'), join(DOCS, 'ROUTING_REPORT.md')],
];
for (const [src, dest] of optionalArtifacts) {
  if (existsSync(src)) copyFileSync(src, dest);
}

const bundlePath = join(DOCS, 'app.bundle.js');

await esbuild.build({
  entryPoints: [join(ROOT, 'web', 'browser-app.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  minify: true,
  outfile: bundlePath,
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

// Externalize the 18 MB base64-inlined Nym smolmix WASM WebWorker into 10 static same-origin chunks
// so browser page load stays ~250 KB under strict CSP (connect-src 'self' + worker-src 'self' blob:)
// and GitHub pushes stay comfortably fast over narrow links.
let code = readFileSync(bundlePath, 'utf8');
const workerB64Marker = 'Lyogcm9sbHVwLXBsdWdpbi13ZWItd29ya2VyLWxvYWRlci';
const markerIdx = code.indexOf(workerB64Marker);
if (markerIdx === -1) {
  throw new Error('Could not locate smolmix base64 WorkerFactory in built docs/app.bundle.js');
}
const quoteChar = code[markerIdx - 1];
if (quoteChar !== '"' && quoteChar !== "'") {
  throw new Error(`Unexpected quote char before worker payload: ${quoteChar}`);
}
const b64End = code.indexOf(quoteChar, markerIdx);
const callEnd = code.indexOf(')', b64End);
const assignStart = Math.max(code.lastIndexOf(';', markerIdx), code.lastIndexOf(',', markerIdx), code.lastIndexOf('{', markerIdx)) + 1;
const assignSlice = code.slice(assignStart, markerIdx - 1);
const eqIdx = assignSlice.indexOf('=');
if (eqIdx === -1 || b64End === -1 || callEnd === -1) {
  throw new Error(`Could not parse WorkerFactory assignment near: ${assignSlice}`);
}
const factoryVar = assignSlice.slice(0, eqIdx).trim();
const base64Payload = code.slice(markerIdx, b64End);
const decodedWorker = Buffer.from(base64Payload, 'base64').toString('latin1');
const bodyStart = decodedWorker.indexOf('\n', 10) + 1;
const workerBody = decodedWorker.slice(bodyStart).replace(/\/\/# sourceMappingURL=.*\n?/g, '');

const chunkLen = Math.ceil(workerBody.length / CHUNK_COUNT);
for (let i = 0; i < CHUNK_COUNT; i += 1) {
  const partName = `smolmix-worker.part-${String(i).padStart(2, '0')}.js`;
  writeFileSync(join(ASSETS, partName), workerBody.slice(i * chunkLen, (i + 1) * chunkLen), 'latin1');
}

const loaderReplacement =
  `${factoryVar}=async(o)=>{globalThis.__nymWorkerUrl=globalThis.__nymWorkerUrl||(async()=>{const p=await Promise.all(Array.from({length:${CHUNK_COUNT}},(_,i)=>window.fetch('./assets/smolmix-worker.part-'+String(i).padStart(2,'0')+'.js').then(r=>{if(!r.ok)throw new Error('Nym worker chunk '+i+' HTTP '+r.status);return r.text()})));return URL.createObjectURL(new Blob(p,{type:'application/javascript'}))})();return new Worker(await globalThis.__nymWorkerUrl,o)}`;

code = code.slice(0, assignStart) + loaderReplacement + code.slice(callEnd + 1);

const newWorkerToken = `new ${factoryVar}`;
const nwIdx = code.indexOf(newWorkerToken);
if (nwIdx === -1) {
  throw new Error(`Could not locate new ${factoryVar} call site in docs/app.bundle.js`);
}
const asyncExprStart = code.lastIndexOf('async()=>new Promise(', nwIdx);
if (asyncExprStart === -1) {
  throw new Error(`Could not locate async createWorker arrow expression before ${newWorkerToken}`);
}
const cwChunk = code.slice(asyncExprStart, nwIdx + 400);
const cwMatch = cwChunk.match(
  new RegExp(
    `^async\\(\\)=>new Promise\\(\\(([A-Za-z0-9_$]+),([A-Za-z0-9_$]+)\\)=>\\{(?:let|const|var)\\s+([A-Za-z0-9_$]+)=new ${factoryVar}(?:\\(\\))?;([\\s\\S]*?\\{once:!0\\}\\))\\}\\)`
  )
);
if (!cwMatch) {
  throw new Error(`Could not match createWorker wrapper near: ${cwChunk.slice(0, 220)}`);
}
const [, resVar, rejVar, wVar, innerBody] = cwMatch;
const asyncWorkerInit = `async()=>{let ${wVar}=await ${factoryVar}();return new Promise((${resVar},${rejVar})=>{${innerBody}})}`;
code = code.slice(0, asyncExprStart) + asyncWorkerInit + code.slice(asyncExprStart + cwMatch[0].length);

writeFileSync(bundlePath, code, 'utf8');
console.log(
  `Built CSP-protected Nym bundle into docs/app.bundle.js (${Math.round(code.length / 1024)} KB) + ${CHUNK_COUNT} worker chunks in docs/assets/`
);

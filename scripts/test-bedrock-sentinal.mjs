import { build } from 'esbuild';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const inputPath = process.argv[2] ?? 'C:/Users/DELL 3400/OneDrive/Desktop/sentinal.txt';
const outfile = path.resolve('deploy/bedrock-test.mjs');
await build({ entryPoints: ['services/shared/bedrock.ts'], bundle: true, platform: 'node', target: 'node22', format: 'esm', outfile, banner: { js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);" } });
const { assessLog, sampleLog } = await import(pathToFileURL(outfile).href);
const content = await readFile(inputPath, 'utf8');
const assessment = await assessLog({ content, facts: { fileBytes: Buffer.byteLength(content), source: 'sentinal.txt', purpose: 'format identification and bounded security assessment test' } });
console.log(JSON.stringify({ inputBytes: Buffer.byteLength(content), sample: sampleLog(content), assessment: { ...assessment, requestId: assessment.requestId ? '[present]' : undefined } }, null, 2));

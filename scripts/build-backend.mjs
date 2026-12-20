import { build } from 'esbuild';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

// SDK dependencies can use CommonJS require even inside an ESM bundle.
// Supply Node's real require before those dependencies initialize.
for (const service of ['api', 'processor']) {
  const outfile = path.resolve(`deploy/${service}/index.mjs`);
  await build({
    entryPoints: [`services/${service}/src/handler.ts`], outfile,
    bundle: true, platform: 'node', target: 'node22', format: 'esm',
    banner: { js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);" },
  });
  const event = service === 'api' ? { requestContext: { http: { method: 'OPTIONS' } } } : { Records: [] };
  const check = spawnSync(process.execPath, ['--input-type=module', '-e',
    `const { handler } = await import(${JSON.stringify(pathToFileURL(outfile).href)}); const result = await handler(${JSON.stringify(event)}); if (${service === 'api' ? 'result.statusCode !== 204' : 'result.recordCount !== 0'}) throw new Error('Bundle smoke test failed');`,
  ], { encoding: 'utf8' });
  if (check.status !== 0) throw new Error(`${service} Lambda startup failed: ${check.stderr}`);
  console.log(`${service}: bundled and passed isolated Node.js startup check`);
}

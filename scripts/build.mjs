// Zero-dependency ESM + CJS + d.ts emitter for @lightpix/sdk (Node 20+ native fetch).
import { cpSync, mkdirSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { stripTypeScriptTypes } from 'node:module';

const out = join(process.cwd(), 'dist');
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

// If Node 22.6+ supports stripTypeScriptTypes, emit clean JS directly without bundling deps
const src = readFileSync(join(process.cwd(), 'src', 'index.ts'), 'utf8');
const esm = stripTypeScriptTypes(src, { mode: 'strip' });
writeFileSync(join(out, 'index.js'), esm, 'utf8');

// Copy CJS wrapper using dynamic import for Node 20+ compatibility
writeFileSync(
  join(out, 'index.cjs'),
  `'use strict';\nmodule.exports = import('./index.js');\n`,
  'utf8',
);
cpSync(join(process.cwd(), 'src', 'index.d.ts'), join(out, 'index.d.ts'));
console.log('Built @lightpix/sdk dist/');

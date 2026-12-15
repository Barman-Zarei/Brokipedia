// Generates src/schema.generated.ts + src/ui.generated.ts, then bundles everything into ONE file: dist/worker.js
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { build } from 'esbuild';
import { createHash } from 'node:crypto';

const sql = readFileSync('migrations/0001_init.sql', 'utf8');
const stmts = []; let cur = ''; let trig = false;
for (const raw of sql.split('\n')) {
  const line = raw.replace(/--.*$/, '');
  if (!line.trim() && !cur) continue;
  if (/^\s*PRAGMA/i.test(line)) continue;
  cur += line + '\n';
  if (/^\s*CREATE TRIGGER/i.test(line)) trig = true;
  if (trig ? /^\s*END;\s*$/.test(line) : /;\s*$/.test(line)) { stmts.push(cur.trim().replace(/;$/, '').replace(/^CREATE (UNIQUE )?(TABLE|INDEX|VIRTUAL TABLE|TRIGGER) (?!IF NOT EXISTS)/i, 'CREATE $1$2 IF NOT EXISTS ')); cur = ''; trig = false; }
}
writeFileSync('src/schema.generated.ts', `// AUTO-GENERATED from migrations/0001_init.sql by scripts/build.mjs\nexport const SCHEMA: string[] = ${JSON.stringify(stmts, null, 1)};\n`);
const html = readFileSync('web/index.html', 'utf8');
const h = (t) => `'sha256-${createHash('sha256').update(t, 'utf8').digest('base64')}'`;
const inline = (tagName) => [...html.matchAll(new RegExp(`<${tagName}>([\\s\\S]*?)</${tagName}>`, 'g'))].map((m) => h(m[1]));
const csp = ["default-src 'none'", `script-src ${inline('script').join(' ')} https://eitaa.com https://accounts.google.com/gsi/client`, `style-src ${inline('style').join(' ')} https://accounts.google.com/gsi/style`, "style-src-attr 'unsafe-inline'",
  "frame-src https://accounts.google.com/gsi/", "font-src 'self'", "img-src 'self' data: https://*.googleusercontent.com", "connect-src 'self' https://accounts.google.com/gsi/", "base-uri 'none'", "form-action 'none'"].join('; ');
writeFileSync('src/ui.generated.ts', `// AUTO-GENERATED from web/index.html by scripts/build.mjs\nexport const INDEX_HTML = ${JSON.stringify(html)};\nexport const CSP = ${JSON.stringify(csp)};\n`);
writeFileSync('src/font.generated.ts', `// AUTO-GENERATED: Vazirmatn variable font (SIL OFL 1.1)\nexport const FONT_B64 = '${readFileSync('node_modules/vazirmatn/fonts/webfonts/Vazirmatn[wght].woff2').toString('base64')}';\n`);

mkdirSync('dist', { recursive: true });
await build({ entryPoints: ['src/index.ts'], bundle: true, format: 'esm', target: 'es2022', platform: 'neutral', outfile: 'dist/worker.js', minify: false, legalComments: 'none',
  banner: { js: '// Brokipedia — single-file Cloudflare Worker. Copyright (c) Barman. All rights reserved.' } });
console.log('built dist/worker.js,', stmts.length, 'schema statements');


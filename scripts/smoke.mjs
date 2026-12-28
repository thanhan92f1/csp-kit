// Runs the built CLI (dist/bin.js and, if present, out/csp-kit.mjs) and
// checks exit codes and output formats.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const entries = ['dist/bin.js', 'out/csp-kit.mjs'].filter((f) => existsSync(f));
if (!entries.includes('dist/bin.js')) {
  console.error('dist/bin.js is missing; run npm run build first');
  process.exit(1);
}

let failures = 0;
function check(entry, args, expectCode, test, input) {
  const r = spawnSync(process.execPath, [entry, ...args], { encoding: 'utf8', input });
  const ok = r.status === expectCode && (!test || test(r.stdout));
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${entry} ${args.join(' ')} -> ${r.status}`);
  if (!ok) {
    failures++;
    console.log(r.stdout, r.stderr);
  }
}

const strict =
  "default-src 'self'; script-src 'nonce-rAnd0mRAnd0mRAnd0mRAnd0m12' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp";
for (const entry of entries) {
  check(entry, ['--version'], 0, (out) => out.trim() === pkg.version);
  check(entry, ['check', strict], 0, (out) => out.includes('No findings'));
  check(entry, ['check', "script-src 'unsafe-inline' *"], 1, (out) => out.includes('CSP002'));
  check(
    entry,
    ['check', '--json', '-'],
    1,
    (out) => JSON.parse(out).findings.length > 0,
    'default-src *',
  );
  check(entry, ['merge', "script-src 'self'", 'script-src https://cdn.example.com'], 0, (out) =>
    out.includes("script-src 'self' https://cdn.example.com"),
  );
  check(entry, ['format', strict], 0, (out) => out.split('\n').length > 3);
  check(entry, ['--no-such-flag'], 2);
}

if (failures > 0) {
  console.error(`${failures} smoke check(s) failed`);
  process.exit(1);
}

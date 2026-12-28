import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import { VERSION } from '../src/index.js';

async function run(args: string[], stdin = '') {
  let out = '';
  let err = '';
  const code = await runCli(args, {
    stdout: (t) => (out += t),
    stderr: (t) => (err += t),
    readStdin: async () => stdin,
  });
  return { code, out, err };
}

describe('cli', () => {
  it('prints the version and help', async () => {
    expect((await run(['--version'])).out.trim()).toBe(VERSION);
    expect((await run(['--help'])).code).toBe(0);
    expect((await run([])).code).toBe(2);
  });

  it('checks a policy with exit codes', async () => {
    const bad = await run(['check', "script-src 'unsafe-inline'"]);
    expect(bad.code).toBe(1);
    expect(bad.out).toContain('high   CSP002');
    const medium = await run(['check', "default-src 'self'; script-src 'self' 'unsafe-eval'"]);
    expect(medium.code).toBe(0);
    expect(
      (await run(['check', '--fail-on', 'medium', "default-src 'self'; script-src 'unsafe-eval'"]))
        .code,
    ).toBe(1);
    expect((await run(['check', '--fail-on', 'loud', 'x'])).code).toBe(2);
  });

  it('reads stdin and files and prints JSON', async () => {
    const r = await run(
      ['check', '--json', '-'],
      "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to a",
    );
    expect(JSON.parse(r.out)).toEqual({
      policy: "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to a",
      findings: [],
    });
    const dir = mkdtempSync(join(tmpdir(), 'csp-kit-'));
    const file = join(dir, 'policy.txt');
    writeFileSync(
      file,
      "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to a\n",
    );
    const f = await run(['check', `@${file}`]);
    expect(f.out).toBe('No findings.\n');
    expect((await run(['check', `@${join(dir, 'missing')}`])).code).toBe(2);
  });

  it('formats and merges', async () => {
    expect((await run(['format', "default-src 'self';img-src *"])).out).toBe(
      "default-src 'self';\nimg-src *\n",
    );
    expect((await run(['merge', '--intersect', 'img-src a b', 'img-src b c'])).out).toBe(
      'img-src b\n',
    );
    expect((await run(['merge', 'img-src a', 'img-src b'])).out).toBe('img-src a b\n');
  });

  it('rejects bad usage', async () => {
    expect((await run(['nope', 'x'])).code).toBe(2);
    expect((await run(['merge', 'a'])).code).toBe(2);
    expect((await run(['check', '--bogus', 'x'])).code).toBe(2);
  });
});

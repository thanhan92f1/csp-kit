import { describe, expect, it } from 'vitest';
import {
  CspBuilder,
  classifySource,
  effectiveDirective,
  getDirective,
  hash,
  mergePolicies,
  nonce,
  parsePolicy,
  parsePolicyList,
  policyFromObject,
  policyToObject,
  serializePolicy,
} from '../src/index.js';

describe('parsePolicy', () => {
  it('parses, lower-cases names and keeps value case', () => {
    const p = parsePolicy(
      "Content-Security-Policy: Default-Src 'self' https://CDN.example.com ;; img-src *",
    );
    expect(p.directives).toEqual([
      { name: 'default-src', values: ["'self'", 'https://CDN.example.com'] },
      { name: 'img-src', values: ['*'] },
    ]);
    expect(serializePolicy(p)).toBe("default-src 'self' https://CDN.example.com; img-src *");
  });

  it('keeps the first duplicate and records the rest', () => {
    const p = parsePolicy("script-src 'self'; script-src *");
    expect(getDirective(p, 'SCRIPT-SRC')?.values).toEqual(["'self'"]);
    expect(p.duplicates).toHaveLength(1);
  });

  it('splits comma-separated policy lists', () => {
    const list = parsePolicyList("default-src 'self', script-src 'none',");
    expect(list).toHaveLength(2);
    expect(list[1]?.directives[0]?.name).toBe('script-src');
  });

  it('follows the fallback chain', () => {
    const p = parsePolicy("default-src 'self'; child-src https://a.example; script-src 'none'");
    expect(effectiveDirective(p, 'worker-src')?.name).toBe('child-src');
    expect(effectiveDirective(p, 'script-src-elem')?.name).toBe('script-src');
    expect(effectiveDirective(p, 'img-src')?.name).toBe('default-src');
    expect(effectiveDirective(parsePolicy('img-src *'), 'script-src')).toBeUndefined();
  });
});

describe('classifySource', () => {
  it.each([
    ["'self'", 'keyword'],
    ["'SELF'", 'keyword'],
    ["'nonce-YWJjZGVmZ2hpamtsbW5vcHFy'", 'nonce'],
    ["'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='", 'hash'],
    ['https:', 'scheme'],
    ['*', 'wildcard'],
    ['https://*.example.com:443/path/', 'host'],
    ['example.com', 'host'],
    ['[2001:db8::1]', 'host'],
    ["'bogus'", 'invalid'],
    ['https://exa mple', 'invalid'],
  ])('%s is %s', (token, kind) => {
    expect(classifySource(token).kind).toBe(kind);
  });

  it('flags weak nonces and wrong hash lengths', () => {
    expect(classifySource("'nonce-abc'").problem).toMatch(/128 bits/);
    expect(classifySource("'nonce-a$b'").problem).toMatch(/base64/);
    expect(classifySource("'sha384-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='").problem).toMatch(
      /sha384/,
    );
  });

  it('builds nonce and hash sources', () => {
    expect(nonce('abc')).toBe("'nonce-abc'");
    expect(hash('sha256', 'xyz=')).toBe("'sha256-xyz='");
  });
});

describe('builder', () => {
  it('builds with dedupe, flags and none removal', () => {
    const b = new CspBuilder()
      .add('default-src', "'none'")
      .add('default-src', "'self'", "'self'")
      .add('script-src', "'self'")
      .flag('upgrade-insecure-requests')
      .flag('upgrade-insecure-requests')
      .set('img-src', 'data:', 'data:')
      .add('style-src', "'self'")
      .remove('style-src');
    expect(b.toString()).toBe(
      "default-src 'self'; script-src 'self'; upgrade-insecure-requests; img-src data:",
    );
  });

  it('round-trips plain objects', () => {
    const p = policyFromObject({
      'default-src': ["'self'"],
      'upgrade-insecure-requests': true,
      'img-src': undefined,
    });
    expect(serializePolicy(p)).toBe("default-src 'self'; upgrade-insecure-requests");
    expect(policyToObject(p)).toEqual({
      'default-src': ["'self'"],
      'upgrade-insecure-requests': true,
    });
  });
});

describe('mergePolicies', () => {
  const site = parsePolicy(
    "default-src 'self'; img-src 'none'; frame-ancestors 'none'; report-uri /r",
  );
  const vendor = parsePolicy('script-src https://js.example.net; img-src https://img.example.net');

  it('union adds sources and inherits default-src', () => {
    const m = serializePolicy(mergePolicies(site, vendor));
    expect(m).toBe(
      "default-src 'self'; img-src https://img.example.net; frame-ancestors 'none'; report-uri /r; script-src 'self' https://js.example.net",
    );
  });

  it('union keeps directives only one side has', () => {
    const m = mergePolicies(parsePolicy("frame-ancestors 'self'"), parsePolicy('img-src *'));
    expect(serializePolicy(m)).toBe("frame-ancestors 'self'; img-src *");
  });

  it('intersect keeps common sources and falls back to none', () => {
    const a = parsePolicy("script-src 'self' https://a.example; frame-ancestors 'self'");
    const b = parsePolicy("script-src 'SELF' https://b.example; img-src *");
    expect(serializePolicy(mergePolicies(a, b, 'intersect'))).toBe(
      "script-src 'self'; frame-ancestors 'self'; img-src *",
    );
    expect(
      serializePolicy(
        mergePolicies(
          parsePolicy('img-src a.example'),
          parsePolicy('img-src b.example'),
          'intersect',
        ),
      ),
    ).toBe("img-src 'none'");
  });
});

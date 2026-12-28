import { describe, expect, it } from 'vitest';
import { evaluatePolicy, parsePolicy, type Finding } from '../src/index.js';

const STRICT =
  "default-src 'self'; script-src 'nonce-YWJjZGVmZ2hpamtsbW5vcHFy' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; report-uri /csp; report-to csp";

function ids(policy: string, meta = false): Record<string, Finding['severity']> {
  const out: Record<string, Finding['severity']> = {};
  for (const f of evaluatePolicy(parsePolicy(policy), { meta })) out[f.id] ??= f.severity;
  return out;
}

describe('evaluatePolicy', () => {
  it('accepts a strict nonce-based policy', () => {
    const found = evaluatePolicy(parsePolicy(STRICT));
    expect(found.map((f) => f.id)).toEqual(['CSP002']);
    expect(found[0]?.severity).toBe('info');
  });

  it('reports a missing script policy', () => {
    expect(ids('img-src *')).toMatchObject({
      CSP001: 'high',
      CSP005: 'medium',
      CSP006: 'medium',
      CSP010: 'low',
      CSP011: 'info',
    });
  });

  it('reports unsafe keywords and wildcards', () => {
    const got = ids(
      "script-src 'unsafe-inline' 'unsafe-eval' 'unsafe-hashes' * https: data: https://cdn.jsdelivr.net http://legacy.example; object-src 'self'",
    );
    expect(got).toMatchObject({
      CSP002: 'high',
      CSP003: 'medium',
      CSP014: 'low',
      CSP004: 'high',
      CSP015: 'medium',
      CSP009: 'medium',
      CSP005: 'medium',
    });
  });

  it('flags subdomain wildcards of risky hosts', () => {
    expect(ids("script-src https://foo.googleapis.com 'self'").CSP015).toBe('medium');
    expect(ids("script-src 'self' https://static.example.com").CSP015).toBeUndefined();
    expect(ids("script-src 'self' https://static.example.com").CSP017).toBe('info');
  });

  it('strict-dynamic without nonce blocks everything', () => {
    expect(ids("script-src 'strict-dynamic' https://a.example").CSP007).toBe('high');
  });

  it('reports syntax, duplicates, deprecated and unknown directives', () => {
    const got = ids(
      "script-src self 'nonce-abc'; script-src *; block-all-mixed-content; frobnicate x; img-src 'none' https://a.example; style-src 'self' none",
    );
    expect(got).toMatchObject({
      CSP019: 'medium',
      CSP008: 'medium',
      CSP013: 'medium',
      CSP016: 'low',
    });
    const dep = evaluatePolicy(parsePolicy('block-all-mixed-content')).find(
      (f) => f.id === 'CSP012',
    );
    expect(dep?.severity).toBe('info');
    const unknown = evaluatePolicy(parsePolicy('frobnicate x')).find((f) => f.id === 'CSP012');
    expect(unknown?.severity).toBe('low');
    const invalid = evaluatePolicy(parsePolicy("script-src 'self'; img-src 'self' 'bogus'"));
    expect(invalid.some((f) => f.id === 'CSP019' && f.directive === 'img-src')).toBe(true);
  });

  it('meta policies ignore frame-ancestors and report-uri', () => {
    const got = ids("default-src 'none'; frame-ancestors 'none'; report-uri /r", true);
    expect(got.CSP018).toBe('medium');
    expect(got.CSP010).toBeUndefined();
  });

  it("default-src 'none' covers scripts and objects", () => {
    const got = ids("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to x");
    expect(got).toEqual({});
  });

  it('report-uri alone is informational', () => {
    expect(ids("default-src 'none'; report-uri /r").CSP011).toBe('info');
  });

  it('sorts most severe first', () => {
    const sev = evaluatePolicy(parsePolicy("script-src 'unsafe-inline'")).map((f) => f.severity);
    expect(sev[0]).toBe('high');
    expect(sev[sev.length - 1]).toBe('info');
  });
});

/** Classification of one source expression (CSP3 §2.3.1). */
export type SourceKind = 'keyword' | 'nonce' | 'hash' | 'scheme' | 'host' | 'wildcard' | 'invalid';

export const KEYWORDS = [
  "'self'",
  "'none'",
  "'unsafe-inline'",
  "'unsafe-eval'",
  "'strict-dynamic'",
  "'unsafe-hashes'",
  "'report-sample'",
  "'unsafe-allow-redirects'",
  "'wasm-unsafe-eval'",
  "'inline-speculation-rules'",
] as const;

export type Keyword = (typeof KEYWORDS)[number];

const BASE64 = /^[A-Za-z0-9+/\-_]+={0,2}$/;
const SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:$/;
const HOST =
  /^(?:([a-zA-Z][a-zA-Z0-9+.-]*):\/\/)?(\*|\*\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*|\[[0-9a-fA-F:.]+\])(?::(\d+|\*))?(\/[^\s;,]*)?$/;

const HASH_LENGTHS: Record<string, number> = { sha256: 32, sha384: 48, sha512: 64 };

export interface SourceInfo {
  kind: SourceKind;
  /** For keywords: the lower-cased keyword. For nonce/hash: the value. */
  value: string;
  /** For hashes: the algorithm. For host/scheme sources: the scheme, if any. */
  algorithm?: string;
  scheme?: string;
  host?: string;
  /** Why an expression is invalid or weak (e.g. a short nonce). */
  problem?: string;
}

function base64Bytes(v: string): number {
  const clean = v.replace(/=+$/, '');
  return Math.floor((clean.length * 3) / 4);
}

/** Classify a source expression and validate nonces and hashes. */
export function classifySource(token: string): SourceInfo {
  const lower = token.toLowerCase();
  if ((KEYWORDS as readonly string[]).includes(lower)) return { kind: 'keyword', value: lower };
  if (lower.startsWith("'nonce-") && token.endsWith("'")) {
    const v = token.slice(7, -1);
    if (!BASE64.test(v)) return { kind: 'nonce', value: v, problem: 'nonce is not base64' };
    if (base64Bytes(v) < 16)
      return { kind: 'nonce', value: v, problem: 'nonce has fewer than 128 bits of entropy' };
    return { kind: 'nonce', value: v };
  }
  const hm = /^'(sha256|sha384|sha512)-(.+)'$/i.exec(token);
  if (hm) {
    const algorithm = (hm[1] as string).toLowerCase();
    const v = hm[2] as string;
    const want = HASH_LENGTHS[algorithm] as number;
    if (!BASE64.test(v) || base64Bytes(v) !== want)
      return { kind: 'hash', value: v, algorithm, problem: `not a base64 ${algorithm} digest` };
    return { kind: 'hash', value: v, algorithm };
  }
  if (token.startsWith("'"))
    return { kind: 'invalid', value: token, problem: 'unknown quoted keyword' };
  if (token === '*') return { kind: 'wildcard', value: token };
  if (SCHEME.test(token)) return { kind: 'scheme', value: lower, scheme: lower.slice(0, -1) };
  const m = HOST.exec(token);
  if (m) {
    const info: SourceInfo = { kind: 'host', value: token, host: (m[2] as string).toLowerCase() };
    if (m[1]) info.scheme = m[1].toLowerCase();
    return info;
  }
  return { kind: 'invalid', value: token, problem: 'not a valid source expression' };
}

/** `'nonce-…'` source expression. */
export function nonce(value: string): string {
  return `'nonce-${value}'`;
}

/** `'sha256-…'` (or sha384/sha512) source expression from a base64 digest. */
export function hash(algorithm: 'sha256' | 'sha384' | 'sha512', base64Digest: string): string {
  return `'${algorithm}-${base64Digest}'`;
}

import type { Directive, Policy } from './types.js';

const HEADER_PREFIX = /^\s*content-security-policy(-report-only)?\s*:/i;

/**
 * Parse one serialized policy (CSP3 §2.2.1). Directive names are lower-cased,
 * empty directives are skipped and later duplicates are recorded but ignored.
 * A leading `Content-Security-Policy:` header name is accepted and stripped.
 */
export function parsePolicy(text: string): Policy {
  const body = text.replace(HEADER_PREFIX, '');
  const directives: Directive[] = [];
  const duplicates: Directive[] = [];
  const seen = new Set<string>();
  for (const raw of body.split(';')) {
    const tokens = raw
      .trim()
      .split(/[\t\n\f\r ]+/)
      .filter(Boolean);
    if (tokens.length === 0) continue;
    const name = (tokens[0] as string).toLowerCase();
    const d: Directive = { name, values: tokens.slice(1) };
    if (seen.has(name)) {
      duplicates.push(d);
      continue;
    }
    seen.add(name);
    directives.push(d);
  }
  return { directives, duplicates };
}

/**
 * Parse a header value that may hold several policies separated by commas
 * (the result of combining multiple `Content-Security-Policy` headers).
 */
export function parsePolicyList(text: string): Policy[] {
  return text
    .replace(HEADER_PREFIX, '')
    .split(',')
    .filter((p) => p.trim() !== '')
    .map(parsePolicy);
}

/** Serialize a policy back to a header value. */
export function serializePolicy(policy: Policy, separator = '; '): string {
  return policy.directives.map((d) => [d.name, ...d.values].join(' ')).join(separator);
}

/** Return a directive by name, or undefined. */
export function getDirective(policy: Policy, name: string): Directive | undefined {
  const n = name.toLowerCase();
  return policy.directives.find((d) => d.name === n);
}

const FALLBACKS: Record<string, string[]> = {
  'script-src-elem': ['script-src-elem', 'script-src', 'default-src'],
  'script-src-attr': ['script-src-attr', 'script-src', 'default-src'],
  'style-src-elem': ['style-src-elem', 'style-src', 'default-src'],
  'style-src-attr': ['style-src-attr', 'style-src', 'default-src'],
  'worker-src': ['worker-src', 'child-src', 'script-src', 'default-src'],
  'frame-src': ['frame-src', 'child-src', 'default-src'],
  'child-src': ['child-src', 'default-src'],
};

/**
 * Return the directive that governs `name` after the CSP3 fallback chain,
 * e.g. `script-src-elem` → `script-src` → `default-src`.
 */
export function effectiveDirective(policy: Policy, name: string): Directive | undefined {
  const n = name.toLowerCase();
  const chain = FALLBACKS[n] ?? [n, 'default-src'];
  for (const c of chain) {
    const d = getDirective(policy, c);
    if (d) return d;
  }
  return undefined;
}

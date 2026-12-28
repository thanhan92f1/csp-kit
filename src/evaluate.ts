import { effectiveDirective, getDirective } from './parse.js';
import { classifySource, type SourceInfo } from './source.js';
import {
  DEPRECATED_DIRECTIVES,
  FETCH_DIRECTIVES,
  OTHER_DIRECTIVES,
  type Finding,
  type Policy,
  type Severity,
} from './types.js';

/**
 * Hosts that serve JSONP endpoints or script gadgets (Angular, old libraries)
 * that turn an allow-listed host into an XSS bypass. Allow-listing them in
 * `script-src` without `'strict-dynamic'` and nonces is a known weakness.
 */
export const RISKY_SCRIPT_HOSTS = [
  '*.googleapis.com',
  'ajax.googleapis.com',
  'www.google.com',
  '*.google.com',
  'cdnjs.cloudflare.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  '*.gstatic.com',
  'www.gstatic.com',
  'raw.githubusercontent.com',
  '*.cloudfront.net',
  '*.amazonaws.com',
  '*.azureedge.net',
] as const;

const SEVERITY_ORDER: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3 };

/** Compare severities; positive when `a` is more severe than `b`. */
export function compareSeverity(a: Severity, b: Severity): number {
  return SEVERITY_ORDER[a] - SEVERITY_ORDER[b];
}

const KNOWN = new Set<string>([...FETCH_DIRECTIVES, ...OTHER_DIRECTIVES]);
const DEPRECATED = new Set<string>(DEPRECATED_DIRECTIVES);
const SOURCE_LIST = new Set<string>([
  ...FETCH_DIRECTIVES,
  'base-uri',
  'form-action',
  'frame-ancestors',
]);

export interface EvaluateOptions {
  /** Treat the policy as delivered in a `<meta>` element (frame-ancestors, report-uri and sandbox are ignored there). */
  meta?: boolean;
}

/** Evaluate a policy and return findings, most severe first. */
export function evaluatePolicy(policy: Policy, options: EvaluateOptions = {}): Finding[] {
  const out: Finding[] = [];
  const add = (id: string, severity: Severity, message: string, directive?: string): void => {
    out.push(
      directive === undefined ? { id, severity, message } : { id, severity, directive, message },
    );
  };

  for (const d of policy.duplicates) {
    add(
      'CSP013',
      'medium',
      `duplicate ${d.name}; browsers ignore every copy after the first`,
      d.name,
    );
  }
  for (const d of policy.directives) {
    if (DEPRECATED.has(d.name)) {
      add('CSP012', 'info', `${d.name} is deprecated and ignored by current browsers`, d.name);
    } else if (!KNOWN.has(d.name)) {
      add('CSP012', 'low', `unknown directive ${d.name}`, d.name);
    }
    if (options.meta && ['frame-ancestors', 'report-uri', 'sandbox'].includes(d.name)) {
      add(
        'CSP018',
        'medium',
        `${d.name} is ignored in a <meta> policy; send it as a header`,
        d.name,
      );
    }
    if (!SOURCE_LIST.has(d.name)) continue;
    const infos = d.values.map(classifySource);
    for (const s of infos) {
      if (s.kind === 'invalid') {
        const hint = /^(self|none|unsafe-inline|unsafe-eval|strict-dynamic)$/i.test(s.value)
          ? ` (did you mean '${s.value.toLowerCase()}' with quotes? unquoted it is a host name)`
          : '';
        add('CSP019', 'medium', `${d.name}: ${s.problem ?? 'invalid'}: ${s.value}${hint}`, d.name);
      } else if (s.kind === 'host' && /^(self|none)$/i.test(s.value)) {
        add(
          'CSP019',
          'medium',
          `${d.name}: "${s.value}" is a host name; did you mean '${s.value.toLowerCase()}'?`,
          d.name,
        );
      } else if (s.problem) {
        add('CSP008', 'medium', `${d.name}: ${s.problem}`, d.name);
      }
      if (s.scheme === 'http' && d.name !== 'frame-ancestors') {
        add('CSP009', 'medium', `${d.name} allows ${s.value} over plain HTTP`, d.name);
      }
    }
    if (infos.some((s) => s.value === "'none'") && infos.length > 1) {
      add('CSP016', 'low', `${d.name}: 'none' is ignored when other sources are listed`, d.name);
    }
  }

  checkScripts(policy, add);

  const obj = effectiveDirective(policy, 'object-src');
  if (!obj || !isNone(obj.values)) {
    add(
      'CSP005',
      'medium',
      obj
        ? `object-src (via ${obj.name}) is not 'none'; plugins can load script-capable content`
        : "no object-src or default-src; set object-src 'none'",
      'object-src',
    );
  }
  if (!getDirective(policy, 'base-uri')) {
    add(
      'CSP006',
      'medium',
      "no base-uri; an injected <base> tag can redirect relative script URLs. Set base-uri 'none' or 'self'",
      'base-uri',
    );
  }
  if (!getDirective(policy, 'frame-ancestors') && !options.meta) {
    add(
      'CSP010',
      'low',
      "no frame-ancestors; the page can be framed (clickjacking). Set frame-ancestors 'none' or 'self'",
      'frame-ancestors',
    );
  }
  const hasUri = getDirective(policy, 'report-uri');
  const hasTo = getDirective(policy, 'report-to');
  if (!hasUri && !hasTo) {
    add('CSP011', 'info', 'no report-uri or report-to; violations are not reported');
  } else if (hasUri && !hasTo) {
    add(
      'CSP011',
      'info',
      'report-uri is deprecated; add report-to (keep report-uri for older browsers)',
      'report-uri',
    );
  }
  return out.sort((x, y) => compareSeverity(y.severity, x.severity));
}

function isNone(values: string[]): boolean {
  return values.length === 1 && values[0]?.toLowerCase() === "'none'";
}

function checkScripts(
  policy: Policy,
  add: (id: string, severity: Severity, message: string, directive?: string) => void,
): void {
  const d = effectiveDirective(policy, 'script-src');
  if (!d) {
    add(
      'CSP001',
      'high',
      'no script-src or default-src: scripts are not restricted at all',
      'script-src',
    );
    return;
  }
  const name = d.name;
  if (isNone(d.values)) return;
  const infos: SourceInfo[] = d.values.map(classifySource);
  const has = (kw: string): boolean => infos.some((s) => s.kind === 'keyword' && s.value === kw);
  const nonceOrHash = infos.some((s) => (s.kind === 'nonce' || s.kind === 'hash') && !s.problem);
  const strictDynamic = has("'strict-dynamic'");

  if (has("'unsafe-inline'")) {
    if (nonceOrHash) {
      add(
        'CSP002',
        'info',
        `${name}: 'unsafe-inline' is ignored because a nonce or hash is present (fine as a fallback for old browsers)`,
        name,
      );
    } else {
      add(
        'CSP002',
        'high',
        `${name} allows 'unsafe-inline': any injected inline script runs`,
        name,
      );
    }
  }
  if (has("'unsafe-eval'")) {
    add(
      'CSP003',
      'medium',
      `${name} allows 'unsafe-eval' (eval, new Function, string timers)`,
      name,
    );
  }
  if (has("'unsafe-hashes'")) {
    add('CSP014', 'low', `${name} allows 'unsafe-hashes' (hashed inline event handlers)`, name);
  }
  if (strictDynamic && !nonceOrHash) {
    add(
      'CSP007',
      'high',
      `${name} has 'strict-dynamic' without a nonce or hash: host allow-lists are ignored and no script can load`,
      name,
    );
  }
  if (!strictDynamic) {
    for (const s of infos) {
      if (s.kind === 'wildcard') {
        add('CSP004', 'high', `${name} allows any host (*)`, name);
      } else if (
        s.kind === 'scheme' &&
        ['http', 'https', 'data', 'blob', 'filesystem', 'ws', 'wss'].includes(s.scheme ?? '')
      ) {
        add('CSP004', 'high', `${name} allows every URL with scheme ${s.value}`, name);
      } else if (s.kind === 'host' && s.host !== undefined && isRisky(s.host)) {
        add(
          'CSP015',
          'medium',
          `${name} allows ${s.value}, which hosts JSONP endpoints or script gadgets; prefer nonces with 'strict-dynamic'`,
          name,
        );
      } else if (s.kind === 'host' && s.host === '*') {
        add('CSP004', 'high', `${name} allows any host (${s.value})`, name);
      }
    }
  }
  if (!nonceOrHash && !strictDynamic && !has("'unsafe-inline'")) {
    add(
      'CSP017',
      'info',
      `${name} relies on an allow-list only; nonce- or hash-based policies with 'strict-dynamic' are more robust`,
      name,
    );
  }
}

function isRisky(host: string): boolean {
  return RISKY_SCRIPT_HOSTS.some((h) =>
    h.startsWith('*.') ? host === h || host.endsWith(h.slice(1)) : host === h,
  );
}

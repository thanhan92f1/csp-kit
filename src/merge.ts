import type { Directive, Policy } from './types.js';

export type MergeMode = 'union' | 'intersect';

const NO_FALLBACK = new Set([
  'base-uri',
  'form-action',
  'frame-ancestors',
  'sandbox',
  'report-uri',
  'report-to',
  'upgrade-insecure-requests',
  'require-trusted-types-for',
  'trusted-types',
]);

function key(v: string): string {
  return v.startsWith("'") ? v.toLowerCase() : v;
}

function values(policy: Policy, name: string): string[] | undefined {
  const d = policy.directives.find((x) => x.name === name);
  if (d) return d.values;
  if (NO_FALLBACK.has(name)) return undefined;
  return policy.directives.find((x) => x.name === 'default-src')?.values;
}

/**
 * Merge two policies.
 *
 * * `union` (default) is for adding a third party's requirements to your
 *   policy: every directive gets the sources of both policies. A fetch
 *   directive missing on one side takes that side's `default-src`, or
 *   contributes nothing when there is none. `'none'` is dropped when other
 *   sources are present.
 * * `intersect` keeps only sources both policies list literally, which
 *   approximates what a browser enforces when it receives both policies
 *   (a directive restricted by only one side is kept as is). Empty results
 *   become `'none'`.
 */
export function mergePolicies(a: Policy, b: Policy, mode: MergeMode = 'union'): Policy {
  const names: string[] = [];
  for (const d of [...a.directives, ...b.directives])
    if (!names.includes(d.name)) names.push(d.name);
  const directives: Directive[] = [];
  for (const name of names) {
    const va = values(a, name);
    const vb = values(b, name);
    if (mode === 'union' || va === undefined || vb === undefined) {
      const seen = new Set<string>();
      let merged = [...(va ?? []), ...(vb ?? [])].filter((v) => {
        const k = key(v);
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });
      if (merged.length > 1) merged = merged.filter((v) => key(v) !== "'none'");
      directives.push({ name, values: merged });
      continue;
    }
    const bk = new Set(vb.map(key));
    let merged = va.filter((v) => bk.has(key(v)));
    if (merged.length === 0 && (va.length > 0 || vb.length > 0)) merged = ["'none'"];
    directives.push({ name, values: merged });
  }
  return { directives, duplicates: [] };
}

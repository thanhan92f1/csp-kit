import { serializePolicy } from './parse.js';
import type { DirectiveName, Policy } from './types.js';

/** Plain-object form of a policy: `true` for value-less directives. */
export type PolicyObject = Partial<Record<DirectiveName, readonly string[] | true>> &
  Record<string, readonly string[] | true | undefined>;

/** Build a policy from a plain object, keeping key order. */
export function policyFromObject(obj: PolicyObject): Policy {
  const directives = Object.entries(obj)
    .filter(([, v]) => v !== undefined)
    .map(([name, v]) => ({
      name: name.toLowerCase(),
      values: v === true ? [] : dedupe([...(v as readonly string[])]),
    }));
  return { directives, duplicates: [] };
}

/** Convert a policy to a plain object. */
export function policyToObject(policy: Policy): Record<string, string[] | true> {
  const out: Record<string, string[] | true> = {};
  for (const d of policy.directives) out[d.name] = d.values.length ? [...d.values] : true;
  return out;
}

function dedupe(values: string[]): string[] {
  const seen = new Set<string>();
  return values.filter((v) => {
    const k = v.startsWith("'") ? v.toLowerCase() : v;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/**
 * Fluent, typed policy builder.
 *
 * ```ts
 * const header = new CspBuilder()
 *   .add('default-src', "'self'")
 *   .add('script-src', "'self'", nonce(n), "'strict-dynamic'")
 *   .flag('upgrade-insecure-requests')
 *   .toString();
 * ```
 */
export class CspBuilder {
  private readonly map = new Map<string, string[]>();

  /** Add sources to a directive (creating it if needed); duplicates are dropped. */
  add(name: DirectiveName | (string & {}), ...sources: string[]): this {
    const key = name.toLowerCase();
    const cur = this.map.get(key) ?? [];
    let next = dedupe([...cur, ...sources]);
    if (next.length > 1) next = next.filter((v) => v.toLowerCase() !== "'none'");
    this.map.set(key, next);
    return this;
  }

  /** Add a directive without values, such as `upgrade-insecure-requests`. */
  flag(name: DirectiveName | (string & {})): this {
    if (!this.map.has(name.toLowerCase())) this.map.set(name.toLowerCase(), []);
    return this;
  }

  /** Replace a directive's sources. */
  set(name: DirectiveName | (string & {}), ...sources: string[]): this {
    this.map.set(name.toLowerCase(), dedupe(sources));
    return this;
  }

  remove(name: string): this {
    this.map.delete(name.toLowerCase());
    return this;
  }

  build(): Policy {
    return {
      directives: [...this.map].map(([name, values]) => ({ name, values: [...values] })),
      duplicates: [],
    };
  }

  toString(): string {
    return serializePolicy(this.build());
  }
}

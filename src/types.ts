/** A directive and its values, in the order they appeared. */
export interface Directive {
  /** Lower-cased directive name, e.g. `script-src`. */
  name: string;
  /** Source expressions or other tokens, as written. */
  values: string[];
}

/** A parsed Content-Security-Policy. Duplicate directives are kept in `duplicates`. */
export interface Policy {
  directives: Directive[];
  /** Directives that appeared more than once; browsers ignore every copy but the first. */
  duplicates: Directive[];
}

export type Severity = 'high' | 'medium' | 'low' | 'info';

export interface Finding {
  /** Stable identifier, e.g. `CSP002`. */
  id: string;
  severity: Severity;
  /** Directive the finding is about, when there is one. */
  directive?: string;
  message: string;
}

/** Directive names defined by CSP Level 3 and related specs. */
export const FETCH_DIRECTIVES = [
  'child-src',
  'connect-src',
  'default-src',
  'font-src',
  'frame-src',
  'img-src',
  'manifest-src',
  'media-src',
  'object-src',
  'script-src',
  'script-src-elem',
  'script-src-attr',
  'style-src',
  'style-src-elem',
  'style-src-attr',
  'worker-src',
] as const;

export const OTHER_DIRECTIVES = [
  'base-uri',
  'sandbox',
  'form-action',
  'frame-ancestors',
  'report-uri',
  'report-to',
  'require-trusted-types-for',
  'trusted-types',
  'upgrade-insecure-requests',
  'webrtc',
  'fenced-frame-src',
] as const;

export const DEPRECATED_DIRECTIVES = [
  'block-all-mixed-content',
  'plugin-types',
  'prefetch-src',
  'navigate-to',
  'referrer',
  'reflected-xss',
  'disown-opener',
  'require-sri-for',
] as const;

export type FetchDirective = (typeof FETCH_DIRECTIVES)[number];
export type DirectiveName =
  FetchDirective | (typeof OTHER_DIRECTIVES)[number] | (typeof DEPRECATED_DIRECTIVES)[number];

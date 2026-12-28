# csp-kit

Content-Security-Policy toolkit for TypeScript and the command line:
**parse**, **serialize**, **build** (typed), **merge** and **evaluate** policies.
Zero runtime dependencies; ESM; Node.js 20+, and the library runs in browsers,
Deno and Bun as well.

The evaluator explains what makes a policy weak: `'unsafe-inline'` without a
nonce or hash, `'unsafe-eval'`, wildcards and scheme-only sources in
`script-src`, allow-listed hosts known for JSONP/script gadgets, missing
`object-src 'none'`, missing `base-uri` and `frame-ancestors`,
`'strict-dynamic'` without a nonce, short nonces, malformed hashes, unquoted
keywords (`self` instead of `'self'`), duplicate, unknown and deprecated
directives.

## Install

```sh
npm install github:thanhan92f1/csp-kit#v0.1.0
```

or download `csp-kit.mjs` (a single file that runs with `node csp-kit.mjs`)
or the npm tarball from the [releases page](https://github.com/thanhan92f1/csp-kit/releases).

## CLI

```text
$ csp-kit check "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src * data:"
high   CSP002  script-src allows 'unsafe-inline': any injected inline script runs
medium CSP015  script-src allows https://cdn.jsdelivr.net, which hosts JSONP endpoints or script gadgets; prefer nonces with 'strict-dynamic'
medium CSP005  object-src (via default-src) is not 'none'; plugins can load script-capable content
medium CSP006  no base-uri; an injected <base> tag can redirect relative script URLs. Set base-uri 'none' or 'self'
low    CSP010  no frame-ancestors; the page can be framed (clickjacking). Set frame-ancestors 'none' or 'self'
info   CSP011  no report-uri or report-to; violations are not reported
```

```sh
curl -sI https://www.example.com | grep -i '^content-security-policy:' | csp-kit check -
csp-kit check --json --fail-on medium @policy.txt
csp-kit check --meta "default-src 'self'"                # policy delivered in <meta>
csp-kit format "default-src 'self';img-src *"             # one directive per line
csp-kit merge "default-src 'self'" "script-src https://js.example.net"
csp-kit merge --intersect "img-src a.example b.example" "img-src b.example"
```

Exit status: `0` ok, `1` findings at or above `--fail-on` (default `high`), `2` usage or I/O error.

## Library

```ts
import { CspBuilder, evaluatePolicy, mergePolicies, nonce, parsePolicy, serializePolicy } from 'csp-kit';

const header = new CspBuilder()
  .add('default-src', "'self'")
  .add('script-src', nonce(perRequestNonce), "'strict-dynamic'")
  .add('object-src', "'none'")
  .add('base-uri', "'none'")
  .flag('upgrade-insecure-requests')
  .toString();

const policy = parsePolicy(header);
for (const f of evaluatePolicy(policy)) console.log(f.severity, f.id, f.message);

const withVendor = mergePolicies(policy, parsePolicy('connect-src https://api.example.net'));
console.log(serializePolicy(withVendor));
```

API: `parsePolicy`, `parsePolicyList`, `serializePolicy`, `getDirective`,
`effectiveDirective` (CSP3 fallback chain), `classifySource`, `nonce`, `hash`,
`CspBuilder`, `policyFromObject`, `policyToObject`, `mergePolicies`
(`union` or `intersect`), `evaluatePolicy`.

## Findings

| ID | Severity | Meaning |
| --- | --- | --- |
| CSP001 | high | no `script-src` and no `default-src` |
| CSP002 | high / info | `'unsafe-inline'` in scripts (info when a nonce/hash makes browsers ignore it) |
| CSP003 | medium | `'unsafe-eval'` |
| CSP004 | high | `*`, `https:`, `data:` and other scheme-only script sources |
| CSP005 | medium | `object-src` is not `'none'` |
| CSP006 | medium | no `base-uri` |
| CSP007 | high | `'strict-dynamic'` without a nonce or hash |
| CSP008 | medium | nonce shorter than 128 bits or not base64; malformed hash |
| CSP009 | medium | `http://` sources |
| CSP010 | low | no `frame-ancestors` |
| CSP011 | info | no reporting, or `report-uri` without `report-to` |
| CSP012 | low / info | unknown / deprecated directive |
| CSP013 | medium | duplicate directive (ignored by browsers) |
| CSP014 | low | `'unsafe-hashes'` |
| CSP015 | medium | allow-listed host known for JSONP or script gadgets |
| CSP016 | low | `'none'` combined with other sources |
| CSP017 | info | allow-list only policy (consider nonces + `'strict-dynamic'`) |
| CSP018 | medium | `frame-ancestors`, `report-uri` or `sandbox` in a `<meta>` policy |
| CSP019 | medium | invalid source expression, unquoted keyword |

## License

MIT, see [LICENSE](LICENSE).

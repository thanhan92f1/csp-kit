# Contributing

Thanks for your interest in improving csp-kit!

* Open an issue first for larger changes.
* Every check has a stable `CSPnnn` id, a row in the README table and tests.
* No runtime dependencies; the library must stay usable in browsers.
* Use `example.com`/`example.net` host names in tests and docs.

## Development

```sh
npm install
npm run typecheck && npm run lint && npm run format:check
npm test
npm run build && npm run bundle && npm run smoke
```

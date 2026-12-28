# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- CSP3 parser and serializer, policy lists, directive fallback chain.
- Source expression classifier with nonce and hash validation.
- Typed `CspBuilder` and plain-object conversion.
- `mergePolicies` with `union` and `intersect` modes.
- `evaluatePolicy` with 19 checks (CSP001-CSP019).
- `csp-kit` CLI: `check`, `format`, `merge`; text and JSON output.
- Single-file bundle `csp-kit.mjs` and npm tarball in releases.

[Unreleased]: https://github.com/thanhan92f1/csp-kit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/csp-kit/releases/tag/v0.1.0

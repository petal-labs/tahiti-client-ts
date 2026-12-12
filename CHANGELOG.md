# Changelog

All notable changes to `@petal-labs/tahiti-client` will be documented in this file.

## [1.9.0] - 2026-12-12

### Added

- Initial versioned TypeScript/JavaScript (server-side Node.js ESM) protocol client (`@petal-labs/tahiti-client@1.9.0`) implementing all 9 OpenAPI v1.9.0 operations (`createSandbox`, `releaseSandbox`, `exec`, `readFile`, `listFiles`, `writeFile`, `createDirectory`, `getLease`, `renewLease`).
- Zero-dependency strict ADR-038 transport built on `node:https` / `node:tls`:
  - HTTPS origin only, TLS 1.3 only, ALPN `http/1.1`, `Connection: close` (one connection per call).
  - Hybrid post-quantum `X25519MLKEM768` key exchange by default on Node.js >= 24 (OpenSSL >= 3.5), with explicit `keyExchange: "classical"` opt-out for legacy middleboxes.
  - Explicit caller-supplied CA roots with no OS trust store fallback, optional mTLS client identity, no redirects, no ambient environment proxies, and no transparent response decompression.
  - Per-call `AbortSignal` and deadline enforcement with immediate socket destruction.
- Client-side request validation and closed-schema strict JSON parsing (rejecting duplicate keys, unknown fields, prototype pollution keys, and trailing bytes), plus strict base64 helpers (`decodeBase64`, `decodeFileReadData`, `decodeExecStdout`, `decodeExecStderr`, `sha256Hex`) and redacted `TahitiClientError` kinds.
- Full conformance suite against all 53 shared golden HTTP fixtures in `protocol/fixtures/http/`, OpenAPI 1:1 parity test, PQC TLS & TLS 1.2 rejection tests, negative security tests, cancellation/concurrency tests, live-service integration test harness, and external tarball package release contract.

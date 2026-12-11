# Tahiti TypeScript/JavaScript Client (Node.js)

Official versioned TypeScript/JavaScript (server-side Node.js) protocol client
for the [Tahiti](https://github.com/petal-labs/tahiti) agent sandbox.

## Protocol Contract

- **Protocol version:** `1.9.0` (synced from `petal-labs/tahiti@d0a10de`)
- **OpenAPI specification:** `protocol/openapi.yaml`
- **Golden HTTP conformance fixtures:** `protocol/fixtures/http/*.json`

## Security Invariants (ADR-038)

- Server-side Node.js only (browsers cannot hold workload mTLS credentials).
- HTTPS origin only, TLS 1.3 only, ALPN `http/1.1`, one connection per call.
- Explicit caller-supplied CA roots (no OS trust store fallback) + optional mTLS.
- No redirects, no ambient environment proxies, no transparent decompression.
- Strict closed JSON decoding (rejects duplicate keys, unknown fields, prototype
  pollution keys, trailing data) and redacted stable error kinds.

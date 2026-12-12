# Security Policy

Security is a primary goal of the Tahiti TypeScript/JavaScript client (`@petal-labs/tahiti-client`). This document explains how to report a vulnerability and summarizes the repository's security boundaries.

## Supported Versions

We provide security fixes for the latest release and the `main` branch.

| Version | Supported |
| --- | --- |
| `main` / latest `1.x` | Yes |
| Earlier snapshots | No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the **Security** tab in `petal-labs/tahiti-client-ts`.
2. Select **Report a vulnerability**.
3. Describe the affected package version, reproduction steps, and security impact.

For vulnerabilities in the Tahiti control-plane service, guest helper, or sandbox isolation rather than this TypeScript/JavaScript client, report them through GitHub Security Advisories in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti/security/advisories/new).

Include a minimal proof of concept if you can. Do not test against systems you do not own.

## Response Process

- **Acknowledgment:** We aim to acknowledge your report within 3 business days.
- **Triage:** We confirm the issue, assess severity, and agree on a fix timeline with you.
- **Fix and disclosure:** We develop a fix in a private branch, publish a patched release, and credit you in the advisory if you wish.

## Security Invariants

`@petal-labs/tahiti-client` enforces ADR-038 transport and protocol invariants fail-closed:

- **Server-side Node.js only (`>= 24.0.0`), zero runtime dependencies:** Built exclusively on `node:https`, `node:tls`, `node:crypto`, and `node:net`.
- **TLS 1.3 only with hybrid post-quantum key exchange:** Locks `minVersion` and `maxVersion` to `TLSv1.3` with ALPN `http/1.1` and defaults to hybrid `X25519MLKEM768` key exchange on Node.js 24+ / OpenSSL 3.5+ (with an explicit `keyExchange: "classical"` opt-out for legacy middleboxes).
- **Explicit trust anchors and verified certificates:** Caller-supplied PEM CA roots are validated eagerly with no OS/Node trust-store fallback, `rejectUnauthorized` is always `true`, and optional mTLS client certificates are validated at construction time.
- **Isolated transport and strict closed-schema decoding:** One connection per call (`agent: false`, `Connection: close`), no redirects, no ambient `HTTP_PROXY`/`HTTPS_PROXY`, no transparent decompression, 65,536-byte wire limit, strict RFC 8259 JSON parsing rejecting duplicate keys and prototype-pollution keys, and redacted `TahitiClientError` values that never echo payloads, URLs, credentials, or raw transport errors.
- **Version fencing and immediate cancellation:** Data-plane and renewal responses negotiated below required minor versions fail closed with `incompatible_version`, and `AbortSignal` / per-call deadlines destroy sockets immediately.

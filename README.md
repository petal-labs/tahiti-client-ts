# Tahiti TypeScript/JavaScript Client (Node.js)

Official versioned TypeScript/JavaScript (server-side Node.js) protocol client
(`@petal-labs/tahiti-client`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Protocol Contract

- **Package version:** `1.9.0` (matches Tahiti protocol minor version)
- **Protocol version:** `1.9.0` (synced from `petal-labs/tahiti@d0a10de`)
- **OpenAPI specification:** [`protocol/openapi.yaml`](protocol/openapi.yaml)
- **Golden HTTP conformance fixtures:** `protocol/fixtures/http/*.json`
- **Runtime requirements:** Node.js `>= 24.0.0` (ESM, OpenSSL `>= 3.5` for hybrid `X25519MLKEM768`), zero runtime dependencies.

## Security Invariants (ADR-038)

- **Server-side Node.js only:** Browsers cannot hold workload mTLS credentials or enforce pinned CA roots.
- **Strict TLS 1.3 & mTLS:** HTTPS origin only (`baseUrl` rejects `http://`, userinfo, paths, queries, and fragments), TLS 1.3 only (`minVersion` and `maxVersion` locked to `TLSv1.3`), ALPN `http/1.1`, explicit caller-supplied PEM CA roots (no OS trust store fallback), and optional client certificate/key mTLS identity.
- **Hybrid Post-Quantum Key Exchange (`X25519MLKEM768`):** `keyExchange` defaults to `"hybrid"`, using Node.js 24 / OpenSSL 3.5's default hybrid `X25519MLKEM768` key share with automatic fallback to classical curves against classical-only servers. Callers behind legacy middleboxes that drop larger hybrid `ClientHello` records may opt out explicitly with `keyExchange: "classical"`.
- **Isolated per-call connections:** Every call uses `agent: false` and `Connection: close` (no socket pooling), never follows redirects, never reads `HTTP_PROXY` / `HTTPS_PROXY`, and rejects compressed responses (`Content-Encoding` other than `identity`).
- **Strict validation & redacted errors:** Every outgoing request is validated before opening a socket (rejecting forged identity fields, invalid paths/identifiers, SHA-256 mismatches, and oversized JSON bodies). Every incoming JSON response is decoded by a strict RFC 8259 parser that rejects duplicate keys, unknown fields, `__proto__`/`constructor`/`prototype`, invalid UTF-8, and trailing bytes. All errors are thrown as [`TahitiClientError`](src/errors.ts) with a stable `kind` and never include URLs, headers, secrets, certificates, or command output.
- **Immediate cancellation:** Per-call `AbortSignal` and `timeoutMs` deadlines destroy the underlying socket immediately.

## Installation

```sh
npm install @petal-labs/tahiti-client
```

## Usage

Construct a mutual-TLS `TahitiClient` with an explicit CA root bundle and workload
certificate, acquire a sandbox with an idempotency key, execute commands under the
returned lease, and release on exit:

```ts
import fs from "node:fs";
import { setTimeout as delay } from "node:timers/promises";

import {
  PROTOCOL_VERSION,
  TahitiClient,
  decodeExecStdout,
  type SandboxSpec,
} from "@petal-labs/tahiti-client";

const client = new TahitiClient({
  baseUrl: "https://tahiti.example.internal:8443",
  ca: fs.readFileSync("/path/to/tahiti-ca.pem"),
  identity: {
    cert: fs.readFileSync("/path/to/client.crt"),
    key: fs.readFileSync("/path/to/client.key"),
  },
  timeoutMs: 60_000,
});

const idempotencyKey = "claim-demo-1";
const spec: SandboxSpec = {
  version: PROTOCOL_VERSION,
  sandbox_id: "demo-1",
  image: "ghcr.io/petal-labs/tahiti-guest@sha256:...",
  scopes: ["process.exec"],
};

// Acquire the sandbox and replay with the same idempotency key until ready.
let claim = await client.createSandbox(idempotencyKey, spec);
while (claim.state === "pending") {
  await delay(2_000);
  claim = await client.createSandbox(idempotencyKey, spec);
}

try {
  // Run a command under the acquired lease (v1.9 returns bounded output).
  const result = await client.exec(claim.lease_id, {
    version: PROTOCOL_VERSION,
    sandbox_id: claim.sandbox_id,
    argv: ["/bin/echo", "hello from tahiti"],
    timeout_ms: 10_000,
    scopes: ["process.exec"],
  });
  if (result !== null) {
    process.stdout.write(decodeExecStdout(result));
  }
} finally {
  await client.releaseSandbox(idempotencyKey, claim.sandbox_id);
}
```

Behind legacy middleboxes that drop larger hybrid `X25519MLKEM768` `ClientHello`
records, opt into classical key exchange explicitly:

```ts
const client = new TahitiClient({
  baseUrl: "https://tahiti.example.internal:8443",
  ca: fs.readFileSync("/path/to/tahiti-ca.pem"),
  identity: {
    cert: fs.readFileSync("/path/to/client.crt"),
    key: fs.readFileSync("/path/to/client.key"),
  },
  keyExchange: "classical",
});
```

A complete runnable example covering directory creation, SHA-256 file writes,
reads, listings, command execution, lease renewal, and cleanup lives in
[`examples/basic.ts`](examples/basic.ts):

```sh
TAHITI_URL=https://localhost:8443 \
TAHITI_CA_CERT=/path/to/ca.pem \
TAHITI_CLIENT_CERT=/path/to/client.crt \
TAHITI_CLIENT_KEY=/path/to/client.key \
TAHITI_IMAGE=ghcr.io/petal-labs/tahiti-guest@sha256:... \
  npm run example
```

## Verification

Run the full check suite (strict TypeScript typecheck, build, all golden HTTP
conformance / TLS 1.3 PQC / security / cancellation tests, and external tarball
package release contract):

```sh
npm run check
```

Individual commands:

```sh
npm run typecheck      # Strict tsc --noEmit (zero any) across src/, tests/, examples/
npm run build          # Emit dist/*.js and dist/*.d.ts
npm run test:unit      # Golden HTTP fixtures, OpenAPI parity, PQC TLS, security, cancellation
npm run test:package   # Pack npm tarball and verify external TypeScript + Node.js consumer
npm run test:live      # Live Tahiti service integration test (requires TAHITI_LIVE_URL + TLS env vars)
```

## Contributing & Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for development setup and contribution guidelines.
- Report security vulnerabilities privately following [`SECURITY.md`](SECURITY.md).

## License

Licensed under the [MIT License](LICENSE).

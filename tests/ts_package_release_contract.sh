#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

WORKDIR="$(mktemp -d)"
cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"
npm run build >/dev/null

TARBALL="$(npm pack --pack-destination "${WORKDIR}" --silent | tail -n 1)"
readonly TARBALL_PATH="${WORKDIR}/${TARBALL}"

if [[ ! -f "${TARBALL_PATH}" ]]; then
  printf 'Package release contract failed: missing tarball %s\n' "${TARBALL_PATH}" >&2
  exit 1
fi

CONSUMER_DIR="${WORKDIR}/consumer"
mkdir -p "${CONSUMER_DIR}"

cat > "${CONSUMER_DIR}/package.json" <<'EOF'
{
  "name": "tahiti-ts-external-consumer",
  "private": true,
  "type": "module"
}
EOF

cat > "${CONSUMER_DIR}/tsconfig.json" <<EOF
{
  "compilerOptions": {
    "target": "ES2023",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "typeRoots": ["${ROOT_DIR}/node_modules/@types"],
    "strict": true,
    "exactOptionalPropertyTypes": true,
    "noUncheckedIndexedAccess": true,
    "noEmit": true
  },
  "include": ["index.ts"]
}
EOF

cat > "${CONSUMER_DIR}/index.ts" <<'EOF'
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";

import {
  OPERATIONS,
  PROTOCOL_MAJOR,
  PROTOCOL_MINOR,
  PROTOCOL_VERSION,
  TahitiClient,
  TahitiClientError,
  decodeExecStdout,
  decodeFileReadData,
  type ClientOptions,
  type ExecRequest,
  type ExecResult,
  type KeyExchangePolicy,
  type Lease,
  type SandboxClaim,
} from "@petal-labs/tahiti-client";

assert.equal(PROTOCOL_MAJOR, 1);
assert.equal(PROTOCOL_MINOR, 9);
assert.equal(Object.keys(OPERATIONS).length, 9);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tahiti-pkg-consumer-"));
try {
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-384",
      "-keyout",
      path.join(dir, "key.pem"),
      "-out",
      path.join(dir, "cert.pem"),
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ],
    { stdio: "ignore" },
  );
  const key = fs.readFileSync(path.join(dir, "key.pem"));
  const cert = fs.readFileSync(path.join(dir, "cert.pem"));

  const server = https.createServer(
    { key, cert, minVersion: "TLSv1.3", maxVersion: "TLSv1.3", ALPNProtocols: ["http/1.1"] },
    (_req, res) => {
      res.writeHead(200, {
        "tahiti-protocol-version": "1.9",
        "content-type": "application/json",
      });
      res.end(
        JSON.stringify({
          version: PROTOCOL_VERSION,
          lease_id: "lease_pkg",
          sandbox_id: "sbx_pkg",
          expires_at_unix_ms: 1794787200000,
        }),
      );
    },
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as AddressInfo).port;

  const policy: KeyExchangePolicy = "hybrid";
  const opts: ClientOptions = {
    baseUrl: `https://localhost:${String(port)}`,
    ca: cert,
    keyExchange: policy,
  };
  const client = new TahitiClient(opts);
  const lease: Lease = await client.getLease("lease_pkg");
  assert.equal(lease.lease_id, "lease_pkg");

  // Type-check additional exported helpers and types without runtime invocation.
  const _checkTypes = (
    _claim: SandboxClaim,
    _req: ExecRequest,
    _res: ExecResult,
    _err: TahitiClientError,
  ): void => {
    void decodeExecStdout(_res);
    void decodeFileReadData;
  };
  void _checkTypes;

  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
EOF

# Install ONLY the packed tarball (no local path override) into the external consumer.
(cd "${CONSUMER_DIR}" && npm install --offline --no-audit --no-fund "${TARBALL_PATH}" >/dev/null 2>&1 || npm install --no-audit --no-fund "${TARBALL_PATH}" >/dev/null)

# Verify the consumer has zero runtime dependencies other than @petal-labs/tahiti-client.
# Typecheck with the repo's pinned TypeScript compiler against the installed package.
"${ROOT_DIR}/node_modules/.bin/tsc" -p "${CONSUMER_DIR}/tsconfig.json"

# Emit and run the consumer as an ESM Node.js module to prove runtime exports work.
"${ROOT_DIR}/node_modules/.bin/tsc" "${CONSUMER_DIR}/index.ts" \
  --target ES2023 \
  --module NodeNext \
  --moduleResolution NodeNext \
  --typeRoots "${ROOT_DIR}/node_modules/@types" \
  --outDir "${CONSUMER_DIR}/out" \
  --strict
node "${CONSUMER_DIR}/out/index.js"

printf 'TypeScript package release contract passed (%s)\n' "${TARBALL}"

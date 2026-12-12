/**
 * End-to-end example demonstrating `@petal-labs/tahiti-client` against a Tahiti service.
 *
 * Required environment variables:
 *   - TAHITI_URL: HTTPS origin of the Tahiti service (e.g. https://localhost:8443)
 *   - TAHITI_CA_CERT: path to the PEM CA bundle that issued the server certificate
 *   - TAHITI_CLIENT_CERT: path to the client mTLS certificate chain (PEM)
 *   - TAHITI_CLIENT_KEY: path to the client mTLS private key (PEM)
 *   - TAHITI_IMAGE: digest-pinned sandbox image (registry/repo@sha256:...)
 *
 * Optional environment variables:
 *   - TAHITI_SANDBOX_ID: sandbox identifier (defaults to "example-sandbox")
 *   - TAHITI_KEY_EXCHANGE: set to "classical" behind legacy middleboxes that drop
 *     hybrid X25519MLKEM768 ClientHello records (defaults to "hybrid")
 *
 * Run with:
 *   npm run example
 */

import fs from "node:fs";
import { setTimeout as delay } from "node:timers/promises";

import {
  PROTOCOL_VERSION,
  TahitiClient,
  decodeExecStderr,
  decodeExecStdout,
  decodeFileReadData,
  sha256Hex,
  type KeyExchangePolicy,
  type SandboxSpec,
} from "../src/index.js";

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.length === 0) {
    throw new Error(`Missing required environment variable ${name}`);
  }
  return value;
}

async function main(): Promise<void> {
  const baseUrl = requiredEnv("TAHITI_URL");
  const caPath = requiredEnv("TAHITI_CA_CERT");
  const certPath = requiredEnv("TAHITI_CLIENT_CERT");
  const keyPath = requiredEnv("TAHITI_CLIENT_KEY");
  const image = requiredEnv("TAHITI_IMAGE");
  const sandboxId = process.env["TAHITI_SANDBOX_ID"] ?? "example-sandbox";
  const keyExchange: KeyExchangePolicy =
    process.env["TAHITI_KEY_EXCHANGE"] === "classical" ? "classical" : "hybrid";

  // Build an mTLS TLS 1.3 client (hybrid X25519MLKEM768 by default).
  const client = new TahitiClient({
    baseUrl,
    ca: fs.readFileSync(caPath),
    identity: {
      cert: fs.readFileSync(certPath),
      key: fs.readFileSync(keyPath),
    },
    keyExchange,
    timeoutMs: 60_000,
  });

  const idempotencyKey = `claim-${sandboxId}`;
  const spec: SandboxSpec = {
    version: PROTOCOL_VERSION,
    sandbox_id: sandboxId,
    image,
    scopes: ["process.exec", "fs.read", "fs.write"],
  };

  // 1. Acquire a sandbox and replay with the same idempotency key until ready.
  let claim = await client.createSandbox(idempotencyKey, spec);
  while (claim.state === "pending") {
    await delay(2_000);
    claim = await client.createSandbox(idempotencyKey, spec);
  }

  try {
    if (claim.state !== "ready") {
      throw new Error(`Sandbox entered unexpected state: ${claim.state}`);
    }
    const leaseId = claim.lease_id;
    console.log(`sandbox ${claim.sandbox_id} ready under lease ${leaseId}`);

    // 2. Create a directory and atomically write a file into /workspace.
    const dir = "demo";
    await client.createDirectory(leaseId, {
      version: PROTOCOL_VERSION,
      sandbox_id: sandboxId,
      path: dir,
      parents: true,
      scopes: ["fs.write"],
    });

    const payload = Buffer.from("hello from tahiti-client-ts\n", "utf8");
    const written = await client.writeFile(
      leaseId,
      {
        version: PROTOCOL_VERSION,
        sandbox_id: sandboxId,
        path: `${dir}/greeting.txt`,
        size: payload.byteLength,
        sha256: sha256Hex(payload),
        overwrite: true,
        scopes: ["fs.write"],
      },
      payload,
    );
    console.log(`wrote ${String(written.size)} bytes (sha256=${written.sha256})`);

    // 3. Read the file back and list the directory.
    const readResult = await client.readFile(leaseId, {
      version: PROTOCOL_VERSION,
      sandbox_id: sandboxId,
      path: `${dir}/greeting.txt`,
      max_bytes: 32_768,
      scopes: ["fs.read"],
    });
    const decoded = Buffer.from(decodeFileReadData(readResult)).toString("utf8").trimEnd();
    console.log(`read back: ${decoded}`);

    const listing = await client.listFiles(leaseId, {
      version: PROTOCOL_VERSION,
      sandbox_id: sandboxId,
      path: dir,
      scopes: ["fs.read"],
    });
    console.log(`entries in ${dir}/: ${String(listing.entries.length)}`);

    // 4. Execute a command directly (no shell) and inspect bounded v1.9 output.
    const execResult = await client.exec(leaseId, {
      version: PROTOCOL_VERSION,
      sandbox_id: sandboxId,
      argv: ["/bin/cat", "greeting.txt"],
      cwd: dir,
      timeout_ms: 10_000,
      scopes: ["process.exec"],
    });
    if (execResult !== null) {
      const stdout = Buffer.from(decodeExecStdout(execResult)).toString("utf8").trimEnd();
      const stderr = Buffer.from(decodeExecStderr(execResult)).toString("utf8").trimEnd();
      console.log(
        `exec ${execResult.termination} (exit=${String(execResult.exit_code ?? "-")}, duration=${String(execResult.duration_ms)}ms)`,
      );
      console.log(`stdout: ${stdout}`);
      if (stderr.length > 0) {
        console.log(`stderr: ${stderr}`);
      }
    } else {
      console.log("exec accepted (server negotiated protocol 1.6-1.8)");
    }

    // 5. Renew the active lease when running longer workloads.
    const renewed = await client.renewLease(leaseId, {
      version: PROTOCOL_VERSION,
      sandbox_id: sandboxId,
    });
    console.log(`lease renewed until ${String(renewed.expires_at_unix_ms)}`);
  } finally {
    // Always release the sandbox on exit using the same idempotency key.
    const status = await client.releaseSandbox(idempotencyKey, sandboxId, {
      timeoutMs: 30_000,
    });
    console.log(`sandbox ${status.sandbox_id} released (${status.state})`);
  }
}

await main();

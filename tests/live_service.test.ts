/**
 * Live-service integration test mirroring `crates/tahiti-client/tests/live_service.rs`
 * and `tahiti-client-go/client/live_test.go`.
 *
 * Skipped unless `TAHITI_LIVE_URL` is set. Required variables when enabled:
 * - `TAHITI_LIVE_URL`: service origin, e.g. `https://localhost:8443`
 * - `TAHITI_LIVE_ROOT`: path to PEM CA that issued the server certificate
 * - `TAHITI_LIVE_{A,B,UNBOUND}_{CERT,KEY}`: PEM workload mTLS identities
 * - `TAHITI_LIVE_IMAGE`: digest-pinned sandbox image with guest helper
 * - `TAHITI_LIVE_RUN`: lowercase suffix for unique keys and sandbox IDs
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { test } from "node:test";

import {
  PROTOCOL_VERSION,
  TahitiClient,
  TahitiClientError,
  decodeFileReadData,
} from "../src/index.js";

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is required`);
  }
  return value;
}

function liveClient(prefix: string): TahitiClient {
  return new TahitiClient({
    baseUrl: requiredEnv("TAHITI_LIVE_URL"),
    ca: fs.readFileSync(requiredEnv("TAHITI_LIVE_ROOT")),
    identity: {
      cert: fs.readFileSync(requiredEnv(`${prefix}_CERT`)),
      key: fs.readFileSync(requiredEnv(`${prefix}_KEY`)),
    },
    timeoutMs: 60_000,
  });
}

function assertRefused(error: unknown, status: number, code: string): void {
  assert.ok(error instanceof TahitiClientError, `expected TahitiClientError, got ${String(error)}`);
  assert.equal(error.kind, "server");
  assert.equal(error.status, status);
  assert.equal(error.code, code);
}

test(
  "every operation against the deployed tahiti service",
  { skip: !process.env["TAHITI_LIVE_URL"] ? "needs a deployed tahiti service (set TAHITI_LIVE_URL)" : false },
  async () => {
    const run = requiredEnv("TAHITI_LIVE_RUN");
    const sandboxId = `ts-${run}`;
    const key = `ts-claim-${run}`;
    const owner = liveClient("TAHITI_LIVE_A");
    const other = liveClient("TAHITI_LIVE_B");
    const spec = {
      version: PROTOCOL_VERSION,
      sandbox_id: sandboxId,
      image: requiredEnv("TAHITI_LIVE_IMAGE"),
      scopes: ["process.exec", "fs.read", "fs.write"],
    };

    let claim = await owner.createSandbox(key, spec);
    for (let attempt = 0; attempt < 90 && claim.state === "pending"; attempt++) {
      await new Promise((r) => setTimeout(r, 2_000));
      const replay = await owner.createSandbox(key, spec);
      assert.equal(replay.lease_id, claim.lease_id);
      claim = replay;
    }
    assert.equal(claim.state, "ready");
    const leaseId = claim.lease_id;

    try {
      const got = await owner.getLease(leaseId);
      assert.equal(got.lease_id, leaseId);

      const renewal = { version: PROTOCOL_VERSION, sandbox_id: sandboxId };
      const renewed = await owner.renewLease(leaseId, renewal);
      assert.ok(renewed.expires_at_unix_ms >= claim.expires_at_unix_ms);

      const directory = `ts-${run}`;
      for (let attempt = 0; attempt < 60; attempt++) {
        try {
          await owner.createDirectory(leaseId, {
            version: PROTOCOL_VERSION,
            sandbox_id: sandboxId,
            path: directory,
            parents: true,
            scopes: ["fs.write"],
          });
          break;
        } catch (error) {
          if (error instanceof TahitiClientError && error.kind === "server" && error.status === 500) {
            await new Promise((r) => setTimeout(r, 2_000));
            continue;
          }
          throw error;
        }
      }

      const content = Buffer.from("live", "utf8");
      const sha256 = crypto.createHash("sha256").update(content).digest("hex");
      const filePath = `${directory}/a`;
      const written = await owner.writeFile(
        leaseId,
        {
          version: PROTOCOL_VERSION,
          sandbox_id: sandboxId,
          path: filePath,
          size: content.byteLength,
          sha256,
          overwrite: true,
          scopes: ["fs.write"],
        },
        content,
      );
      assert.equal(written.sha256, sha256);

      const listing = await owner.listFiles(leaseId, {
        version: PROTOCOL_VERSION,
        sandbox_id: sandboxId,
        path: directory,
        scopes: ["fs.read"],
      });
      assert.equal(listing.entries.length, 1);
      assert.equal(listing.entries[0]?.name, "a");

      const read = await owner.readFile(leaseId, {
        version: PROTOCOL_VERSION,
        sandbox_id: sandboxId,
        path: filePath,
        max_bytes: 16,
        scopes: ["fs.read"],
      });
      assert.deepEqual(decodeFileReadData(read), content);

      await owner.exec(leaseId, {
        version: PROTOCOL_VERSION,
        sandbox_id: sandboxId,
        argv: ["/bin/true"],
        timeout_ms: 5_000,
        scopes: ["process.exec"],
      });

      await assert.rejects(
        () =>
          other.listFiles(leaseId, {
            version: PROTOCOL_VERSION,
            sandbox_id: sandboxId,
            scopes: ["fs.read"],
          }),
        (err: unknown) => {
          assertRefused(err, 409, "stale_lease");
          return true;
        },
      );
      await assert.rejects(
        () => other.getLease(leaseId),
        (err: unknown) => {
          assertRefused(err, 403, "forbidden");
          return true;
        },
      );
      await assert.rejects(
        () => liveClient("TAHITI_LIVE_UNBOUND").getLease(leaseId),
        (err: unknown) => {
          assertRefused(err, 401, "invalid_identity");
          return true;
        },
      );
    } finally {
      const status = await owner.releaseSandbox(key, sandboxId);
      assert.equal(status.state, "stopped");
    }
  },
);

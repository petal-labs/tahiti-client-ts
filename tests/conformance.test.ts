import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import util from "node:util";

import {
  OPERATIONS,
  TahitiClient,
  TahitiClientError,
  type DirectoryCreateRequest,
  type ExecRequest,
  type FileListRequest,
  type FileReadRequest,
  type FileWriteRequest,
  type LeaseRenewRequest,
  type SandboxSpec,
} from "../src/index.js";
import {
  ALLOWED_REQUEST_HEADERS,
  FakeServer,
  IDENTITY_KEYS,
  REPO_ROOT,
  SECRET,
  loadHttpFixtures,
  type HttpFixture,
  type ReceivedRequest,
} from "./support.js";

async function invokeOperation(
  client: TahitiClient,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const leaseId = typeof input["lease_id"] === "string" ? input["lease_id"] : "";
  const idempotencyKey =
    typeof input["idempotency_key"] === "string" ? input["idempotency_key"] : "";
  const sandboxId = typeof input["sandbox_id"] === "string" ? input["sandbox_id"] : "";
  const req = input["request"];

  switch (operation) {
    case "create_sandbox":
      return client.createSandbox(idempotencyKey, req as SandboxSpec);
    case "release_sandbox":
      return client.releaseSandbox(idempotencyKey, sandboxId);
    case "exec":
      return client.exec(leaseId, req as ExecRequest);
    case "read_file":
      return client.readFile(leaseId, req as FileReadRequest);
    case "list_files":
      return client.listFiles(leaseId, req as FileListRequest);
    case "write_file": {
      const content = typeof input["content"] === "string" ? input["content"] : "";
      return client.writeFile(leaseId, req as FileWriteRequest, Buffer.from(content, "utf8"));
    }
    case "create_directory":
      return client.createDirectory(leaseId, req as DirectoryCreateRequest);
    case "get_lease":
      return client.getLease(leaseId);
    case "renew_lease":
      return client.renewLease(leaseId, req as LeaseRenewRequest);
    default:
      throw new Error(`unknown operation ${operation}`);
  }
}

function assertRequestMatches(
  name: string,
  expected: NonNullable<HttpFixture["request"]>,
  received: ReceivedRequest,
): void {
  assert.equal(received.method, expected.method, `${name}: method`);
  assert.equal(received.path, expected.path, `${name}: path`);

  for (const [header, value] of Object.entries(expected.headers)) {
    assert.equal(received.headers[header.toLowerCase()], value, `${name}: header ${header}`);
  }
  if (expected.header_json !== undefined) {
    for (const [header, value] of Object.entries(expected.header_json)) {
      const raw = received.headers[header.toLowerCase()];
      assert.equal(typeof raw, "string", `${name}: JSON header ${header} missing`);
      assert.deepEqual(JSON.parse(raw as string), value, `${name}: header_json ${header}`);
    }
  }
  for (const header of received.rawHeaderNames) {
    assert.ok(ALLOWED_REQUEST_HEADERS.has(header), `${name}: unexpected header ${header}`);
  }
  if (expected.content !== undefined) {
    assert.equal(received.body.toString("utf8"), expected.content, `${name}: content`);
  } else if (expected.json === undefined || expected.json === null) {
    assert.equal(received.body.length, 0, `${name}: expected empty body`);
  } else {
    const parsed = JSON.parse(received.body.toString("utf8")) as Record<string, unknown>;
    assert.deepEqual(parsed, expected.json, `${name}: JSON body`);
    for (const key of IDENTITY_KEYS) {
      assert.equal(Object.hasOwn(parsed, key), false, `${name}: body names ${key}`);
    }
  }
}

test("TypeScript client passes all shared golden HTTP exchanges", async () => {
  const server = await FakeServer.start();
  try {
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });
    const fixtures = loadHttpFixtures();
    assert.ok(fixtures.length >= 50, `expected >= 50 golden fixtures, found ${String(fixtures.length)}`);

    for (const [name, fixture] of fixtures) {
      server.setFixture(fixture);
      let outcome: { ok: true; value: unknown } | { ok: false; error: unknown };
      try {
        const value = await invokeOperation(client, fixture.operation, fixture.input);
        outcome = { ok: true, value };
      } catch (error) {
        outcome = { ok: false, error };
      }

      const received = server.takeReceived();
      if (fixture.request === null) {
        assert.equal(received.length, 0, `${name}: invalid request must not be sent`);
      } else {
        assert.equal(received.length, 1, `${name}: expected exactly one HTTP request`);
        const first = received[0];
        assert.ok(first !== undefined);
        assertRequestMatches(name, fixture.request, first);
      }

      const expectedError = fixture.expect.error;
      if (expectedError === undefined) {
        assert.equal(
          outcome.ok,
          true,
          `${name}: unexpected error ${outcome.ok ? "" : String(outcome.error)}`,
        );
        if (outcome.ok) {
          assert.deepEqual(outcome.value, fixture.expect.result, `${name}: result mismatch`);
        }
      } else {
        assert.equal(
          outcome.ok,
          false,
          `${name}: expected error ${expectedError.kind}, got ${outcome.ok ? JSON.stringify(outcome.value) : ""}`,
        );
        if (!outcome.ok) {
          assert.ok(
            outcome.error instanceof TahitiClientError,
            `${name}: error must be TahitiClientError`,
          );
          assert.equal(outcome.error.kind, expectedError.kind, `${name}: kind`);
          assert.equal(outcome.error.status, expectedError.status, `${name}: status`);
          assert.equal(outcome.error.code, expectedError.code, `${name}: code`);

          const rendered = `${outcome.error.message} ${String(outcome.error)} ${util.inspect(outcome.error)} ${JSON.stringify(outcome.error)}`;
          assert.equal(rendered.includes(SECRET), false, `${name}: error echoes response secret`);
          assert.equal(rendered.includes("attacker"), false, `${name}: error echoes request input`);
        }
      }
    }
  } finally {
    await server.close();
  }
});

test("OPERATIONS matches every operationId in protocol/openapi.yaml 1:1", () => {
  const openapi = fs.readFileSync(path.join(REPO_ROOT, "protocol", "openapi.yaml"), "utf8");
  const published = openapi
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith("operationId: "))
    .map((line) => line.slice("operationId: ".length).trim())
    .sort();

  const implemented = Object.keys(OPERATIONS).sort();
  assert.deepEqual(implemented, published, "client operations drifted from protocol/openapi.yaml");

  const fixtures = loadHttpFixtures();
  const methodToFixtureOp: Record<string, string> = {
    createSandbox: "create_sandbox",
    releaseSandbox: "release_sandbox",
    exec: "exec",
    readFile: "read_file",
    listFiles: "list_files",
    writeFile: "write_file",
    createDirectory: "create_directory",
    getLease: "get_lease",
    renewLease: "renew_lease",
  };
  for (const method of Object.values(OPERATIONS)) {
    const fixtureOp = methodToFixtureOp[method];
    assert.ok(fixtureOp !== undefined, `missing mapping for ${method}`);
    const hasSuccess = fixtures.some(
      ([, f]) => f.operation === fixtureOp && f.expect.error === undefined,
    );
    assert.ok(hasSuccess, `${method} has no golden success fixture`);
  }
});

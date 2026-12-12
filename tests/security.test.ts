import assert from "node:assert/strict";
import { test } from "node:test";
import util from "node:util";
import zlib from "node:zlib";

import {
  PROTOCOL_VERSION,
  TahitiClient,
  TahitiClientError,
  decodeBase64,
  decodeExecStdout,
  decodeFileReadData,
  type ExecRequest,
  type SandboxSpec,
} from "../src/index.js";
import { FakeServer, IDENTITY_KEYS, SECRET, loadHttpFixtures } from "./support.js";

function getLeaseFixture() {
  const found = loadHttpFixtures().find(([name]) => name === "get-lease");
  assert.ok(found !== undefined);
  return found[1];
}

test("forged identity fields in untyped requests are rejected before opening a connection", async () => {
  const server = await FakeServer.start();
  try {
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });

    for (const key of IDENTITY_KEYS) {
      const forgedSpec = {
        version: PROTOCOL_VERSION,
        sandbox_id: "sbx_01",
        image: "ghcr.io/petal-labs/guest@sha256:" + "a".repeat(64),
        scopes: ["process.exec"],
        [key]: "attacker",
      } as unknown as SandboxSpec;

      await assert.rejects(
        () => client.createSandbox("claim_01", forgedSpec),
        (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
        `createSandbox must reject forged ${key}`,
      );

      const forgedExec = {
        version: PROTOCOL_VERSION,
        sandbox_id: "sbx_01",
        argv: ["/bin/true"],
        timeout_ms: 1_000,
        scopes: ["process.exec"],
        [key]: "attacker",
      } as unknown as ExecRequest;

      await assert.rejects(
        () => client.exec("lease_01", forgedExec),
        (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
        `exec must reject forged ${key}`,
      );
    }

    assert.equal(server.takeReceived().length, 0);
  } finally {
    await server.close();
  }
});

test("duplicate JSON keys, prototype pollution keys, and trailing bytes are rejected", async () => {
  const payloads: readonly (readonly [string, string])[] = [
    [
      "duplicate top-level key",
      '{"version":{"major":1,"minor":9},"lease_id":"a","lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
    [
      "duplicate nested key",
      '{"version":{"major":1,"major":1,"minor":9},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
    [
      "__proto__ key",
      '{"__proto__":{"polluted":true},"version":{"major":1,"minor":9},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
    [
      "constructor key",
      '{"constructor":{},"version":{"major":1,"minor":9},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
    [
      "prototype key",
      '{"prototype":{},"version":{"major":1,"minor":9},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
    [
      "trailing data",
      '{"version":{"major":1,"minor":9},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1} {"extra":1}',
    ],
    [
      "null required field",
      '{"version":{"major":1,"minor":9},"lease_id":null,"sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
    [
      "missing required field",
      '{"version":{"major":1,"minor":9},"sandbox_id":"sbx_01","expires_at_unix_ms":1}',
    ],
  ];

  let nextBody = "";
  const server = await FakeServer.start({
    handler: (_req, res) => {
      res.writeHead(200, {
        "tahiti-protocol-version": "1.9",
        "content-type": "application/json",
      });
      res.end(nextBody);
    },
  });

  try {
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });

    for (const [label, body] of payloads) {
      nextBody = body;
      await assert.rejects(
        () => client.getLease("lease_01"),
        (err: unknown) => err instanceof TahitiClientError && err.kind === "malformed_response",
        label,
      );
    }

    assert.equal(({} as Record<string, unknown>)["polluted"], undefined, "Object.prototype must not be polluted");
  } finally {
    await server.close();
  }
});

test("compressed responses, redirects, and chunked oversized wire bodies are rejected", async () => {
  let mode: "gzip" | "redirect" | "chunked-oversized" | "secret-error" = "gzip";
  const server = await FakeServer.start({
    handler: (_req, res) => {
      if (mode === "gzip") {
        const compressed = zlib.gzipSync(
          Buffer.from(
            JSON.stringify({
              version: { major: 1, minor: 9 },
              lease_id: "lease_01",
              sandbox_id: "sbx_01",
              expires_at_unix_ms: 1794787200000,
            }),
          ),
        );
        res.writeHead(200, {
          "tahiti-protocol-version": "1.9",
          "content-type": "application/json",
          "content-encoding": "gzip",
        });
        res.end(compressed);
        return;
      }
      if (mode === "redirect") {
        res.writeHead(302, {
          "tahiti-protocol-version": "1.9",
          location: "https://attacker.example/v1/leases/lease_01",
        });
        res.end();
        return;
      }
      if (mode === "chunked-oversized") {
        res.writeHead(200, {
          "tahiti-protocol-version": "1.9",
          "content-type": "application/json",
          "transfer-encoding": "chunked",
        });
        res.write(Buffer.alloc(40_000, 0x20));
        res.end(Buffer.alloc(30_000, 0x20));
        return;
      }
      res.writeHead(500, {
        "tahiti-protocol-version": "1.9",
        "content-type": "application/json",
      });
      res.end(
        JSON.stringify({
          version: { major: 1, minor: 9 },
          code: "internal",
          message: `leaked ${SECRET} at https://internal.secret.host`,
        }),
      );
    },
  });

  try {
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });

    mode = "gzip";
    await assert.rejects(
      () => client.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "malformed_response",
    );

    mode = "redirect";
    await assert.rejects(
      () => client.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "malformed_response",
    );

    mode = "chunked-oversized";
    await assert.rejects(
      () => client.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "response_too_large",
    );

    mode = "secret-error";
    await assert.rejects(
      () => client.getLease("lease_01"),
      (err: unknown) => {
        assert.ok(err instanceof TahitiClientError);
        assert.equal(err.kind, "server");
        assert.equal(err.status, 500);
        assert.equal(err.code, "internal");
        const rendered = `${err.message} ${String(err)} ${util.inspect(err)} ${JSON.stringify(err)}`;
        assert.equal(rendered.includes(SECRET), false);
        assert.equal(rendered.includes("internal.secret.host"), false);
        assert.equal(rendered.includes(server.url), false);
        return true;
      },
    );
  } finally {
    await server.close();
  }
});

test("ambient HTTP_PROXY and HTTPS_PROXY environment variables are ignored", async () => {
  const server = await FakeServer.start();
  const prevHttp = process.env["HTTP_PROXY"];
  const prevHttps = process.env["HTTPS_PROXY"];
  const prevLowerHttps = process.env["https_proxy"];
  try {
    process.env["HTTP_PROXY"] = "http://127.0.0.1:1";
    process.env["HTTPS_PROXY"] = "http://127.0.0.1:1";
    process.env["https_proxy"] = "http://127.0.0.1:1";

    server.setFixture(getLeaseFixture());
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });
    const lease = await client.getLease("lease_01");
    assert.equal(lease.lease_id, "lease_01");
  } finally {
    if (prevHttp === undefined) delete process.env["HTTP_PROXY"];
    else process.env["HTTP_PROXY"] = prevHttp;
    if (prevHttps === undefined) delete process.env["HTTPS_PROXY"];
    else process.env["HTTPS_PROXY"] = prevHttps;
    if (prevLowerHttps === undefined) delete process.env["https_proxy"];
    else process.env["https_proxy"] = prevLowerHttps;
    await server.close();
  }
});

test("base64 decode helpers validate strict standard base64 and size bounds", () => {
  assert.deepEqual(Buffer.from(decodeBase64("aGVsbG8K")), Buffer.from("hello\n"));
  assert.deepEqual(Buffer.from(decodeBase64("")), Buffer.alloc(0));
  assert.throws(
    () => decodeBase64("not!valid!base64"),
    (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
  );
  assert.throws(
    () => decodeBase64("aGVsbG8K", 3),
    (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
  );

  assert.deepEqual(
    Buffer.from(
      decodeFileReadData({
        version: PROTOCOL_VERSION,
        offset: 0,
        size: 5,
        modified_unix_ms: 1,
        eof: true,
        data: "aGVsbG8=",
      }),
    ),
    Buffer.from("hello"),
  );
  assert.deepEqual(
    Buffer.from(
      decodeExecStdout({
        version: PROTOCOL_VERSION,
        termination: "exited",
        exit_code: 0,
        stdout: "aGVsbG8K",
        stderr: "",
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
      }),
    ),
    Buffer.from("hello\n"),
  );
});

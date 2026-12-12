import assert from "node:assert/strict";
import { test } from "node:test";

import { TahitiClient, TahitiClientError } from "../src/index.js";
import { FakeServer, loadHttpFixtures, startHangingServer } from "./support.js";

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`timed out waiting for ${label}`));
    }, ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err: unknown) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

test("already-aborted AbortSignal fails with cancelled before opening a connection", async () => {
  const server = await FakeServer.start();
  try {
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });
    const controller = new AbortController();
    controller.abort();

    await assert.rejects(
      () => client.getLease("lease_01", { signal: controller.signal }),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "cancelled",
    );
    assert.equal(server.takeReceived().length, 0);
  } finally {
    await server.close();
  }
});

test("aborting AbortSignal mid-flight cancels the call and closes the socket immediately", async () => {
  const hanging = await startHangingServer();
  try {
    const client = new TahitiClient({
      baseUrl: hanging.url,
      ca: hanging.rootPem,
      timeoutMs: 10_000,
    });
    const controller = new AbortController();
    const pending = client.getLease("lease_01", { signal: controller.signal });

    await withTimeout(hanging.seen, 5_000, "request reaching server");
    controller.abort();

    await assert.rejects(
      () => pending,
      (err: unknown) => err instanceof TahitiClientError && err.kind === "cancelled",
    );
    await withTimeout(hanging.closed, 5_000, "socket close after abort");
  } finally {
    await hanging.close();
  }
});

test("a call past its deadline fails with timeout and closes the socket immediately", async () => {
  const hanging = await startHangingServer();
  try {
    const client = new TahitiClient({
      baseUrl: hanging.url,
      ca: hanging.rootPem,
      timeoutMs: 200,
    });

    await assert.rejects(
      () => client.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "timeout",
    );
    await withTimeout(hanging.closed, 5_000, "socket close after timeout");
  } finally {
    await hanging.close();
  }
});

test("concurrent calls use isolated connections without cross-talk", async () => {
  const server = await FakeServer.start();
  try {
    const found = loadHttpFixtures().find(([name]) => name === "get-lease");
    assert.ok(found !== undefined);
    server.setFixture(found[1]);

    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });

    const count = 16;
    const results = await Promise.all(
      Array.from({ length: count }, () => client.getLease("lease_01")),
    );
    assert.equal(results.length, count);
    for (const lease of results) {
      assert.equal(lease.lease_id, "lease_01");
    }
    assert.equal(server.takeConnectionCount(), count, "each concurrent call must use its own connection");
  } finally {
    await server.close();
  }
});

import assert from "node:assert/strict";
import { test } from "node:test";

import { TahitiClient, TahitiClientError } from "../src/index.js";
import {
  FakeServer,
  captureRawClientHello,
  createTestPki,
  loadHttpFixtures,
} from "./support.js";

const X25519_MLKEM768_GROUP = 0x11ec;
const TLS_1_3_VERSION = 0x0304;

function getLeaseFixture() {
  const found = loadHttpFixtures().find(([name]) => name === "get-lease");
  assert.ok(found !== undefined, "get-lease fixture must exist");
  return found[1];
}

test("constructor rejects non-HTTPS origins, credentials, paths, queries, invalid CA, and invalid options", () => {
  const pki = createTestPki();
  try {
    for (const baseUrl of [
      "http://localhost:8443",
      "https://user:pass@localhost:8443",
      "https://localhost:8443/prefix",
      "https://localhost:8443?tenant=attacker",
      "https://localhost:8443#frag",
      "https://",
      "localhost:8443",
      "https://localhost:8443 ",
    ]) {
      assert.throws(
        () => new TahitiClient({ baseUrl, ca: pki.caCertPem }),
        (err: unknown) => {
          assert.ok(err instanceof TahitiClientError);
          assert.equal(err.kind, "invalid_request");
          assert.equal(err.message.includes("attacker"), false);
          return true;
        },
        baseUrl,
      );
    }

    // Empty / invalid CA roots must be rejected (no OS fallback).
    for (const ca of ["", Buffer.alloc(0), [], "not-a-pem-cert"] as const) {
      assert.throws(
        () => new TahitiClient({ baseUrl: "https://localhost:8443", ca }),
        (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
      );
    }

    // Invalid keyExchange or timeoutMs rejected fail-closed.
    assert.throws(
      () =>
        new TahitiClient({
          baseUrl: "https://localhost:8443",
          ca: pki.caCertPem,
          keyExchange: "legacy" as "hybrid",
        }),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
    );
    for (const timeoutMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(
        () =>
          new TahitiClient({
            baseUrl: "https://localhost:8443",
            ca: pki.caCertPem,
            timeoutMs,
          }),
        (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
      );
    }

    // Unusable mTLS private key rejected at construction time.
    assert.throws(
      () =>
        new TahitiClient({
          baseUrl: "https://localhost:8443",
          ca: pki.caCertPem,
          identity: { cert: pki.clientIdentity.cert, key: "not-a-key" },
        }),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "invalid_request",
    );
  } finally {
    pki.cleanup();
  }
});

test("default hybrid client negotiates TLS 1.3 + X25519MLKEM768 with mTLS and http/1.1 ALPN", async () => {
  const server = await FakeServer.start({
    requireClientAuth: true,
    tlsOptions: { ecdhCurve: "X25519MLKEM768" },
  });
  try {
    server.setFixture(getLeaseFixture());
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
      identity: server.pki.clientIdentity,
    });

    const lease = await client.getLease("lease_01");
    assert.equal(lease.lease_id, "lease_01");
    await client.getLease("lease_01");

    const received = server.takeReceived();
    assert.equal(received.length, 2);
    assert.equal(server.takeConnectionCount(), 2, "must open one fresh connection per call");
    for (const req of received) {
      assert.equal(req.tlsProtocol, "TLSv1.3");
      assert.equal(req.tlsAlpn, "http/1.1");
      assert.equal(req.headers["connection"], "close");
    }
  } finally {
    await server.close();
  }
});

test("default hybrid client falls back cleanly to classical X25519 against classical-only server", async () => {
  const server = await FakeServer.start({
    tlsOptions: { ecdhCurve: "X25519" },
  });
  try {
    server.setFixture(getLeaseFixture());
    const client = new TahitiClient({
      baseUrl: server.url,
      ca: server.pki.caCertPem,
    });
    const lease = await client.getLease("lease_01");
    assert.equal(lease.lease_id, "lease_01");
    const [req] = server.takeReceived();
    assert.ok(req !== undefined);
    assert.equal(req.tlsProtocol, "TLSv1.3");
    assert.equal(req.tlsAlpn, "http/1.1");
  } finally {
    await server.close();
  }
});

test("classical keyExchange opt-out omits X25519MLKEM768 and negotiates classical group", async () => {
  const mlkemOnlyServer = await FakeServer.start({
    tlsOptions: { ecdhCurve: "X25519MLKEM768" },
  });
  const hybridServer = await FakeServer.start();
  try {
    mlkemOnlyServer.setFixture(getLeaseFixture());
    hybridServer.setFixture(getLeaseFixture());

    const classicalAgainstMlkem = new TahitiClient({
      baseUrl: mlkemOnlyServer.url,
      ca: mlkemOnlyServer.pki.caCertPem,
      keyExchange: "classical",
    });
    await assert.rejects(
      () => classicalAgainstMlkem.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "transport",
      "classical client must not negotiate against X25519MLKEM768-only server",
    );

    const classicalAgainstHybrid = new TahitiClient({
      baseUrl: hybridServer.url,
      ca: hybridServer.pki.caCertPem,
      keyExchange: "classical",
    });
    const lease = await classicalAgainstHybrid.getLease("lease_01");
    assert.equal(lease.lease_id, "lease_01");
    const [req] = hybridServer.takeReceived();
    assert.ok(req !== undefined);
    assert.equal(req.tlsProtocol, "TLSv1.3");
    assert.equal(req.tlsAlpn, "http/1.1");
  } finally {
    await mlkemOnlyServer.close();
    await hybridServer.close();
  }
});

test("ClientHello advertises only TLS 1.3 and includes X25519MLKEM768 only in hybrid mode", async () => {
  const pki = createTestPki();
  try {
    for (const keyExchange of ["hybrid", "classical"] as const) {
      const probe = await captureRawClientHello();
      try {
        const client = new TahitiClient({
          baseUrl: `https://localhost:${String(probe.port)}`,
          ca: pki.caCertPem,
          keyExchange,
          timeoutMs: 2_000,
        });
        await assert.rejects(
          () => client.getLease("lease_01"),
          (err: unknown) => err instanceof TahitiClientError && err.kind === "transport",
        );
        const hello = await probe.captured;
        assert.deepEqual(
          hello.supportedVersions,
          [TLS_1_3_VERSION],
          `${keyExchange}: must advertise only TLS 1.3`,
        );
        if (keyExchange === "hybrid") {
          assert.ok(
            hello.supportedGroups.includes(X25519_MLKEM768_GROUP),
            `hybrid ClientHello must include X25519MLKEM768 (0x11ec), got ${JSON.stringify(hello.supportedGroups)}`,
          );
        } else {
          assert.equal(
            hello.supportedGroups.includes(X25519_MLKEM768_GROUP),
            false,
            "classical ClientHello must omit X25519MLKEM768",
          );
        }
      } finally {
        await probe.close();
      }
    }
  } finally {
    pki.cleanup();
  }
});

test("TLS 1.2-only server is rejected under both hybrid and classical policies", async () => {
  const server = await FakeServer.start({
    tlsOptions: { minVersion: "TLSv1.2", maxVersion: "TLSv1.2" },
  });
  try {
    server.setFixture(getLeaseFixture());
    for (const keyExchange of ["hybrid", "classical"] as const) {
      const client = new TahitiClient({
        baseUrl: server.url,
        ca: server.pki.caCertPem,
        keyExchange,
      });
      await assert.rejects(
        () => client.getLease("lease_01"),
        (err: unknown) => err instanceof TahitiClientError && err.kind === "transport",
      );
    }
    assert.equal(server.takeReceived().length, 0);
  } finally {
    await server.close();
  }
});

test("mutual TLS rejects anonymous caller and untrusted server certs are refused without OS roots", async () => {
  const mtlsServer = await FakeServer.start({ requireClientAuth: true });
  const otherPki = createTestPki();
  try {
    mtlsServer.setFixture(getLeaseFixture());
    const anonymous = new TahitiClient({
      baseUrl: mtlsServer.url,
      ca: mtlsServer.pki.caCertPem,
    });
    await assert.rejects(
      () => anonymous.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "transport",
    );

    const untrusted = new TahitiClient({
      baseUrl: mtlsServer.url,
      ca: otherPki.caCertPem,
      identity: mtlsServer.pki.clientIdentity,
    });
    await assert.rejects(
      () => untrusted.getLease("lease_01"),
      (err: unknown) => err instanceof TahitiClientError && err.kind === "transport",
    );
    assert.equal(mtlsServer.takeReceived().length, 0);
  } finally {
    await mtlsServer.close();
    otherPki.cleanup();
  }
});

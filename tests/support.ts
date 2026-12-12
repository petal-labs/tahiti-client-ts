import { execFileSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

import type { ClientIdentity } from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..", "..");

export const ALLOWED_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "content-type",
  "content-length",
  "tahiti-protocol-version",
  "idempotency-key",
  "tahiti-file-write",
  "tahiti-lease-id",
]);

export const IDENTITY_KEYS = [
  "tenant",
  "tenant_id",
  "workspace_id",
  "principal",
  "identity",
  "run_id",
] as const;

export const SECRET = "secret-token-value";

export interface HttpFixture {
  readonly description: string;
  readonly operation: string;
  readonly input: Record<string, unknown>;
  readonly request: {
    readonly method: string;
    readonly path: string;
    readonly headers: Record<string, string>;
    readonly header_json?: Record<string, unknown>;
    readonly json?: unknown;
    readonly content?: string;
  } | null;
  readonly response?: {
    readonly status: number;
    readonly headers?: Record<string, string>;
    readonly json?: unknown;
    readonly text?: string;
    readonly padding?: number;
  };
  readonly expect: {
    readonly result?: unknown;
    readonly error?: {
      readonly kind: string;
      readonly status?: number;
      readonly code?: string;
    };
  };
}

export interface ReceivedRequest {
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly rawHeaderNames: readonly string[];
  readonly body: Buffer;
  readonly tlsProtocol: string | null;
  readonly tlsAlpn: string | false | null;
  readonly tlsCipher: string | undefined;
  readonly tlsEphemeral: tls.EphemeralKeyInfo | object | null;
}

export interface TestPki {
  readonly caCertPem: Buffer;
  readonly serverCertPem: Buffer;
  readonly serverKeyPem: Buffer;
  readonly clientIdentity: ClientIdentity;
  readonly cleanup: () => void;
}

export function createTestPki(): TestPki {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tahiti-ts-pki-"));
  const caKey = path.join(dir, "ca.key");
  const caCert = path.join(dir, "ca.crt");
  const srvKey = path.join(dir, "server.key");
  const srvCsr = path.join(dir, "server.csr");
  const srvCert = path.join(dir, "server.crt");
  const srvExt = path.join(dir, "server.ext");
  const cliKey = path.join(dir, "client.key");
  const cliCsr = path.join(dir, "client.csr");
  const cliCert = path.join(dir, "client.crt");
  const cliExt = path.join(dir, "client.ext");

  const run = (args: readonly string[]): void => {
    execFileSync("openssl", [...args], { stdio: "ignore" });
  };

  // Generate ECDSA P-384 CA matching tahiti-tls.
  run([
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-384",
    "-keyout",
    caKey,
    "-out",
    caCert,
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=Tahiti TS Test CA",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign,digitalSignature",
  ]);

  fs.writeFileSync(
    srvExt,
    "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
  );
  run([
    "req",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-384",
    "-keyout",
    srvKey,
    "-out",
    srvCsr,
    "-nodes",
    "-subj",
    "/CN=localhost",
  ]);
  run([
    "x509",
    "-req",
    "-in",
    srvCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    srvCert,
    "-days",
    "1",
    "-extfile",
    srvExt,
  ]);

  fs.writeFileSync(
    cliExt,
    "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://tahiti.test/ns/default/sa/petalflow\n",
  );
  run([
    "req",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-384",
    "-keyout",
    cliKey,
    "-out",
    cliCsr,
    "-nodes",
    "-subj",
    "/CN=petalflow.test",
  ]);
  run([
    "x509",
    "-req",
    "-in",
    cliCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    cliCert,
    "-days",
    "1",
    "-extfile",
    cliExt,
  ]);

  const caCertPem = fs.readFileSync(caCert);
  const serverCertPem = fs.readFileSync(srvCert);
  const serverKeyPem = fs.readFileSync(srvKey);
  const clientCertPem = fs.readFileSync(cliCert);
  const clientKeyPem = fs.readFileSync(cliKey);

  return {
    caCertPem,
    serverCertPem,
    serverKeyPem,
    clientIdentity: { cert: clientCertPem, key: clientKeyPem },
    cleanup: () => {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

export function loadHttpFixtures(): readonly (readonly [string, HttpFixture])[] {
  const fixtureDir = path.join(REPO_ROOT, "protocol", "fixtures", "http");
  const files = fs
    .readdirSync(fixtureDir)
    .filter((file) => file.endsWith(".json"))
    .sort();
  return files.map((file) => {
    const name = file.slice(0, -5);
    const raw = fs.readFileSync(path.join(fixtureDir, file), "utf8");
    return [name, JSON.parse(raw) as HttpFixture] as const;
  });
}

export interface FakeServerOptions {
  readonly requireClientAuth?: boolean;
  readonly tlsOptions?: tls.TlsOptions;
  readonly handler?: (req: IncomingMessage, res: ServerResponse, body: Buffer) => void;
}

export class FakeServer {
  readonly pki: TestPki;
  readonly server: https.Server;
  readonly url: string;
  readonly port: number;
  private fixture: HttpFixture | null = null;
  private received: ReceivedRequest[] = [];
  private connectionCount = 0;

  private constructor(pki: TestPki, server: https.Server, port: number) {
    this.pki = pki;
    this.server = server;
    this.port = port;
    this.url = `https://localhost:${String(port)}`;
  }

  static async start(options: FakeServerOptions = {}): Promise<FakeServer> {
    const pki = createTestPki();
    const tlsOptions: https.ServerOptions = {
      key: pki.serverKeyPem,
      cert: pki.serverCertPem,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
      ...(options.requireClientAuth
        ? {
            ca: pki.caCertPem,
            requestCert: true,
            rejectUnauthorized: true,
          }
        : {}),
      ...options.tlsOptions,
    };

    let instance: FakeServer | null = null;
    const server = https.createServer(tlsOptions, (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
      });
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        const socket = req.socket as tls.TLSSocket;
        const rawHeaderNames: string[] = [];
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          const name = req.rawHeaders[i];
          if (name !== undefined) {
            rawHeaderNames.push(name.toLowerCase());
          }
        }
        instance?.received.push({
          method: req.method ?? "",
          path: req.url ?? "",
          headers: { ...req.headers },
          rawHeaderNames,
          body,
          tlsProtocol: socket.getProtocol(),
          tlsAlpn: socket.alpnProtocol,
          tlsCipher: socket.getCipher()?.standardName,
          tlsEphemeral: socket.getEphemeralKeyInfo(),
        });

        if (options.handler !== undefined) {
          options.handler(req, res, body);
          return;
        }
        instance?.writeFixtureResponse(res);
      });
    });

    server.on("secureConnection", () => {
      if (instance !== null) {
        instance.connectionCount += 1;
      }
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.removeListener("error", reject);
        resolve();
      });
    });
    const addr = server.address() as AddressInfo;
    instance = new FakeServer(pki, server, addr.port);
    return instance;
  }

  setFixture(fixture: HttpFixture): void {
    this.fixture = fixture;
  }

  takeReceived(): ReceivedRequest[] {
    const out = this.received;
    this.received = [];
    return out;
  }

  takeConnectionCount(): number {
    const out = this.connectionCount;
    this.connectionCount = 0;
    return out;
  }

  private writeFixtureResponse(res: ServerResponse): void {
    const response = this.fixture?.response;
    if (response === undefined) {
      res.statusCode = 500;
      res.end();
      return;
    }
    let body: Buffer;
    if (response.json !== undefined && response.json !== null) {
      body = Buffer.from(JSON.stringify(response.json), "utf8");
    } else if (typeof response.text === "string") {
      body = Buffer.from(response.text, "utf8");
    } else {
      body = Buffer.alloc(0);
    }
    if (typeof response.padding === "number" && response.padding > 0) {
      body = Buffer.concat([body, Buffer.alloc(response.padding, 0x20)]);
    }
    const headers: Record<string, string> = {};
    if (response.headers !== undefined) {
      for (const [k, v] of Object.entries(response.headers)) {
        headers[k] = v;
      }
    }
    res.writeHead(response.status, headers);
    res.end(body);
  }

  async close(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((resolve) => {
      this.server.close(() => {
        resolve();
      });
    });
    this.pki.cleanup();
  }
}

export interface HangingServer {
  readonly url: string;
  readonly rootPem: Buffer;
  readonly seen: Promise<void>;
  readonly closed: Promise<void>;
  readonly close: () => Promise<void>;
}

export async function startHangingServer(): Promise<HangingServer> {
  const pki = createTestPki();
  let resolveSeen!: () => void;
  let resolveClosed!: () => void;
  const seen = new Promise<void>((r) => {
    resolveSeen = r;
  });
  const closed = new Promise<void>((r) => {
    resolveClosed = r;
  });

  const server = tls.createServer(
    {
      key: pki.serverKeyPem,
      cert: pki.serverCertPem,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
    },
    (socket) => {
      let head = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        head = Buffer.concat([head, chunk]);
        if (head.includes(Buffer.from("\r\n\r\n"))) {
          resolveSeen();
        }
      });
      socket.on("close", () => {
        resolveClosed();
      });
      socket.on("error", () => {
        resolveClosed();
      });
    },
  );

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const addr = server.address() as AddressInfo;

  return {
    url: `https://localhost:${String(addr.port)}`,
    rootPem: pki.caCertPem,
    seen,
    closed,
    close: async () => {
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      });
      pki.cleanup();
    },
  };
}

export interface CapturedClientHello {
  readonly supportedVersions: readonly number[];
  readonly supportedGroups: readonly number[];
}

export function parseClientHello(record: Buffer): CapturedClientHello {
  if (record.length <= 9 || record[0] !== 0x16 || record[5] !== 0x01) {
    throw new Error("not a TLS ClientHello record");
  }
  const hsLen = ((record[6] ?? 0) << 16) | ((record[7] ?? 0) << 8) | (record[8] ?? 0);
  const body = record.subarray(9, 9 + hsLen);
  let offset = 2 + 32; // legacy_version + random
  const sessionIdLen = body[offset] ?? 0;
  offset += 1 + sessionIdLen;
  const cipherSuitesLen = body.readUInt16BE(offset);
  offset += 2 + cipherSuitesLen;
  const compressionLen = body[offset] ?? 0;
  offset += 1 + compressionLen;
  const extensionsLen = body.readUInt16BE(offset);
  offset += 2;
  const end = offset + extensionsLen;

  const supportedVersions: number[] = [];
  const supportedGroups: number[] = [];

  while (offset + 4 <= end) {
    const extType = body.readUInt16BE(offset);
    const extLen = body.readUInt16BE(offset + 2);
    offset += 4;
    if (extType === 0x002b) {
      const listLen = body[offset] ?? 0;
      for (let i = 0; i + 2 <= listLen; i += 2) {
        supportedVersions.push(body.readUInt16BE(offset + 1 + i));
      }
    } else if (extType === 0x000a) {
      const listLen = body.readUInt16BE(offset);
      for (let i = 0; i + 2 <= listLen; i += 2) {
        supportedGroups.push(body.readUInt16BE(offset + 2 + i));
      }
    }
    offset += extLen;
  }

  return { supportedVersions, supportedGroups };
}

export async function captureRawClientHello(): Promise<{
  readonly port: number;
  readonly captured: Promise<CapturedClientHello>;
  readonly close: () => Promise<void>;
}> {
  let resolveCaptured!: (hello: CapturedClientHello) => void;
  let rejectCaptured!: (err: Error) => void;
  const captured = new Promise<CapturedClientHello>((res, rej) => {
    resolveCaptured = res;
    rejectCaptured = rej;
  });

  const server = net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 5) {
        const recLen = buf.readUInt16BE(3);
        if (buf.length >= 5 + recLen) {
          try {
            resolveCaptured(parseClientHello(buf.subarray(0, 5 + recLen)));
          } catch (err) {
            rejectCaptured(err instanceof Error ? err : new Error(String(err)));
          }
          socket.destroy();
        }
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const addr = server.address() as AddressInfo;

  return {
    port: addr.port,
    captured,
    close: async () => {
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      });
    },
  };
}

import crypto from "node:crypto";
import type http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

import { TahitiClientError } from "./errors.js";
import { parseStrictJsonBytes, type StrictJsonValue } from "./strict-json.js";
import {
  DEFAULT_TIMEOUT_MS,
  MAX_MESSAGE_BYTES,
  PROTOCOL_MAJOR,
  PROTOCOL_MINOR,
  type CallOptions,
  type ClientIdentity,
  type ClientOptions,
  type KeyExchangePolicy,
  type PemInput,
} from "./types.js";
import { decodeErrorEnvelope } from "./validate.js";

const CLASSICAL_ECDH_CURVES = "X25519:P-256:P-384";
const VERSION_HEADER_VALUE = `${String(PROTOCOL_MAJOR)}.${String(PROTOCOL_MINOR)}`;
const PEM_CERT_BLOCK_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

export interface ParsedEndpoint {
  readonly host: string;
  readonly port: number;
  readonly authority: string;
  readonly servername: string | undefined;
}

export interface TransportConfig {
  readonly endpoint: ParsedEndpoint;
  readonly ca: readonly Uint8Array[];
  readonly identity: { readonly cert: readonly Uint8Array[]; readonly key: Uint8Array } | undefined;
  readonly keyExchange: KeyExchangePolicy;
  readonly defaultTimeoutMs: number;
}

export type ResponseExpectation =
  | {
      readonly kind: "json";
      readonly status: number;
      readonly minMinor: number;
    }
  | {
      readonly kind: "exec_result_or_accepted";
      readonly minMinor: number;
      readonly resultMinor: number;
    };

export interface ExchangeRequest {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
  readonly expect: ResponseExpectation;
  readonly callOptions?: CallOptions;
}

export interface ExchangeResponse {
  readonly status: number;
  readonly json: StrictJsonValue | null;
}

function normalizePemList(input: PemInput | readonly PemInput[]): Buffer[] {
  const items = Array.isArray(input) ? input : [input];
  if (items.length === 0) {
    throw TahitiClientError.invalidRequest();
  }
  const buffers: Buffer[] = [];
  for (const item of items) {
    let buf: Buffer;
    if (typeof item === "string") {
      buf = Buffer.from(item, "utf8");
    } else if (item instanceof Uint8Array) {
      buf = Buffer.from(item.buffer, item.byteOffset, item.byteLength);
    } else {
      throw TahitiClientError.invalidRequest();
    }
    if (buf.byteLength === 0) {
      throw TahitiClientError.invalidRequest();
    }
    buffers.push(buf);
  }
  return buffers;
}

function validateCaRoots(caBuffers: readonly Buffer[]): void {
  let certCount = 0;
  for (const buf of caBuffers) {
    const text = buf.toString("utf8");
    const blocks = text.match(PEM_CERT_BLOCK_RE);
    if (blocks === null || blocks.length === 0) {
      throw TahitiClientError.invalidRequest();
    }
    for (const block of blocks) {
      try {
        // Verify each PEM block parses as a valid X.509 certificate.
        void new crypto.X509Certificate(block);
        certCount += 1;
      } catch {
        throw TahitiClientError.invalidRequest();
      }
    }
  }
  if (certCount === 0) {
    throw TahitiClientError.invalidRequest();
  }
}

function validateIdentity(identity: ClientIdentity): {
  readonly cert: Buffer[];
  readonly key: Buffer;
} {
  if (typeof identity !== "object" || identity === null) {
    throw TahitiClientError.invalidRequest();
  }
  const cert = normalizePemList(identity.cert);
  const keyBuffers = normalizePemList(identity.key);
  const key = keyBuffers[0];
  if (key === undefined) {
    throw TahitiClientError.invalidRequest();
  }
  return { cert, key };
}

export function parseEndpoint(baseUrl: string): ParsedEndpoint {
  if (typeof baseUrl !== "string" || baseUrl.length === 0 || baseUrl !== baseUrl.trim()) {
    throw TahitiClientError.invalidRequest();
  }
  for (let i = 0; i < baseUrl.length; i += 1) {
    const ch = baseUrl.charCodeAt(i);
    if (ch <= 0x20 || ch >= 0x7f) {
      throw TahitiClientError.invalidRequest();
    }
  }
  if (!baseUrl.startsWith("https://")) {
    throw TahitiClientError.invalidRequest();
  }
  if (baseUrl.includes("?") || baseUrl.includes("#")) {
    throw TahitiClientError.invalidRequest();
  }
  const afterScheme = baseUrl.slice("https://".length);
  const slashIndex = afterScheme.indexOf("/");
  if (slashIndex !== -1 && slashIndex !== afterScheme.length - 1) {
    throw TahitiClientError.invalidRequest();
  }
  const rawAuthority = slashIndex === -1 ? afterScheme : afterScheme.slice(0, slashIndex);
  if (rawAuthority.length === 0 || rawAuthority.includes("@")) {
    throw TahitiClientError.invalidRequest();
  }

  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw TahitiClientError.invalidRequest();
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname.length === 0 ||
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    (parsed.pathname !== "" && parsed.pathname !== "/") ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0
  ) {
    throw TahitiClientError.invalidRequest();
  }

  const host =
    parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname;
  const port = parsed.port.length > 0 ? Number(parsed.port) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw TahitiClientError.invalidRequest();
  }

  const servername = net.isIP(host) === 0 ? host : undefined;
  return {
    host,
    port,
    authority: parsed.host,
    servername,
  };
}

function validateTimeoutMs(timeoutMs: number): number {
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw TahitiClientError.invalidRequest();
  }
  return timeoutMs;
}

export function buildTransportConfig(options: ClientOptions): TransportConfig {
  if (typeof options !== "object" || options === null) {
    throw TahitiClientError.invalidRequest();
  }
  const endpoint = parseEndpoint(options.baseUrl);
  const caBuffers = normalizePemList(options.ca);
  validateCaRoots(caBuffers);

  const keyExchange: KeyExchangePolicy = options.keyExchange ?? "hybrid";
  if (keyExchange !== "hybrid" && keyExchange !== "classical") {
    throw TahitiClientError.invalidRequest();
  }

  const defaultTimeoutMs =
    options.timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : validateTimeoutMs(options.timeoutMs);

  const parsedIdentity = options.identity === undefined ? undefined : validateIdentity(options.identity);

  const contextOptions: tls.SecureContextOptions = {
    ca: caBuffers,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
  };
  if (keyExchange === "classical") {
    contextOptions.ecdhCurve = CLASSICAL_ECDH_CURVES;
  }
  if (parsedIdentity !== undefined) {
    contextOptions.cert = [...parsedIdentity.cert];
    contextOptions.key = parsedIdentity.key;
  }

  // Validate key material eagerly at construction time.
  try {
    void tls.createSecureContext(contextOptions);
  } catch {
    throw TahitiClientError.invalidRequest();
  }

  return {
    endpoint,
    ca: caBuffers,
    identity: parsedIdentity,
    keyExchange,
    defaultTimeoutMs,
  };
}

export async function executeExchange(
  config: TransportConfig,
  request: ExchangeRequest,
): Promise<ExchangeResponse> {
  const signal = request.callOptions?.signal;
  if (signal?.aborted) {
    throw TahitiClientError.of("cancelled");
  }
  const timeoutMs =
    request.callOptions?.timeoutMs === undefined
      ? config.defaultTimeoutMs
      : validateTimeoutMs(request.callOptions.timeoutMs);

  const raw = await sendRawHttp11(config, request, timeoutMs, signal);
  return acceptResponse(raw, request.expect);
}

interface RawHttpResponse {
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly rawHeaders: readonly string[];
  readonly body: Buffer;
}

function sendRawHttp11(
  config: TransportConfig,
  request: ExchangeRequest,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<RawHttpResponse> {
  return new Promise<RawHttpResponse>((resolve, reject) => {
    let settled = false;
    let activeSocket: net.Socket | null = null;
    let activeReq: http.ClientRequest | null = null;

    const cleanup = (): void => {
      clearTimeout(timer);
      if (signal !== undefined) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const fail = (error: TahitiClientError): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      activeSocket?.destroy();
      activeReq?.destroy();
      reject(error);
    };

    const succeed = (response: RawHttpResponse): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(response);
    };

    const onAbort = (): void => {
      fail(TahitiClientError.of("cancelled"));
    };

    const timer = setTimeout(() => {
      fail(TahitiClientError.of("timeout"));
    }, timeoutMs);
    timer.unref?.();

    if (signal !== undefined) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const outgoingHeaders: Record<string, string> = {
      Host: config.endpoint.authority,
      Connection: "close",
      "Tahiti-Protocol-Version": VERSION_HEADER_VALUE,
      ...request.headers,
    };
    if (request.method === "POST") {
      outgoingHeaders["Content-Length"] = String(request.body.byteLength);
    }

    const toBuf = (bytes: Uint8Array): Buffer =>
      Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    const reqOptions: https.RequestOptions & tls.ConnectionOptions = {
      host: config.endpoint.host,
      port: config.endpoint.port,
      method: request.method,
      path: request.path,
      headers: outgoingHeaders,
      agent: false,
      setHost: false,
      ca: config.ca.map(toBuf),
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      rejectUnauthorized: true,
      ALPNProtocols: ["http/1.1"],
    };
    if (config.endpoint.servername !== undefined) {
      reqOptions.servername = config.endpoint.servername;
    }
    if (config.keyExchange === "classical") {
      reqOptions.ecdhCurve = CLASSICAL_ECDH_CURVES;
    }
    if (config.identity !== undefined) {
      reqOptions.cert = config.identity.cert.map(toBuf);
      reqOptions.key = toBuf(config.identity.key);
    }

    const req = https.request(reqOptions);
    activeReq = req;

    req.on("socket", (socket) => {
      activeSocket = socket;
    });

    req.on("error", () => {
      fail(TahitiClientError.of("transport"));
    });

    req.on("response", (res) => {
      const contentEncoding = res.headers["content-encoding"];
      if (
        contentEncoding !== undefined &&
        contentEncoding.trim().toLowerCase() !== "" &&
        contentEncoding.trim().toLowerCase() !== "identity"
      ) {
        res.destroy();
        fail(TahitiClientError.of("malformed_response"));
        return;
      }

      const contentLengthHeader = res.headers["content-length"];
      if (contentLengthHeader !== undefined) {
        const declared = Number(contentLengthHeader);
        if (Number.isFinite(declared) && declared > MAX_MESSAGE_BYTES) {
          res.destroy();
          fail(TahitiClientError.of("response_too_large"));
          return;
        }
      }

      const chunks: Buffer[] = [];
      let total = 0;

      res.on("data", (chunk: Buffer) => {
        total += chunk.byteLength;
        if (total > MAX_MESSAGE_BYTES) {
          res.destroy();
          fail(TahitiClientError.of("response_too_large"));
          return;
        }
        chunks.push(chunk);
      });

      res.on("end", () => {
        if (!res.complete) {
          fail(TahitiClientError.of("transport"));
          return;
        }
        succeed({
          status: res.statusCode ?? 0,
          headers: res.headers,
          rawHeaders: res.rawHeaders,
          body: Buffer.concat(chunks, total),
        });
      });

      res.on("error", () => {
        fail(TahitiClientError.of("transport"));
      });
    });

    if (request.body.byteLength > 0) {
      req.write(request.body);
    }
    req.end();
  });
}

function acceptResponse(raw: RawHttpResponse, expect: ResponseExpectation): ExchangeResponse {
  if (raw.status === 426) {
    throw TahitiClientError.of("incompatible_version");
  }

  if (raw.status >= 400 && raw.status < 600) {
    if (!isJsonContentType(raw.headers)) {
      throw TahitiClientError.of("malformed_response");
    }
    let parsed: StrictJsonValue;
    try {
      parsed = parseStrictJsonBytes(raw.body);
    } catch {
      throw TahitiClientError.of("malformed_response");
    }
    const envelope = decodeErrorEnvelope(parsed);
    throw TahitiClientError.server(raw.status, envelope.code);
  }

  if (expect.kind === "json") {
    if (raw.status !== expect.status) {
      throw TahitiClientError.of("malformed_response");
    }
    negotiatedMinor(raw.rawHeaders, expect.minMinor);
    if (!isJsonContentType(raw.headers)) {
      throw TahitiClientError.of("malformed_response");
    }
    let parsed: StrictJsonValue;
    try {
      parsed = parseStrictJsonBytes(raw.body);
    } catch {
      throw TahitiClientError.of("malformed_response");
    }
    return { status: raw.status, json: parsed };
  }

  // exec_result_or_accepted
  if (raw.status !== 200 && raw.status !== 202) {
    throw TahitiClientError.of("malformed_response");
  }
  const minor = negotiatedMinor(raw.rawHeaders, expect.minMinor);
  if (raw.status === 200) {
    if (minor < expect.resultMinor || !isJsonContentType(raw.headers) || raw.body.byteLength === 0) {
      throw TahitiClientError.of("malformed_response");
    }
    let parsed: StrictJsonValue;
    try {
      parsed = parseStrictJsonBytes(raw.body);
    } catch {
      throw TahitiClientError.of("malformed_response");
    }
    return { status: 200, json: parsed };
  }

  // 202 Accepted (protocol 1.6-1.8)
  if (minor >= expect.resultMinor || raw.body.byteLength !== 0) {
    throw TahitiClientError.of("malformed_response");
  }
  return { status: 202, json: null };
}

function negotiatedMinor(rawHeaders: readonly string[], minMinor: number): number {
  const values: string[] = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    const value = rawHeaders[i + 1];
    if (name !== undefined && value !== undefined && name.toLowerCase() === "tahiti-protocol-version") {
      values.push(value);
    }
  }
  if (values.length !== 1) {
    throw TahitiClientError.of("malformed_response");
  }
  const headerValue = values[0];
  if (headerValue === undefined) {
    throw TahitiClientError.of("malformed_response");
  }
  const dot = headerValue.indexOf(".");
  if (dot <= 0 || dot !== headerValue.lastIndexOf(".")) {
    throw TahitiClientError.of("malformed_response");
  }
  const majorStr = headerValue.slice(0, dot);
  const minorStr = headerValue.slice(dot + 1);
  const parsePart = (text: string): number => {
    if (text.length === 0 || text.length > 5 || !/^[0-9]+$/.test(text)) {
      throw TahitiClientError.of("malformed_response");
    }
    const num = Number.parseInt(text, 10);
    if (!Number.isInteger(num) || num < 0 || num > 65_535) {
      throw TahitiClientError.of("malformed_response");
    }
    return num;
  };
  const major = parsePart(majorStr);
  const minor = parsePart(minorStr);

  if (major !== PROTOCOL_MAJOR) {
    throw TahitiClientError.of("incompatible_version");
  }
  if (minor > PROTOCOL_MINOR) {
    throw TahitiClientError.of("malformed_response");
  }
  if (minor < minMinor) {
    throw TahitiClientError.of("incompatible_version");
  }
  return minor;
}

function isJsonContentType(headers: http.IncomingHttpHeaders): boolean {
  const raw = headers["content-type"];
  if (typeof raw !== "string") {
    return false;
  }
  const semi = raw.indexOf(";");
  const essence = (semi === -1 ? raw : raw.slice(0, semi)).trim().toLowerCase();
  return essence === "application/json";
}

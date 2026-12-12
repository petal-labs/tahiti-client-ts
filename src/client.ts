import { TahitiClientError } from "./errors.js";
import {
  buildTransportConfig,
  executeExchange,
  type TransportConfig,
} from "./transport.js";
import {
  EXEC_RESULT_MINOR,
  LEASE_FENCED_MINOR,
  RENEWAL_MINOR,
  type CallOptions,
  type ClientOptions,
  type DirectoryCreateRequest,
  type DirectoryCreateResult,
  type ExecRequest,
  type ExecResult,
  type FileListRequest,
  type FileListing,
  type FileReadRequest,
  type FileReadResult,
  type FileWriteRequest,
  type FileWriteResult,
  type Lease,
  type LeaseRenewRequest,
  type SandboxClaim,
  type SandboxSpec,
  type SandboxStatus,
} from "./types.js";
import {
  decodeDirectoryCreateResult,
  decodeExecResult,
  decodeFileListing,
  decodeFileReadResult,
  decodeFileWriteResult,
  decodeLease,
  decodeSandboxClaim,
  decodeSandboxStatus,
  encodeDirectoryCreateRequest,
  encodeExecRequest,
  encodeFileListRequest,
  encodeFileReadRequest,
  encodeFileWriteHeader,
  encodeLeaseRenewRequest,
  encodeSandboxSpec,
  isValidIdempotencyKey,
  isValidIdentifier,
} from "./validate.js";

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");
const EMPTY_BODY = new Uint8Array(0);

/**
 * Versioned HTTPS client for one Tahiti endpoint (protocol v1.9.0, ADR-038).
 *
 * Enforces TLS 1.3 only, hybrid `X25519MLKEM768` key exchange by default
 * (with an explicit `"classical"` opt-out), explicit caller-supplied CA roots,
 * optional mutual TLS, one connection per call, no redirects, no proxies, no
 * decompression, client-side validation, and strict closed-schema decoding.
 */
export class TahitiClient {
  readonly #transport: TransportConfig;

  constructor(options: ClientOptions) {
    this.#transport = buildTransportConfig(options);
  }

  /** Shows only the origin authority and default timeout, never TLS key material. */
  [INSPECT_CUSTOM](): string {
    return `TahitiClient { authority: "${this.#transport.endpoint.authority}", timeoutMs: ${String(this.#transport.defaultTimeoutMs)} }`;
  }

  /** `createSandbox`: acquires a sandbox, deduplicated by `idempotencyKey`. */
  async createSandbox(
    idempotencyKey: string,
    spec: SandboxSpec,
    options?: CallOptions,
  ): Promise<SandboxClaim> {
    if (!isValidIdempotencyKey(idempotencyKey)) {
      throw TahitiClientError.invalidRequest();
    }
    const body = encodeSandboxSpec(spec);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: "/v1/sandboxes",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": idempotencyKey,
      },
      body,
      expect: { kind: "json", status: 200, minMinor: 0 },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeSandboxClaim(res.json);
  }

  /** `releaseSandbox`: idempotently releases the claim made by `createSandbox`. */
  async releaseSandbox(
    idempotencyKey: string,
    sandboxId: string,
    options?: CallOptions,
  ): Promise<SandboxStatus> {
    if (!isValidIdempotencyKey(idempotencyKey) || !isValidIdentifier(sandboxId)) {
      throw TahitiClientError.invalidRequest();
    }
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: `/v1/sandboxes/${sandboxId}/release`,
      headers: {
        "Idempotency-Key": idempotencyKey,
      },
      body: EMPTY_BODY,
      expect: { kind: "json", status: 200, minMinor: 0 },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeSandboxStatus(res.json);
  }

  /**
   * `execSandbox`: executes a command under `leaseId`.
   *
   * Returns a bounded `ExecResult` on protocol 1.9+ servers (HTTP 200), or
   * `null` on protocol 1.6–1.8 servers (HTTP 202 Accepted).
   */
  async exec(
    leaseId: string,
    request: ExecRequest,
    options?: CallOptions,
  ): Promise<ExecResult | null> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const body = encodeExecRequest(request);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: "/v1/exec",
      headers: {
        "Content-Type": "application/json",
        "Tahiti-Lease-Id": leaseId,
      },
      body,
      expect: {
        kind: "exec_result_or_accepted",
        minMinor: LEASE_FENCED_MINOR,
        resultMinor: EXEC_RESULT_MINOR,
      },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      return null;
    }
    return decodeExecResult(res.json);
  }

  /** `readFile`: reads one bounded byte range under `leaseId`. */
  async readFile(
    leaseId: string,
    request: FileReadRequest,
    options?: CallOptions,
  ): Promise<FileReadResult> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const body = encodeFileReadRequest(request);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: "/v1/files/read",
      headers: {
        "Content-Type": "application/json",
        "Tahiti-Lease-Id": leaseId,
      },
      body,
      expect: { kind: "json", status: 200, minMinor: LEASE_FENCED_MINOR },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeFileReadResult(res.json);
  }

  /** `listFiles`: lists one workspace directory under `leaseId`. */
  async listFiles(
    leaseId: string,
    request: FileListRequest,
    options?: CallOptions,
  ): Promise<FileListing> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const body = encodeFileListRequest(request);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: "/v1/files/list",
      headers: {
        "Content-Type": "application/json",
        "Tahiti-Lease-Id": leaseId,
      },
      body,
      expect: { kind: "json", status: 200, minMinor: LEASE_FENCED_MINOR },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeFileListing(res.json);
  }

  /** `writeFile`: atomically writes `content` under `leaseId`, checking size and SHA-256 locally. */
  async writeFile(
    leaseId: string,
    request: FileWriteRequest,
    content: Uint8Array,
    options?: CallOptions,
  ): Promise<FileWriteResult> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const writeHeader = encodeFileWriteHeader(request, content);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: "/v1/files/write",
      headers: {
        "Content-Type": "application/octet-stream",
        "Tahiti-Lease-Id": leaseId,
        "Tahiti-File-Write": writeHeader,
      },
      body: content,
      expect: { kind: "json", status: 200, minMinor: LEASE_FENCED_MINOR },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeFileWriteResult(res.json);
  }

  /** `createDirectory`: creates one workspace directory under `leaseId`. */
  async createDirectory(
    leaseId: string,
    request: DirectoryCreateRequest,
    options?: CallOptions,
  ): Promise<DirectoryCreateResult> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const body = encodeDirectoryCreateRequest(request);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: "/v1/files/mkdir",
      headers: {
        "Content-Type": "application/json",
        "Tahiti-Lease-Id": leaseId,
      },
      body,
      expect: { kind: "json", status: 200, minMinor: LEASE_FENCED_MINOR },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeDirectoryCreateResult(res.json);
  }

  /** `getLease`: reads one lease. */
  async getLease(leaseId: string, options?: CallOptions): Promise<Lease> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const res = await executeExchange(this.#transport, {
      method: "GET",
      path: `/v1/leases/${leaseId}`,
      headers: {},
      body: EMPTY_BODY,
      expect: { kind: "json", status: 200, minMinor: 0 },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeLease(res.json);
  }

  /** `renewLease`: extends `leaseId` by the server's configured lease duration. */
  async renewLease(
    leaseId: string,
    request: LeaseRenewRequest,
    options?: CallOptions,
  ): Promise<Lease> {
    if (!isValidIdentifier(leaseId)) {
      throw TahitiClientError.invalidRequest();
    }
    const body = encodeLeaseRenewRequest(request);
    const res = await executeExchange(this.#transport, {
      method: "POST",
      path: `/v1/leases/${leaseId}/renew`,
      headers: {
        "Content-Type": "application/json",
      },
      body,
      expect: { kind: "json", status: 200, minMinor: RENEWAL_MINOR },
      ...(options !== undefined ? { callOptions: options } : {}),
    });
    if (res.json === null) {
      throw TahitiClientError.of("malformed_response");
    }
    return decodeLease(res.json);
  }
}

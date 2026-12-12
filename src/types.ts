/**
 * Versioned protocol models and configuration types for `@petal-labs/tahiti-client`
 * matching `protocol/openapi.yaml` (v1.9.0) and ADR-038.
 *
 * Tenant, workspace, and principal identity come exclusively from mutual TLS:
 * no request model accepts identity fields.
 */

export const PROTOCOL_MAJOR = 1;
export const PROTOCOL_MINOR = 9;

export const PROTOCOL_VERSION: ProtocolVersion = Object.freeze({
  major: PROTOCOL_MAJOR,
  minor: PROTOCOL_MINOR,
});

/** First protocol minor whose servers fence data-plane operations by lease. */
export const LEASE_FENCED_MINOR = 6;

/** First protocol minor that serves `renewLease`. */
export const RENEWAL_MINOR = 7;

/** First protocol minor whose servers return HTTP 200 with a bounded `ExecResult`. */
export const EXEC_RESULT_MINOR = 9;

/** Default per-call deadline in milliseconds (30s). */
export const DEFAULT_TIMEOUT_MS = 30_000;

/** Maximum wire size in bytes for JSON request and response bodies (64 KiB). */
export const MAX_MESSAGE_BYTES = 65_536;

/** Maximum raw byte range returned by one `readFile` call (32 KiB). */
export const MAX_READ_BYTES = 32_768;

/** Maximum entries returned by one `listFiles` call. */
export const MAX_LIST_ENTRIES = 1_000;

/** Maximum raw file size accepted by one `writeFile` call (16 MiB). */
export const MAX_WRITE_BYTES = 16_777_216;

/** Maximum raw byte count per output stream (`stdout` or `stderr`) in `ExecResult` (16 KiB). */
export const MAX_EXEC_STREAM_BYTES = 16_384;

export type OperationId =
  | "createSandbox"
  | "releaseSandbox"
  | "execSandbox"
  | "readFile"
  | "listFiles"
  | "writeFile"
  | "createDirectory"
  | "getLease"
  | "renewLease";

export type ClientMethodName =
  | "createSandbox"
  | "releaseSandbox"
  | "exec"
  | "readFile"
  | "listFiles"
  | "writeFile"
  | "createDirectory"
  | "getLease"
  | "renewLease";

/** Published `operationId`s mapped 1:1 to `TahitiClient` method names. */
export const OPERATIONS: Readonly<Record<OperationId, ClientMethodName>> = Object.freeze({
  createSandbox: "createSandbox",
  releaseSandbox: "releaseSandbox",
  execSandbox: "exec",
  readFile: "readFile",
  listFiles: "listFiles",
  writeFile: "writeFile",
  createDirectory: "createDirectory",
  getLease: "getLease",
  renewLease: "renewLease",
});

/**
 * TLS 1.3 key-exchange group policy.
 *
 * - `"hybrid"` (default): uses Node.js 24+ / OpenSSL 3.5+ default key-exchange
 *   groups, offering hybrid post-quantum `X25519MLKEM768` first with automatic
 *   classical fallback against older servers.
 * - `"classical"`: restricts key exchange to classical groups
 *   (`X25519:P-256:P-384`), omitting `X25519MLKEM768` for legacy middleboxes
 *   that drop larger hybrid `ClientHello` records.
 */
export type KeyExchangePolicy = "hybrid" | "classical";

/** Stable ADR-038 error classes shared across the Rust, Go, and TypeScript clients. */
export type ClientErrorKind =
  | "invalid_request"
  | "transport"
  | "timeout"
  | "incompatible_version"
  | "malformed_response"
  | "response_too_large"
  | "server"
  | "cancelled";

export type PemInput = string | Uint8Array;

/** Mutual-TLS client certificate chain and private key (PEM). */
export interface ClientIdentity {
  readonly cert: PemInput | readonly PemInput[];
  readonly key: PemInput;
}

/** Configuration for constructing a `TahitiClient`. */
export interface ClientOptions {
  /** HTTPS server origin (`https://host[:port]` with no userinfo, path, query, or fragment). */
  readonly baseUrl: string;
  /** Caller-supplied trusted CA root certificate(s) in PEM format. Never falls back to OS roots. */
  readonly ca: PemInput | readonly PemInput[];
  /** Optional mutual-TLS client certificate chain and private key. */
  readonly identity?: ClientIdentity;
  /** TLS 1.3 key-exchange policy; defaults to `"hybrid"` (`X25519MLKEM768`). */
  readonly keyExchange?: KeyExchangePolicy;
  /** Default per-call deadline in milliseconds; defaults to `DEFAULT_TIMEOUT_MS` (30,000). */
  readonly timeoutMs?: number;
}

/** Optional per-call cancellation and deadline overrides. */
export interface CallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
}

export interface ProtocolVersion {
  readonly major: number;
  readonly minor: number;
}

export type SandboxState = "pending" | "ready" | "stopped" | "failed";

export interface SandboxSpec {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly image: string;
  readonly scopes: readonly string[];
}

export interface SandboxStatus {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly state: SandboxState;
}

export interface SandboxClaim {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly state: SandboxState;
  readonly lease_id: string;
  readonly expires_at_unix_ms: number;
}

export interface Lease {
  readonly version: ProtocolVersion;
  readonly lease_id: string;
  readonly sandbox_id: string;
  readonly expires_at_unix_ms: number;
}

export interface LeaseRenewRequest {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
}

export interface ExecRequest {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly argv: readonly string[];
  readonly cwd?: string;
  readonly timeout_ms: number;
  readonly scopes: readonly string[];
}

export type ExecTerminationKind =
  | "exited"
  | "signaled"
  | "timed_out"
  | "output_limit_exceeded"
  | "cancelled";

export interface ExecResult {
  readonly version: ProtocolVersion;
  readonly termination: ExecTerminationKind;
  readonly exit_code?: number;
  readonly signal?: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly stdout_truncated: boolean;
  readonly stderr_truncated: boolean;
  readonly duration_ms: number;
}

export interface FileReadRequest {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly path: string;
  readonly offset?: number;
  readonly max_bytes: number;
  readonly scopes: readonly string[];
}

export interface FileListRequest {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly path?: string;
  readonly scopes: readonly string[];
}

export type FileKind = "file" | "directory" | "symlink" | "other";

export interface FileEntry {
  readonly name: string;
  readonly kind: FileKind;
  readonly size: number;
  readonly modified_unix_ms: number;
}

export interface FileListing {
  readonly version: ProtocolVersion;
  readonly entries: readonly FileEntry[];
  readonly omitted: number;
}

export interface FileReadResult {
  readonly version: ProtocolVersion;
  readonly offset: number;
  readonly size: number;
  readonly modified_unix_ms: number;
  readonly eof: boolean;
  readonly data: string;
}

export interface FileWriteRequest {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly path: string;
  readonly size: number;
  readonly sha256: string;
  readonly overwrite?: boolean;
  readonly scopes: readonly string[];
}

export interface FileWriteResult {
  readonly version: ProtocolVersion;
  readonly size: number;
  readonly sha256: string;
  readonly modified_unix_ms: number;
}

export interface DirectoryCreateRequest {
  readonly version: ProtocolVersion;
  readonly sandbox_id: string;
  readonly path: string;
  readonly parents?: boolean;
  readonly scopes: readonly string[];
}

export interface DirectoryCreateResult {
  readonly version: ProtocolVersion;
  readonly created: boolean;
}

export type ErrorCode =
  | "invalid_request"
  | "message_too_large"
  | "incompatible_version"
  | "internal"
  | "missing_credential"
  | "invalid_identity"
  | "expired_identity"
  | "untrusted_identity"
  | "forbidden"
  | "configuration"
  | "stale_lease"
  | "lease_conflict"
  | "unconfirmed";

export interface ErrorEnvelope {
  readonly version: ProtocolVersion;
  readonly code: ErrorCode;
  readonly message: string;
}

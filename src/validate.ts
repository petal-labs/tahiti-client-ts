import crypto from "node:crypto";

import { TahitiClientError } from "./errors.js";
import type { StrictJsonObject, StrictJsonValue } from "./strict-json.js";
import {
  MAX_EXEC_STREAM_BYTES,
  MAX_LIST_ENTRIES,
  MAX_MESSAGE_BYTES,
  MAX_READ_BYTES,
  MAX_WRITE_BYTES,
  PROTOCOL_MAJOR,
  type DirectoryCreateRequest,
  type DirectoryCreateResult,
  type ErrorCode,
  type ErrorEnvelope,
  type ExecRequest,
  type ExecResult,
  type ExecTerminationKind,
  type FileEntry,
  type FileKind,
  type FileListRequest,
  type FileListing,
  type FileReadRequest,
  type FileReadResult,
  type FileWriteRequest,
  type FileWriteResult,
  type Lease,
  type LeaseRenewRequest,
  type ProtocolVersion,
  type SandboxClaim,
  type SandboxSpec,
  type SandboxState,
  type SandboxStatus,
} from "./types.js";

const IDENTIFIER_RE = /^[a-z0-9_-]{1,64}$/;
const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SCOPE_RE = /^[a-z][a-z0-9]*([._:-][a-z0-9]+)*$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const STANDARD_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const UINT16_MAX = 65_535;
const INT32_MIN = -2_147_483_648;
const INT32_MAX = 2_147_483_647;
const UINT32_MAX = 4_294_967_295;

const SANDBOX_STATES = new Set<SandboxState>(["pending", "ready", "stopped", "failed"]);
const FILE_KINDS = new Set<FileKind>(["file", "directory", "symlink", "other"]);
const EXEC_TERMINATIONS = new Set<ExecTerminationKind>([
  "exited",
  "signaled",
  "timed_out",
  "output_limit_exceeded",
  "cancelled",
]);
const ERROR_CODES = new Set<ErrorCode>([
  "invalid_request",
  "message_too_large",
  "incompatible_version",
  "internal",
  "missing_credential",
  "invalid_identity",
  "expired_identity",
  "untrusted_identity",
  "forbidden",
  "configuration",
  "stale_lease",
  "lease_conflict",
  "unconfirmed",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === null || proto === Object.prototype;
}

function isStrictObject(value: StrictJsonValue): value is StrictJsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      return false;
    }
  }
  return true;
}

function isUint16(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= UINT16_MAX;
}

function isUint32(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= UINT32_MAX;
}

function isInt32(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= INT32_MIN &&
    value <= INT32_MAX
  );
}

function isSafeNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function isValidIdentifier(value: unknown): value is string {
  return typeof value === "string" && IDENTIFIER_RE.test(value);
}

export function isValidIdempotencyKey(value: unknown): value is string {
  return typeof value === "string" && IDEMPOTENCY_KEY_RE.test(value);
}

function isValidScope(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 64 && SCOPE_RE.test(value);
}

function isValidScopes(value: unknown): value is readonly string[] {
  if (!Array.isArray(value) || value.length > 32) {
    return false;
  }
  const seen = new Set<string>();
  for (const item of value) {
    if (!isValidScope(item) || seen.has(item)) {
      return false;
    }
    seen.add(item);
  }
  return true;
}

function isValidEntryName(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value === "." || value === "..") {
    return false;
  }
  if (Buffer.byteLength(value, "utf8") > 255) {
    return false;
  }
  return !value.includes("/") && !value.includes("\0");
}

function isValidWorkspacePath(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || Buffer.byteLength(value, "utf8") > 1024) {
    return false;
  }
  const components = value.split("/");
  for (const component of components) {
    if (!isValidEntryName(component)) {
      return false;
    }
  }
  return true;
}

function isValidImage(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || Buffer.byteLength(value, "utf8") > 512) {
    return false;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return false;
    }
  }
  return true;
}

function isValidSha256(value: unknown): value is string {
  return typeof value === "string" && SHA256_RE.test(value);
}

function isValidArgv(value: unknown): value is readonly string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 128) {
    return false;
  }
  for (const arg of value) {
    if (typeof arg !== "string" || Buffer.byteLength(arg, "utf8") > 4096 || arg.includes("\0")) {
      return false;
    }
  }
  return true;
}

function validateVersion(value: unknown): ProtocolVersion | null {
  if (!isPlainObject(value) || !hasOnlyKeys(value, new Set(["major", "minor"]))) {
    return null;
  }
  const major = value["major"];
  const minor = value["minor"];
  if (!isUint16(major) || !isUint16(minor) || major !== PROTOCOL_MAJOR) {
    return null;
  }
  return { major, minor };
}

/**
 * Strictly decodes canonical standard base64 into raw bytes, enforcing an
 * optional decoded byte ceiling.
 */
export function decodeBase64(encoded: string, maxRawBytes?: number): Uint8Array {
  if (typeof encoded !== "string" || !STANDARD_BASE64_RE.test(encoded)) {
    throw TahitiClientError.invalidRequest();
  }
  const decoded = Buffer.from(encoded, "base64");
  if (decoded.toString("base64") !== encoded) {
    throw TahitiClientError.invalidRequest();
  }
  if (maxRawBytes !== undefined && decoded.byteLength > maxRawBytes) {
    throw TahitiClientError.invalidRequest();
  }
  return new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
}

/** Decodes `FileReadResult.data` after checking strict base64 and `MAX_READ_BYTES`. */
export function decodeFileReadData(result: FileReadResult): Uint8Array {
  return decodeBase64(result.data, MAX_READ_BYTES);
}

/** Decodes `ExecResult.stdout` after checking strict base64 and `MAX_EXEC_STREAM_BYTES`. */
export function decodeExecStdout(result: ExecResult): Uint8Array {
  return decodeBase64(result.stdout, MAX_EXEC_STREAM_BYTES);
}

/** Decodes `ExecResult.stderr` after checking strict base64 and `MAX_EXEC_STREAM_BYTES`. */
export function decodeExecStderr(result: ExecResult): Uint8Array {
  return decodeBase64(result.stderr, MAX_EXEC_STREAM_BYTES);
}

export function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function encodeBoundedJson(payload: object): Uint8Array {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8");
  if (encoded.byteLength > MAX_MESSAGE_BYTES) {
    throw TahitiClientError.invalidRequest();
  }
  return encoded;
}

// --- Outgoing request validation & canonical serialization ---

export function encodeSandboxSpec(spec: SandboxSpec): Uint8Array {
  if (!isPlainObject(spec) || !hasOnlyKeys(spec, new Set(["version", "sandbox_id", "image", "scopes"]))) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(spec["version"]);
  if (
    version === null ||
    !isValidIdentifier(spec["sandbox_id"]) ||
    !isValidImage(spec["image"]) ||
    !isValidScopes(spec["scopes"])
  ) {
    throw TahitiClientError.invalidRequest();
  }
  return encodeBoundedJson({
    version,
    sandbox_id: spec.sandbox_id,
    image: spec.image,
    scopes: [...spec.scopes],
  });
}

export function encodeExecRequest(request: ExecRequest): Uint8Array {
  if (
    !isPlainObject(request) ||
    !hasOnlyKeys(request, new Set(["version", "sandbox_id", "argv", "cwd", "timeout_ms", "scopes"]))
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(request["version"]);
  const cwd = request["cwd"];
  const timeout = request["timeout_ms"];
  if (
    version === null ||
    !isValidIdentifier(request["sandbox_id"]) ||
    !isValidArgv(request["argv"]) ||
    (cwd !== undefined && !isValidWorkspacePath(cwd)) ||
    !isUint32(timeout) ||
    timeout < 1 ||
    timeout > 300_000 ||
    !isValidScopes(request["scopes"])
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const body: Record<string, unknown> = {
    version,
    sandbox_id: request.sandbox_id,
    argv: [...request.argv],
  };
  if (cwd !== undefined) {
    body["cwd"] = cwd;
  }
  body["timeout_ms"] = timeout;
  body["scopes"] = [...request.scopes];
  return encodeBoundedJson(body);
}

export function encodeFileReadRequest(request: FileReadRequest): Uint8Array {
  if (
    !isPlainObject(request) ||
    !hasOnlyKeys(
      request,
      new Set(["version", "sandbox_id", "path", "offset", "max_bytes", "scopes"]),
    )
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(request["version"]);
  const offset = request["offset"];
  const maxBytes = request["max_bytes"];
  if (
    version === null ||
    !isValidIdentifier(request["sandbox_id"]) ||
    !isValidWorkspacePath(request["path"]) ||
    (offset !== undefined && !isSafeNonNegativeInt(offset)) ||
    !isUint32(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > MAX_READ_BYTES ||
    !isValidScopes(request["scopes"])
  ) {
    throw TahitiClientError.invalidRequest();
  }
  return encodeBoundedJson({
    version,
    sandbox_id: request.sandbox_id,
    path: request.path,
    offset: offset ?? 0,
    max_bytes: maxBytes,
    scopes: [...request.scopes],
  });
}

export function encodeFileListRequest(request: FileListRequest): Uint8Array {
  if (
    !isPlainObject(request) ||
    !hasOnlyKeys(request, new Set(["version", "sandbox_id", "path", "scopes"]))
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(request["version"]);
  const dirPath = request["path"];
  if (
    version === null ||
    !isValidIdentifier(request["sandbox_id"]) ||
    (dirPath !== undefined && !isValidWorkspacePath(dirPath)) ||
    !isValidScopes(request["scopes"])
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const body: Record<string, unknown> = {
    version,
    sandbox_id: request.sandbox_id,
  };
  if (dirPath !== undefined) {
    body["path"] = dirPath;
  }
  body["scopes"] = [...request.scopes];
  return encodeBoundedJson(body);
}

export function encodeFileWriteHeader(request: FileWriteRequest, content: Uint8Array): string {
  if (!(content instanceof Uint8Array) || content.byteLength > MAX_WRITE_BYTES) {
    throw TahitiClientError.invalidRequest();
  }
  if (
    !isPlainObject(request) ||
    !hasOnlyKeys(
      request,
      new Set(["version", "sandbox_id", "path", "size", "sha256", "overwrite", "scopes"]),
    )
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(request["version"]);
  const size = request["size"];
  const overwrite = request["overwrite"];
  if (
    version === null ||
    !isValidIdentifier(request["sandbox_id"]) ||
    !isValidWorkspacePath(request["path"]) ||
    !isSafeNonNegativeInt(size) ||
    size > MAX_WRITE_BYTES ||
    !isValidSha256(request["sha256"]) ||
    (overwrite !== undefined && typeof overwrite !== "boolean") ||
    !isValidScopes(request["scopes"])
  ) {
    throw TahitiClientError.invalidRequest();
  }
  if (content.byteLength !== size || sha256Hex(content) !== request.sha256) {
    throw TahitiClientError.invalidRequest();
  }
  const encoded = encodeBoundedJson({
    version,
    sandbox_id: request.sandbox_id,
    path: request.path,
    size,
    sha256: request.sha256,
    overwrite: overwrite ?? false,
    scopes: [...request.scopes],
  });
  return Buffer.from(encoded.buffer, encoded.byteOffset, encoded.byteLength).toString("utf8");
}

export function encodeDirectoryCreateRequest(request: DirectoryCreateRequest): Uint8Array {
  if (
    !isPlainObject(request) ||
    !hasOnlyKeys(request, new Set(["version", "sandbox_id", "path", "parents", "scopes"]))
  ) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(request["version"]);
  const parents = request["parents"];
  if (
    version === null ||
    !isValidIdentifier(request["sandbox_id"]) ||
    !isValidWorkspacePath(request["path"]) ||
    (parents !== undefined && typeof parents !== "boolean") ||
    !isValidScopes(request["scopes"])
  ) {
    throw TahitiClientError.invalidRequest();
  }
  return encodeBoundedJson({
    version,
    sandbox_id: request.sandbox_id,
    path: request.path,
    parents: parents ?? false,
    scopes: [...request.scopes],
  });
}

export function encodeLeaseRenewRequest(request: LeaseRenewRequest): Uint8Array {
  if (!isPlainObject(request) || !hasOnlyKeys(request, new Set(["version", "sandbox_id"]))) {
    throw TahitiClientError.invalidRequest();
  }
  const version = validateVersion(request["version"]);
  if (version === null || !isValidIdentifier(request["sandbox_id"])) {
    throw TahitiClientError.invalidRequest();
  }
  return encodeBoundedJson({
    version,
    sandbox_id: request.sandbox_id,
  });
}

// --- Incoming response closed-schema decoding ---

function malformed(): never {
  throw TahitiClientError.of("malformed_response");
}

function requireObject(value: StrictJsonValue, allowedKeys: ReadonlySet<string>): StrictJsonObject {
  if (!isStrictObject(value) || !hasOnlyKeys(value, allowedKeys)) {
    malformed();
  }
  return value;
}

function requireVersion(value: StrictJsonValue | undefined): ProtocolVersion {
  if (value === undefined) {
    malformed();
  }
  const parsed = validateVersion(value);
  if (parsed === null) {
    malformed();
  }
  return parsed;
}

function requireSandboxState(value: StrictJsonValue | undefined): SandboxState {
  if (typeof value !== "string" || !SANDBOX_STATES.has(value as SandboxState)) {
    malformed();
  }
  return value as SandboxState;
}

export function decodeSandboxClaim(raw: StrictJsonValue): SandboxClaim {
  const obj = requireObject(
    raw,
    new Set(["version", "sandbox_id", "state", "lease_id", "expires_at_unix_ms"]),
  );
  const version = requireVersion(obj["version"]);
  const sandboxId = obj["sandbox_id"];
  const state = requireSandboxState(obj["state"]);
  const leaseId = obj["lease_id"];
  const expiresAt = obj["expires_at_unix_ms"];
  if (
    !isValidIdentifier(sandboxId) ||
    !isValidIdentifier(leaseId) ||
    !isSafeNonNegativeInt(expiresAt) ||
    expiresAt < 1
  ) {
    malformed();
  }
  return {
    version,
    sandbox_id: sandboxId,
    state,
    lease_id: leaseId,
    expires_at_unix_ms: expiresAt,
  };
}

export function decodeSandboxStatus(raw: StrictJsonValue): SandboxStatus {
  const obj = requireObject(raw, new Set(["version", "sandbox_id", "state"]));
  const version = requireVersion(obj["version"]);
  const sandboxId = obj["sandbox_id"];
  const state = requireSandboxState(obj["state"]);
  if (!isValidIdentifier(sandboxId)) {
    malformed();
  }
  return { version, sandbox_id: sandboxId, state };
}

export function decodeLease(raw: StrictJsonValue): Lease {
  const obj = requireObject(
    raw,
    new Set(["version", "lease_id", "sandbox_id", "expires_at_unix_ms"]),
  );
  const version = requireVersion(obj["version"]);
  const leaseId = obj["lease_id"];
  const sandboxId = obj["sandbox_id"];
  const expiresAt = obj["expires_at_unix_ms"];
  if (
    !isValidIdentifier(leaseId) ||
    !isValidIdentifier(sandboxId) ||
    !isSafeNonNegativeInt(expiresAt) ||
    expiresAt < 1
  ) {
    malformed();
  }
  return {
    version,
    lease_id: leaseId,
    sandbox_id: sandboxId,
    expires_at_unix_ms: expiresAt,
  };
}

export function decodeExecResult(raw: StrictJsonValue): ExecResult {
  const obj = requireObject(
    raw,
    new Set([
      "version",
      "termination",
      "exit_code",
      "signal",
      "stdout",
      "stderr",
      "stdout_truncated",
      "stderr_truncated",
      "duration_ms",
    ]),
  );
  const version = requireVersion(obj["version"]);
  const termination = obj["termination"];
  const exitCode = obj["exit_code"];
  const signal = obj["signal"];
  const stdout = obj["stdout"];
  const stderr = obj["stderr"];
  const stdoutTruncated = obj["stdout_truncated"];
  const stderrTruncated = obj["stderr_truncated"];
  const durationMs = obj["duration_ms"];

  if (
    typeof termination !== "string" ||
    !EXEC_TERMINATIONS.has(termination as ExecTerminationKind) ||
    typeof stdout !== "string" ||
    typeof stderr !== "string" ||
    typeof stdoutTruncated !== "boolean" ||
    typeof stderrTruncated !== "boolean" ||
    !isSafeNonNegativeInt(durationMs)
  ) {
    malformed();
  }

  try {
    decodeBase64(stdout, MAX_EXEC_STREAM_BYTES);
    decodeBase64(stderr, MAX_EXEC_STREAM_BYTES);
  } catch {
    malformed();
  }

  const term = termination as ExecTerminationKind;
  if (term === "exited") {
    if (!isInt32(exitCode) || (signal !== undefined && signal !== null)) {
      malformed();
    }
    return {
      version,
      termination: term,
      exit_code: exitCode,
      stdout,
      stderr,
      stdout_truncated: stdoutTruncated,
      stderr_truncated: stderrTruncated,
      duration_ms: durationMs,
    };
  }
  if (term === "signaled") {
    if ((exitCode !== undefined && exitCode !== null) || !isInt32(signal) || signal <= 0) {
      malformed();
    }
    return {
      version,
      termination: term,
      signal,
      stdout,
      stderr,
      stdout_truncated: stdoutTruncated,
      stderr_truncated: stderrTruncated,
      duration_ms: durationMs,
    };
  }
  if ((exitCode !== undefined && exitCode !== null) || (signal !== undefined && signal !== null)) {
    malformed();
  }
  return {
    version,
    termination: term,
    stdout,
    stderr,
    stdout_truncated: stdoutTruncated,
    stderr_truncated: stderrTruncated,
    duration_ms: durationMs,
  };
}

export function decodeFileReadResult(raw: StrictJsonValue): FileReadResult {
  const obj = requireObject(
    raw,
    new Set(["version", "offset", "size", "modified_unix_ms", "eof", "data"]),
  );
  const version = requireVersion(obj["version"]);
  const offset = obj["offset"];
  const size = obj["size"];
  const modified = obj["modified_unix_ms"];
  const eof = obj["eof"];
  const data = obj["data"];

  if (
    !isSafeNonNegativeInt(offset) ||
    !isSafeNonNegativeInt(size) ||
    !isSafeNonNegativeInt(modified) ||
    typeof eof !== "boolean" ||
    typeof data !== "string"
  ) {
    malformed();
  }

  let decodedLen: number;
  try {
    decodedLen = decodeBase64(data, MAX_READ_BYTES).byteLength;
  } catch {
    malformed();
  }

  const end = offset + decodedLen;
  if (!Number.isSafeInteger(end)) {
    malformed();
  }
  const overrun = decodedLen > 0 && end > size;
  if (overrun || eof !== (end >= size)) {
    malformed();
  }

  return {
    version,
    offset,
    size,
    modified_unix_ms: modified,
    eof,
    data,
  };
}

export function decodeFileListing(raw: StrictJsonValue): FileListing {
  const obj = requireObject(raw, new Set(["version", "entries", "omitted"]));
  const version = requireVersion(obj["version"]);
  const rawEntries = obj["entries"];
  const omitted = obj["omitted"];

  if (!Array.isArray(rawEntries) || rawEntries.length > MAX_LIST_ENTRIES || !isUint32(omitted)) {
    malformed();
  }

  const entries: FileEntry[] = [];
  let prevNameBytes: Buffer | null = null;
  for (const item of rawEntries) {
    const entryObj = requireObject(item, new Set(["name", "kind", "size", "modified_unix_ms"]));
    const name = entryObj["name"];
    const kind = entryObj["kind"];
    const size = entryObj["size"];
    const modified = entryObj["modified_unix_ms"];

    if (
      !isValidEntryName(name) ||
      typeof kind !== "string" ||
      !FILE_KINDS.has(kind as FileKind) ||
      !isSafeNonNegativeInt(size) ||
      !isSafeNonNegativeInt(modified) ||
      (kind !== "file" && size !== 0)
    ) {
      malformed();
    }

    const nameBytes = Buffer.from(name, "utf8");
    if (prevNameBytes !== null && Buffer.compare(prevNameBytes, nameBytes) >= 0) {
      malformed();
    }
    prevNameBytes = nameBytes;

    entries.push({
      name,
      kind: kind as FileKind,
      size,
      modified_unix_ms: modified,
    });
  }

  return { version, entries, omitted };
}

export function decodeFileWriteResult(raw: StrictJsonValue): FileWriteResult {
  const obj = requireObject(raw, new Set(["version", "size", "sha256", "modified_unix_ms"]));
  const version = requireVersion(obj["version"]);
  const size = obj["size"];
  const sha256 = obj["sha256"];
  const modified = obj["modified_unix_ms"];
  if (
    !isSafeNonNegativeInt(size) ||
    size > MAX_WRITE_BYTES ||
    !isValidSha256(sha256) ||
    !isSafeNonNegativeInt(modified)
  ) {
    malformed();
  }
  return {
    version,
    size,
    sha256,
    modified_unix_ms: modified,
  };
}

export function decodeDirectoryCreateResult(raw: StrictJsonValue): DirectoryCreateResult {
  const obj = requireObject(raw, new Set(["version", "created"]));
  const version = requireVersion(obj["version"]);
  const created = obj["created"];
  if (typeof created !== "boolean") {
    malformed();
  }
  return { version, created };
}

export function decodeErrorEnvelope(raw: StrictJsonValue): ErrorEnvelope {
  const obj = requireObject(raw, new Set(["version", "code", "message"]));
  const version = requireVersion(obj["version"]);
  const code = obj["code"];
  const message = obj["message"];
  if (
    typeof code !== "string" ||
    !ERROR_CODES.has(code as ErrorCode) ||
    typeof message !== "string" ||
    message.length === 0 ||
    Buffer.byteLength(message, "utf8") > 1024
  ) {
    malformed();
  }
  return {
    version,
    code: code as ErrorCode,
    message,
  };
}

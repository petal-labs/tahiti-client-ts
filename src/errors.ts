import type { ClientErrorKind, ErrorCode } from "./types.js";

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

/**
 * Redacted client error carrying only its stable ADR-038 `kind` (and, for
 * `"server"` refusals, the HTTP `status` and stable `code`).
 *
 * Never retains server message text, request/response bodies, URLs, or raw
 * TLS/socket diagnostics.
 */
export class TahitiClientError extends Error {
  readonly kind: ClientErrorKind;
  readonly status: number | undefined;
  readonly code: ErrorCode | undefined;

  private constructor(kind: ClientErrorKind, status?: number, code?: ErrorCode) {
    super(
      kind === "server" && status !== undefined
        ? `server refused the request with status ${String(status)}`
        : kind,
    );
    this.name = "TahitiClientError";
    this.kind = kind;
    this.status = status;
    this.code = code;
    Object.freeze(this);
  }

  static invalidRequest(): TahitiClientError {
    return new TahitiClientError("invalid_request");
  }

  static of(kind: Exclude<ClientErrorKind, "server">): TahitiClientError {
    return new TahitiClientError(kind);
  }

  static server(status: number, code: ErrorCode): TahitiClientError {
    return new TahitiClientError("server", status, code);
  }

  toJSON(): { readonly kind: ClientErrorKind; readonly status?: number; readonly code?: ErrorCode } {
    if (this.kind === "server" && this.status !== undefined && this.code !== undefined) {
      return { kind: this.kind, status: this.status, code: this.code };
    }
    return { kind: this.kind };
  }

  [INSPECT_CUSTOM](): string {
    if (this.kind === "server" && this.status !== undefined && this.code !== undefined) {
      return `TahitiClientError { kind: "${this.kind}", status: ${String(this.status)}, code: "${this.code}" }`;
    }
    return `TahitiClientError { kind: "${this.kind}" }`;
  }
}

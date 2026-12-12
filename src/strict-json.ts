/**
 * Strict RFC 8259 JSON parser for untrusted protocol responses.
 *
 * Unlike `JSON.parse`:
 * - Decodes UTF-8 fatally (rejecting invalid byte sequences).
 * - Rejects duplicate keys in every object at any depth.
 * - Rejects `__proto__`, `constructor`, and `prototype` keys explicitly.
 * - Constructs every object with `Object.create(null)` to prevent prototype pollution.
 * - Rejects trailing non-whitespace bytes after the root value.
 * - Enforces a bounded nesting depth.
 */

export type StrictJsonValue =
  | null
  | boolean
  | number
  | string
  | readonly StrictJsonValue[]
  | StrictJsonObject;

export interface StrictJsonObject {
  readonly [key: string]: StrictJsonValue;
}

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_JSON_DEPTH = 32;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

class StrictJsonError extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = "StrictJsonError";
  }
}

class Parser {
  private readonly text: string;
  private pos = 0;

  constructor(text: string) {
    this.text = text;
  }

  parseRoot(): StrictJsonValue {
    this.skipWhitespace();
    if (this.pos >= this.text.length) {
      throw new StrictJsonError("empty input");
    }
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.pos !== this.text.length) {
      throw new StrictJsonError("trailing data");
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.text.length) {
      const ch = this.text.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): StrictJsonValue {
    if (depth > MAX_JSON_DEPTH) {
      throw new StrictJsonError("nesting depth exceeded");
    }
    this.skipWhitespace();
    if (this.pos >= this.text.length) {
      throw new StrictJsonError("unexpected end of input");
    }
    const ch = this.text.charCodeAt(this.pos);
    switch (ch) {
      case 0x7b: // '{'
        return this.parseObject(depth + 1);
      case 0x5b: // '['
        return this.parseArray(depth + 1);
      case 0x22: // '"'
        return this.parseString();
      case 0x74: // 't'
        return this.parseLiteral("true", true);
      case 0x66: // 'f'
        return this.parseLiteral("false", false);
      case 0x6e: // 'n'
        return this.parseLiteral("null", null);
      default:
        if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
          return this.parseNumber();
        }
        throw new StrictJsonError("unexpected token");
    }
  }

  private parseObject(depth: number): StrictJsonObject {
    this.pos += 1; // '{'
    const obj: Record<string, StrictJsonValue> = Object.create(null) as Record<
      string,
      StrictJsonValue
    >;
    this.skipWhitespace();
    if (this.pos < this.text.length && this.text.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1;
      return obj;
    }

    for (;;) {
      this.skipWhitespace();
      if (this.pos >= this.text.length || this.text.charCodeAt(this.pos) !== 0x22) {
        throw new StrictJsonError("expected string key");
      }
      const key = this.parseString();
      if (FORBIDDEN_KEYS.has(key)) {
        throw new StrictJsonError("forbidden object key");
      }
      if (Object.hasOwn(obj, key)) {
        throw new StrictJsonError("duplicate object key");
      }

      this.skipWhitespace();
      if (this.pos >= this.text.length || this.text.charCodeAt(this.pos) !== 0x3a) {
        throw new StrictJsonError("expected colon");
      }
      this.pos += 1;

      obj[key] = this.parseValue(depth);

      this.skipWhitespace();
      if (this.pos >= this.text.length) {
        throw new StrictJsonError("unterminated object");
      }
      const sep = this.text.charCodeAt(this.pos);
      if (sep === 0x7d) {
        this.pos += 1;
        return obj;
      }
      if (sep !== 0x2c) {
        throw new StrictJsonError("expected comma or closing brace");
      }
      this.pos += 1;
    }
  }

  private parseArray(depth: number): StrictJsonValue[] {
    this.pos += 1; // '['
    const arr: StrictJsonValue[] = [];
    this.skipWhitespace();
    if (this.pos < this.text.length && this.text.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1;
      return arr;
    }

    for (;;) {
      arr.push(this.parseValue(depth));
      this.skipWhitespace();
      if (this.pos >= this.text.length) {
        throw new StrictJsonError("unterminated array");
      }
      const sep = this.text.charCodeAt(this.pos);
      if (sep === 0x5d) {
        this.pos += 1;
        return arr;
      }
      if (sep !== 0x2c) {
        throw new StrictJsonError("expected comma or closing bracket");
      }
      this.pos += 1;
    }
  }

  private parseString(): string {
    this.pos += 1; // '"'
    let out = "";
    let segmentStart = this.pos;

    while (this.pos < this.text.length) {
      const ch = this.text.charCodeAt(this.pos);
      if (ch === 0x22) {
        out += this.text.slice(segmentStart, this.pos);
        this.pos += 1;
        return out;
      }
      if (ch < 0x20) {
        throw new StrictJsonError("unescaped control character");
      }
      if (ch === 0x5c) {
        out += this.text.slice(segmentStart, this.pos);
        this.pos += 1;
        if (this.pos >= this.text.length) {
          throw new StrictJsonError("unterminated escape");
        }
        const esc = this.text.charCodeAt(this.pos);
        this.pos += 1;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const hex = this.text.slice(this.pos, this.pos + 4);
            if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new StrictJsonError("invalid unicode escape");
            }
            this.pos += 4;
            out += String.fromCharCode(Number.parseInt(hex, 16));
            break;
          }
          default:
            throw new StrictJsonError("invalid escape sequence");
        }
        segmentStart = this.pos;
        continue;
      }
      this.pos += 1;
    }

    throw new StrictJsonError("unterminated string");
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.text.charCodeAt(this.pos) === 0x2d) {
      this.pos += 1;
    }
    if (this.pos >= this.text.length) {
      throw new StrictJsonError("invalid number");
    }
    const first = this.text.charCodeAt(this.pos);
    if (first === 0x30) {
      this.pos += 1;
    } else if (first >= 0x31 && first <= 0x39) {
      this.pos += 1;
      while (this.pos < this.text.length && isDigit(this.text.charCodeAt(this.pos))) {
        this.pos += 1;
      }
    } else {
      throw new StrictJsonError("invalid number");
    }

    if (this.pos < this.text.length && this.text.charCodeAt(this.pos) === 0x2e) {
      this.pos += 1;
      if (this.pos >= this.text.length || !isDigit(this.text.charCodeAt(this.pos))) {
        throw new StrictJsonError("invalid fraction");
      }
      while (this.pos < this.text.length && isDigit(this.text.charCodeAt(this.pos))) {
        this.pos += 1;
      }
    }

    if (
      this.pos < this.text.length &&
      (this.text.charCodeAt(this.pos) === 0x65 || this.text.charCodeAt(this.pos) === 0x45)
    ) {
      this.pos += 1;
      if (
        this.pos < this.text.length &&
        (this.text.charCodeAt(this.pos) === 0x2b || this.text.charCodeAt(this.pos) === 0x2d)
      ) {
        this.pos += 1;
      }
      if (this.pos >= this.text.length || !isDigit(this.text.charCodeAt(this.pos))) {
        throw new StrictJsonError("invalid exponent");
      }
      while (this.pos < this.text.length && isDigit(this.text.charCodeAt(this.pos))) {
        this.pos += 1;
      }
    }

    const num = Number(this.text.slice(start, this.pos));
    if (!Number.isFinite(num)) {
      throw new StrictJsonError("non-finite number");
    }
    return num;
  }

  private parseLiteral<T extends boolean | null>(literal: string, value: T): T {
    if (!this.text.startsWith(literal, this.pos)) {
      throw new StrictJsonError("invalid literal");
    }
    this.pos += literal.length;
    return value;
  }
}

function isDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

export function parseStrictJsonBytes(bytes: Uint8Array): StrictJsonValue {
  const text = UTF8_DECODER.decode(bytes);
  return new Parser(text).parseRoot();
}

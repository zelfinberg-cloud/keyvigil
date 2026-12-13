import canonicalizeLib from "canonicalize";
import { KvError } from "./errors.js";
import { utf8DecodeStrict, utf8Encode } from "./encoding.js";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

export interface JsonLimits {
  /** Maximum input size in bytes (UTF-8). */
  maxBytes: number;
  /** Maximum nesting depth of arrays/objects. */
  maxDepth: number;
  /** Maximum number of elements in any array. */
  maxArrayLength: number;
  /** Maximum length of any string (UTF-16 code units). */
  maxStringLength: number;
}

export const DEFAULT_JSON_LIMITS: JsonLimits = {
  maxBytes: 2 * 1024 * 1024,
  maxDepth: 32,
  maxArrayLength: 10_000,
  maxStringLength: 1_000_000
};

/** Limits used for OpenAPI documents, which are legitimately larger and deeper than receipts. */
export const OPENAPI_JSON_LIMITS: JsonLimits = {
  maxBytes: 20 * 1024 * 1024,
  maxDepth: 128,
  maxArrayLength: 100_000,
  maxStringLength: 5_000_000
};

function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (!(n >= 0xdc00 && n <= 0xdfff)) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Asserts that a value is within the I-JSON data model required by RFC 8785:
 * plain objects, arrays, strings without lone surrogates, finite numbers, booleans and null.
 */
export function assertJsonValue(value: unknown, maxDepth = 256, depth = 0): asserts value is JsonValue {
  if (depth > maxDepth) throw new KvError("JSON_TOO_DEEP", `JSON nesting exceeds ${maxDepth} levels.`);
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) throw new KvError("INVALID_UNICODE", "Strings must not contain lone surrogates.");
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new KvError("INVALID_NUMBER", "NaN and Infinity are not valid JSON numbers.");
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) assertJsonValue(item, maxDepth, depth + 1);
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new KvError("INVALID_JSON_VALUE", "Only plain JSON objects can be canonicalized.");
    }
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (hasLoneSurrogate(k)) throw new KvError("INVALID_UNICODE", "Object keys must not contain lone surrogates.");
      if (v === undefined) throw new KvError("INVALID_JSON_VALUE", `Property "${k}" is undefined.`);
      assertJsonValue(v, maxDepth, depth + 1);
    }
    return;
  }
  throw new KvError("INVALID_JSON_VALUE", `Unsupported JSON value of type ${typeof value}.`);
}

/** RFC 8785 JSON Canonicalization Scheme. Returns the canonical JSON text. */
export function canonicalize(value: unknown): string {
  assertJsonValue(value);
  const out = canonicalizeLib(value);
  if (typeof out !== "string") throw new KvError("INVALID_JSON_VALUE", "Value cannot be canonicalized.");
  return out;
}

/** RFC 8785 canonical UTF-8 bytes. */
export function canonicalBytes(value: unknown): Uint8Array {
  return utf8Encode(canonicalize(value));
}

/**
 * Strict JSON parser for untrusted input. Unlike JSON.parse it rejects duplicate object keys,
 * integers outside the IEEE-754 safe range, invalid UTF-8, excessive nesting, oversized arrays
 * and oversized strings. It never evaluates content.
 */
export function parseStrictJson(input: string | Uint8Array, limits: Partial<JsonLimits> = {}): JsonValue {
  const lim: JsonLimits = { ...DEFAULT_JSON_LIMITS, ...limits };
  let text: string;
  if (typeof input === "string") {
    if (utf8Encode(input).length > lim.maxBytes) throw new KvError("JSON_TOO_LARGE", `JSON exceeds ${lim.maxBytes} bytes.`);
    text = input;
  } else {
    if (input.length > lim.maxBytes) throw new KvError("JSON_TOO_LARGE", `JSON exceeds ${lim.maxBytes} bytes.`);
    text = utf8DecodeStrict(input);
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  let pos = 0;

  const fail = (msg: string): never => {
    throw new KvError("MALFORMED_JSON", `${msg} at position ${pos}.`);
  };
  const ws = () => {
    while (pos < text.length) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) pos++;
      else break;
    }
  };
  const parseString = (): string => {
    pos++;
    let out = "";
    let start = pos;
    while (true) {
      if (pos >= text.length) fail("Unterminated string");
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        out += text.slice(start, pos);
        pos++;
        break;
      }
      if (c < 0x20) fail("Unescaped control character in string");
      if (c === 0x5c) {
        out += text.slice(start, pos);
        const e = text[pos + 1];
        pos += 2;
        switch (e) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("Invalid unicode escape");
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
            break;
          }
          default: fail("Invalid escape sequence");
        }
        start = pos;
      } else {
        pos++;
      }
      if (out.length + (pos - start) > lim.maxStringLength) {
        throw new KvError("JSON_STRING_TOO_LONG", `String exceeds ${lim.maxStringLength} characters.`);
      }
    }
    if (hasLoneSurrogate(out)) throw new KvError("INVALID_UNICODE", "Strings must not contain lone surrogates.");
    return out;
  };
  const parseNumber = (): number => {
    const m = /^-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(pos, pos + 400));
    if (!m) fail("Invalid number");
    const lit = m![0];
    pos += lit.length;
    const n = Number(lit);
    if (!Number.isFinite(n)) throw new KvError("INVALID_NUMBER", "Number is outside the IEEE-754 double range.");
    if (!m![1] && !m![2] && !Number.isSafeInteger(n)) {
      throw new KvError("UNSUPPORTED_NUMBER_PRECISION", "Integer exceeds the IEEE-754 safe integer range and would lose precision.");
    }
    return n;
  };
  const parseValue = (depth: number): JsonValue => {
    if (depth > lim.maxDepth) throw new KvError("JSON_TOO_DEEP", `JSON nesting exceeds ${lim.maxDepth} levels.`);
    ws();
    const c = text[pos];
    if (c === "{") {
      pos++;
      const obj: Record<string, JsonValue> = Object.create(null);
      const seen = new Set<string>();
      ws();
      if (text[pos] === "}") {
        pos++;
        return Object.assign({}, obj);
      }
      while (true) {
        ws();
        if (text[pos] !== '"') fail("Expected string key");
        const key = parseString();
        if (seen.has(key)) throw new KvError("DUPLICATE_KEY", `Duplicate object key "${key}".`);
        seen.add(key);
        ws();
        if (text[pos] !== ":") fail("Expected ':'");
        pos++;
        obj[key] = parseValue(depth + 1);
        ws();
        if (text[pos] === ",") { pos++; continue; }
        if (text[pos] === "}") { pos++; break; }
        fail("Expected ',' or '}'");
      }
      const plain: Record<string, JsonValue> = {};
      for (const k of Object.keys(obj)) {
        Object.defineProperty(plain, k, { value: obj[k], enumerable: true, writable: true, configurable: true });
      }
      return plain;
    }
    if (c === "[") {
      pos++;
      const arr: JsonValue[] = [];
      ws();
      if (text[pos] === "]") { pos++; return arr; }
      while (true) {
        arr.push(parseValue(depth + 1));
        if (arr.length > lim.maxArrayLength) throw new KvError("JSON_ARRAY_TOO_LARGE", `Array exceeds ${lim.maxArrayLength} elements.`);
        ws();
        if (text[pos] === ",") { pos++; continue; }
        if (text[pos] === "]") { pos++; break; }
        fail("Expected ',' or ']'");
      }
      return arr;
    }
    if (c === '"') return parseString();
    if (c === "t" && text.startsWith("true", pos)) { pos += 4; return true; }
    if (c === "f" && text.startsWith("false", pos)) { pos += 5; return false; }
    if (c === "n" && text.startsWith("null", pos)) { pos += 4; return null; }
    if (c === "-" || (c !== undefined && c >= "0" && c <= "9")) return parseNumber();
    return fail("Unexpected token");
  };
  const value = parseValue(0);
  ws();
  if (pos !== text.length) fail("Unexpected trailing content");
  return value;
}

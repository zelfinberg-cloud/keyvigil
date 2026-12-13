import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);

// src/run.ts
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// ../core/dist/types.js
var SEVERITIES = ["critical", "high", "medium", "low", "info"];
var SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
var DEFAULT_POLICY = { minOverlapHours: 48, maxKeyAgeDays: 180, minRsaBits: 2048 };

// ../core/dist/crypto/errors.js
var KvError = class extends Error {
  code;
  constructor(code, message) {
    super(message);
    this.name = "KvError";
    this.code = code;
  }
};

// ../core/dist/crypto/encoding.js
var B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
var B64URL_LOOKUP = new Map([...B64URL_ALPHABET].map((c, i) => [c, i]));
function utf8Encode(text) {
  return new TextEncoder().encode(text);
}
function utf8DecodeStrict(bytes) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new KvError("INVALID_UTF8", "Input is not valid UTF-8.");
  }
}
function base64urlEncode(bytes) {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = bytes[i] << 16 | bytes[i + 1] << 8 | bytes[i + 2];
    out += B64URL_ALPHABET[n >> 18 & 63] + B64URL_ALPHABET[n >> 12 & 63] + B64URL_ALPHABET[n >> 6 & 63] + B64URL_ALPHABET[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += B64URL_ALPHABET[n >> 18 & 63] + B64URL_ALPHABET[n >> 12 & 63];
  } else if (rest === 2) {
    const n = bytes[i] << 16 | bytes[i + 1] << 8;
    out += B64URL_ALPHABET[n >> 18 & 63] + B64URL_ALPHABET[n >> 12 & 63] + B64URL_ALPHABET[n >> 6 & 63];
  }
  return out;
}
function base64urlDecodeStrict(text, expectedLength) {
  if (typeof text !== "string" || text.length % 4 === 1) {
    throw new KvError("INVALID_BASE64URL", "Malformed base64url value.");
  }
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of text) {
    const v = B64URL_LOOKUP.get(ch);
    if (v === void 0)
      throw new KvError("INVALID_BASE64URL", "Malformed base64url value.");
    buffer = buffer << 6 | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push(buffer >> bits & 255);
    }
  }
  if (bits > 0 && (buffer & (1 << bits) - 1) !== 0) {
    throw new KvError("INVALID_BASE64URL", "Non-canonical base64url value.");
  }
  const bytes = Uint8Array.from(out);
  if (expectedLength !== void 0 && bytes.length !== expectedLength) {
    throw new KvError("INVALID_LENGTH", `Expected ${expectedLength} bytes, received ${bytes.length}.`);
  }
  return bytes;
}
function bytesToHex(bytes) {
  let s3 = "";
  for (const b of bytes)
    s3 += b.toString(16).padStart(2, "0");
  return s3;
}

// ../../node_modules/.pnpm/canonicalize@5.1.0/node_modules/canonicalize/lib/canonicalize.js
function serializeString(value) {
  if (!value.isWellFormed()) {
    throw new Error("Lone surrogate is not allowed");
  }
  return JSON.stringify(value);
}
function serializePrimitive(value) {
  switch (typeof value) {
    case "number":
      if (isNaN(value)) {
        throw new Error("NaN is not allowed");
      }
      if (!isFinite(value)) {
        throw new Error("Infinity is not allowed");
      }
      return JSON.stringify(value);
    case "string":
      return serializeString(value);
    case "boolean":
      return value ? "true" : "false";
    default:
      return JSON.stringify(value);
  }
}
function enterValue(value, seen) {
  let wrappers = null;
  while (value !== null && typeof value === "object" && typeof value.toJSON === "function") {
    if (seen.has(value)) {
      throw new Error("Circular reference detected");
    }
    seen.add(value);
    (wrappers ??= []).push(value);
    value = value.toJSON();
  }
  if (value instanceof Number || value instanceof String || value instanceof Boolean) {
    value = value.valueOf();
  }
  if (value === null || typeof value !== "object") {
    if (wrappers !== null) {
      for (const wrapper of wrappers) seen.delete(wrapper);
    }
    return serializePrimitive(value);
  }
  if (seen.has(value)) {
    throw new Error("Circular reference detected");
  }
  seen.add(value);
  return {
    container: value,
    // null marks an array frame; object frames carry their sorted keys.
    // `sort()`'s default comparator orders by UTF-16 code unit, which is the
    // order JCS requires.
    keys: Array.isArray(value) ? null : Object.keys(value).sort(),
    // Next child to serialize; the frame resumes here after a nested
    // container's subtree completes.
    index: 0,
    // Whether no member has been emitted yet (controls comma placement).
    first: true,
    // toJSON wrappers to release from `seen` when this frame completes.
    wrappers
  };
}
function canonicalize(object) {
  if (object === null || typeof object !== "object") {
    return serializePrimitive(object);
  }
  const seen = /* @__PURE__ */ new Set();
  const root = enterValue(object, seen);
  if (typeof root !== "object") {
    return root;
  }
  let result = root.keys === null ? "[" : "{";
  const stack = [root];
  outer:
    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      const container = frame.container;
      if (frame.keys === null) {
        while (frame.index < container.length) {
          const i = frame.index++;
          if (i > 0) {
            result += ",";
          }
          const element = container[i];
          const value = element === void 0 || typeof element === "symbol" || typeof element === "function" ? null : element;
          if (value === null || typeof value !== "object") {
            result += serializePrimitive(value);
            continue;
          }
          const child = enterValue(value, seen);
          if (typeof child !== "object") {
            result += child === void 0 ? "null" : child;
            continue;
          }
          result += child.keys === null ? "[" : "{";
          stack.push(child);
          continue outer;
        }
        result += "]";
      } else {
        const keys = frame.keys;
        while (frame.index < keys.length) {
          const key = keys[frame.index++];
          const value = container[key];
          if (value === void 0 || typeof value === "symbol" || typeof value === "function") {
            continue;
          }
          if (value === null || typeof value !== "object") {
            if (frame.first) {
              frame.first = false;
            } else {
              result += ",";
            }
            result += serializeString(key) + ":" + serializePrimitive(value);
            continue;
          }
          const child = enterValue(value, seen);
          if (child === void 0) {
            continue;
          }
          if (frame.first) {
            frame.first = false;
          } else {
            result += ",";
          }
          result += serializeString(key) + ":";
          if (typeof child !== "object") {
            result += child;
            continue;
          }
          result += child.keys === null ? "[" : "{";
          stack.push(child);
          continue outer;
        }
        result += "}";
      }
      seen.delete(container);
      if (frame.wrappers !== null) {
        for (const wrapper of frame.wrappers) seen.delete(wrapper);
      }
      stack.pop();
    }
  return result;
}

// ../core/dist/crypto/jcs.js
var DEFAULT_JSON_LIMITS = {
  maxBytes: 2 * 1024 * 1024,
  maxDepth: 32,
  maxArrayLength: 1e4,
  maxStringLength: 1e6
};
var OPENAPI_JSON_LIMITS = {
  maxBytes: 20 * 1024 * 1024,
  maxDepth: 128,
  maxArrayLength: 1e5,
  maxStringLength: 5e6
};
function hasLoneSurrogate(s3) {
  for (let i = 0; i < s3.length; i++) {
    const c = s3.charCodeAt(i);
    if (c >= 55296 && c <= 56319) {
      const n = s3.charCodeAt(i + 1);
      if (!(n >= 56320 && n <= 57343))
        return true;
      i++;
    } else if (c >= 56320 && c <= 57343) {
      return true;
    }
  }
  return false;
}
function assertJsonValue(value, maxDepth = 256, depth = 0) {
  if (depth > maxDepth)
    throw new KvError("JSON_TOO_DEEP", `JSON nesting exceeds ${maxDepth} levels.`);
  if (value === null || typeof value === "boolean")
    return;
  if (typeof value === "string") {
    if (hasLoneSurrogate(value))
      throw new KvError("INVALID_UNICODE", "Strings must not contain lone surrogates.");
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value))
      throw new KvError("INVALID_NUMBER", "NaN and Infinity are not valid JSON numbers.");
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value)
      assertJsonValue(item, maxDepth, depth + 1);
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new KvError("INVALID_JSON_VALUE", "Only plain JSON objects can be canonicalized.");
    }
    for (const [k, v] of Object.entries(value)) {
      if (hasLoneSurrogate(k))
        throw new KvError("INVALID_UNICODE", "Object keys must not contain lone surrogates.");
      if (v === void 0)
        throw new KvError("INVALID_JSON_VALUE", `Property "${k}" is undefined.`);
      assertJsonValue(v, maxDepth, depth + 1);
    }
    return;
  }
  throw new KvError("INVALID_JSON_VALUE", `Unsupported JSON value of type ${typeof value}.`);
}
function canonicalize2(value) {
  assertJsonValue(value);
  const out = canonicalize(value);
  if (typeof out !== "string")
    throw new KvError("INVALID_JSON_VALUE", "Value cannot be canonicalized.");
  return out;
}
function canonicalBytes(value) {
  return utf8Encode(canonicalize2(value));
}
function parseStrictJson(input, limits = {}) {
  const lim = { ...DEFAULT_JSON_LIMITS, ...limits };
  let text;
  if (typeof input === "string") {
    if (utf8Encode(input).length > lim.maxBytes)
      throw new KvError("JSON_TOO_LARGE", `JSON exceeds ${lim.maxBytes} bytes.`);
    text = input;
  } else {
    if (input.length > lim.maxBytes)
      throw new KvError("JSON_TOO_LARGE", `JSON exceeds ${lim.maxBytes} bytes.`);
    text = utf8DecodeStrict(input);
  }
  if (text.charCodeAt(0) === 65279)
    text = text.slice(1);
  let pos = 0;
  const fail = (msg) => {
    throw new KvError("MALFORMED_JSON", `${msg} at position ${pos}.`);
  };
  const ws = () => {
    while (pos < text.length) {
      const c = text.charCodeAt(pos);
      if (c === 32 || c === 10 || c === 13 || c === 9)
        pos++;
      else
        break;
    }
  };
  const parseString = () => {
    pos++;
    let out = "";
    let start = pos;
    while (true) {
      if (pos >= text.length)
        fail("Unterminated string");
      const c = text.charCodeAt(pos);
      if (c === 34) {
        out += text.slice(start, pos);
        pos++;
        break;
      }
      if (c < 32)
        fail("Unescaped control character in string");
      if (c === 92) {
        out += text.slice(start, pos);
        const e = text[pos + 1];
        pos += 2;
        switch (e) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "	";
            break;
          case "u": {
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex))
              fail("Invalid unicode escape");
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
            break;
          }
          default:
            fail("Invalid escape sequence");
        }
        start = pos;
      } else {
        pos++;
      }
      if (out.length + (pos - start) > lim.maxStringLength) {
        throw new KvError("JSON_STRING_TOO_LONG", `String exceeds ${lim.maxStringLength} characters.`);
      }
    }
    if (hasLoneSurrogate(out))
      throw new KvError("INVALID_UNICODE", "Strings must not contain lone surrogates.");
    return out;
  };
  const parseNumber = () => {
    const m = /^-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(pos, pos + 400));
    if (!m)
      fail("Invalid number");
    const lit = m[0];
    pos += lit.length;
    const n = Number(lit);
    if (!Number.isFinite(n))
      throw new KvError("INVALID_NUMBER", "Number is outside the IEEE-754 double range.");
    if (!m[1] && !m[2] && !Number.isSafeInteger(n)) {
      throw new KvError("UNSUPPORTED_NUMBER_PRECISION", "Integer exceeds the IEEE-754 safe integer range and would lose precision.");
    }
    return n;
  };
  const parseValue = (depth) => {
    if (depth > lim.maxDepth)
      throw new KvError("JSON_TOO_DEEP", `JSON nesting exceeds ${lim.maxDepth} levels.`);
    ws();
    const c = text[pos];
    if (c === "{") {
      pos++;
      const obj2 = /* @__PURE__ */ Object.create(null);
      const seen = /* @__PURE__ */ new Set();
      ws();
      if (text[pos] === "}") {
        pos++;
        return Object.assign({}, obj2);
      }
      while (true) {
        ws();
        if (text[pos] !== '"')
          fail("Expected string key");
        const key = parseString();
        if (seen.has(key))
          throw new KvError("DUPLICATE_KEY", `Duplicate object key "${key}".`);
        seen.add(key);
        ws();
        if (text[pos] !== ":")
          fail("Expected ':'");
        pos++;
        obj2[key] = parseValue(depth + 1);
        ws();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "}") {
          pos++;
          break;
        }
        fail("Expected ',' or '}'");
      }
      const plain = {};
      for (const k of Object.keys(obj2)) {
        Object.defineProperty(plain, k, { value: obj2[k], enumerable: true, writable: true, configurable: true });
      }
      return plain;
    }
    if (c === "[") {
      pos++;
      const arr2 = [];
      ws();
      if (text[pos] === "]") {
        pos++;
        return arr2;
      }
      while (true) {
        arr2.push(parseValue(depth + 1));
        if (arr2.length > lim.maxArrayLength)
          throw new KvError("JSON_ARRAY_TOO_LARGE", `Array exceeds ${lim.maxArrayLength} elements.`);
        ws();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "]") {
          pos++;
          break;
        }
        fail("Expected ',' or ']'");
      }
      return arr2;
    }
    if (c === '"')
      return parseString();
    if (c === "t" && text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (c === "f" && text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (c === "n" && text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (c === "-" || c !== void 0 && c >= "0" && c <= "9")
      return parseNumber();
    return fail("Unexpected token");
  };
  const value = parseValue(0);
  ws();
  if (pos !== text.length)
    fail("Unexpected trailing content");
  return value;
}

// ../../node_modules/.pnpm/@noble+hashes@2.5.0/node_modules/@noble/hashes/_u64.js
var fromNumH = (n) => n / 2 ** 32 | 0;
var fromNumL = (n) => n >>> 0;
function setU64FromNum(view, byteOffset, n, isLE) {
  const h = fromNumH(n);
  const l = fromNumL(n);
  view.setUint32(byteOffset, isLE ? l : h, isLE);
  view.setUint32(byteOffset + 4, isLE ? h : l, isLE);
}

// ../../node_modules/.pnpm/@noble+hashes@2.5.0/node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr2) {
  return new DataView(arr2.buffer, arr2.byteOffset, arr2.byteLength);
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// ../../node_modules/.pnpm/@noble+hashes@2.5.0/node_modules/@noble/hashes/_md.js
var HashMD = class {
  blockLen;
  outputLen;
  canXOF = false;
  padOffset;
  isLE;
  // For partial updates less than block size
  buffer;
  view;
  finished = false;
  length = 0;
  pos = 0;
  destroyed = false;
  constructor(blockLen, outputLen, padOffset, isLE) {
    anumber(blockLen, "blockLen");
    anumber(outputLen, "outputLen");
    anumber(padOffset, "padOffset");
    abool(isLE, "isLE");
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    let processed = false;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
          buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
          this.process(view, 0);
          buffer.fill(0);
          pos += blockLen;
          processed = true;
          continue;
        }
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        processed = true;
        continue;
      }
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
        processed = true;
      }
    }
    this.length += data.length;
    if (processed)
      this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    buffer.fill(0, pos);
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      buffer.fill(0);
    }
    setU64FromNum(view, blockLen - 8, this.length * 8, isLE);
    this.process(view, 0);
    this.roundClean();
    const len = this.outputLen;
    const outLen = len / 4;
    const state = this.get();
    if (len % 4 || outLen > state.length)
      throw new Error("invalid outputLen");
    for (let i = 0, p = 0; i < outLen; i++, p += 4) {
      const w = state[i];
      if (isLE) {
        out[p] = w;
        out[p + 1] = w >>> 8;
        out[p + 2] = w >>> 16;
        out[p + 3] = w >>> 24;
      } else {
        out[p] = w >>> 24;
        out[p + 1] = w >>> 16;
        out[p + 2] = w >>> 8;
        out[p + 3] = w;
      }
    }
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneIntoMeta(to) {
    const { buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (pos)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
function _primeRoots(out, fn, check) {
  let h = 0;
  for (let p = 2, i = 0; i < out.length; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d === p) {
      const w = fn(p) % 1 * 2 ** 32 | 0;
      out[i++] = w;
      h = (h << 5) - h + w | 0;
    }
  }
  if (h !== check)
    throw new Error("invalid SHA2 constants");
  return out;
}
var SHA256_IV = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Uint32Array(8),
  Math.sqrt,
  -1516613119
);
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// ../../node_modules/.pnpm/@noble+hashes@2.5.0/node_modules/@noble/hashes/sha2.js
var SHA256_K = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Int32Array(64),
  Math.cbrt,
  -366505483
);
var SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
var sha256OneShotBusy = false;
function setBig32(out, pos, word) {
  out[pos] = word >>> 24;
  out[pos + 1] = word >>> 16;
  out[pos + 2] = word >>> 8;
  out[pos + 3] = word;
}
var SHA256_S = /* @__PURE__ */ new Int32Array(8);
function sha256Compress(S, W) {
  let A = S[0], B = S[1], C = S[2], D = S[3], E = S[4], F = S[5], G2 = S[6], H2 = S[7];
  let T1 = 0, T2 = 0;
  for (let i = 0; i < 64; i += 2) {
    const j = i & 15;
    let w0 = W[j];
    if (i >= 16) {
      const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
      w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j] = w0;
    }
    T1 = ((H2 + SHA256_K[i] | 0) + w0 | 0) + (G2 ^ E & (F ^ G2)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H2 = G2;
    G2 = F;
    F = E;
    E = D + T1 | 0;
    D = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
    const j1 = i + 1 & 15;
    let w1 = W[j1];
    if (i >= 16) {
      const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
      w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j1] = w1;
    }
    T1 = ((H2 + SHA256_K[i + 1] | 0) + w1 | 0) + (G2 ^ E & (F ^ G2)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H2 = G2;
    G2 = F;
    F = E;
    E = D + T1 | 0;
    D = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
  }
  S[0] = A + S[0] | 0;
  S[1] = B + S[1] | 0;
  S[2] = C + S[2] | 0;
  S[3] = D + S[3] | 0;
  S[4] = E + S[4] | 0;
  S[5] = F + S[5] | 0;
  S[6] = G2 + S[6] | 0;
  S[7] = H2 + S[7] | 0;
}
function sha256OneShotCore(input, len, IV, outputLen, W, S) {
  S.set(IV);
  for (let start = 0; ; start += 64) {
    const blockLen = Math.min(64, Math.max(0, len - start));
    let pos = 0;
    for (; pos + 4 <= blockLen; pos += 4) {
      const offset = start + pos;
      W[pos >>> 2] = input[offset] << 24 | input[offset + 1] << 16 | input[offset + 2] << 8 | input[offset + 3];
    }
    for (let i = pos >>> 2; i < 16; i++)
      W[i] = 0;
    let word = 0;
    let shift = 24;
    for (; pos < blockLen; pos++, shift -= 8)
      word |= input[start + pos] << shift;
    if (len >= start && blockLen < 64)
      W[pos >>> 2] = word | 128 << shift;
    const last = len - start < 56;
    if (last)
      W[15] = len * 8;
    sha256Compress(S, W);
    if (last)
      break;
  }
  const out = new Uint8Array(outputLen);
  for (let pos = 0; pos < outputLen; pos += 4)
    setBig32(out, pos, S[pos >>> 2]);
  return out;
}
function sha256HashOneShot(input, len, IV, outputLen) {
  const shared = !sha256OneShotBusy;
  const W = shared ? SHA256_W : new Int32Array(16);
  const S = shared ? SHA256_S : new Int32Array(8);
  if (shared)
    sha256OneShotBusy = true;
  try {
    return sha256OneShotCore(input, len, IV, outputLen, W, S);
  } finally {
    for (let i = 0; i < 16; i++)
      W[i] = 0;
    for (let i = 0; i < 8; i++)
      S[i] = 0;
    if (shared)
      sha256OneShotBusy = false;
  }
}
function sha256Wrap(stateful, IV) {
  const outputLen = stateful.outputLen;
  return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
}
var SHA2_32B = class extends HashMD {
  // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
  S;
  constructor(outputLen, IV) {
    super(64, outputLen, 8, false);
    const S = new Int32Array(8);
    S.set(IV);
    this.S = S;
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getInt32(offset, false);
    sha256Compress(this.S, SHA256_W);
  }
  roundClean() {
    for (let i = 0; i < 16; i++)
      SHA256_W[i] = 0;
  }
  destroy() {
    this.destroyed = true;
    this.buffer.fill(0);
    for (let i = 0; i < 8; i++)
      this.S[i] = 0;
  }
};
var _SHA256 = class extends SHA2_32B {
  constructor() {
    super(32, SHA256_IV);
  }
};
var SHA512_K = /* @__PURE__ */ (() => {
  const K = new Uint32Array(160);
  const big = BigInt;
  const _2n = big(2);
  const _3n = big(3);
  const _2_32n = big(2 ** 32);
  for (let p = 2, i = 0; i < 160; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d < p)
      continue;
    const n = big(p) << big(192);
    let y = big(Math.ceil(Math.cbrt(p) * 2 ** 40)) << big(24);
    let x;
    do {
      x = y;
      y = (_2n * x + n / (x * x)) / _3n;
    } while (y < x);
    K[i++] = Number(x / _2_32n);
    K[i++] = Number(x % _2_32n);
  }
  return K;
})();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(16);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(16);
var SHA512_S = /* @__PURE__ */ new Int32Array(16);
var sha512OneShotBusy = false;
function sha512Compress(S, Wh, Wl) {
  let Ah = S[0] | 0;
  let Al = S[1] | 0;
  let Bh = S[2] | 0;
  let Bl = S[3] | 0;
  let Ch = S[4] | 0;
  let Cl = S[5] | 0;
  let Dh = S[6] | 0;
  let Dl = S[7] | 0;
  let Eh = S[8] | 0;
  let El = S[9] | 0;
  let Fh = S[10] | 0;
  let Fl = S[11] | 0;
  let Gh = S[12] | 0;
  let Gl = S[13] | 0;
  let Hh = S[14] | 0;
  let Hl = S[15] | 0;
  for (let i = 0; i < 80; i++) {
    const j = i & 15;
    if (i >= 16) {
      const xh = Wh[j + 1 & 15];
      const xl = Wl[j + 1 & 15];
      const yh = Wh[j + 14 & 15];
      const yl = Wl[j + 14 & 15];
      const s0h = xh >>> 1 ^ xl << 31 ^ xh >>> 8 ^ xl << 24 ^ xh >>> 7;
      const s0l = xh << 31 ^ xl >>> 1 ^ xh << 24 ^ xl >>> 8 ^ xh << 25 ^ xl >>> 7;
      const s1h = yh >>> 19 ^ yl << 13 ^ yh << 3 ^ yl >>> 29 ^ yh >>> 6;
      const s1l = yh << 13 ^ yl >>> 19 ^ yh >>> 29 ^ yl << 3 ^ yh << 26 ^ yl >>> 6;
      const lo = Wl[j + 9 & 15] + Wl[j] + (s0l >>> 0) + (s1l >>> 0);
      Wh[j] = Wh[j + 9 & 15] + Wh[j] + s0h + s1h + (lo / 2 ** 32 | 0);
      Wl[j] = lo;
    }
    const S1h = Eh >>> 14 ^ El << 18 ^ Eh >>> 18 ^ El << 14 ^ Eh << 23 ^ El >>> 9;
    const S1l = Eh << 18 ^ El >>> 14 ^ Eh << 14 ^ El >>> 18 ^ Eh >>> 9 ^ El << 23;
    const t1l = (Hl >>> 0) + SHA512_K[2 * i + 1] + Wl[j] + ((Gl ^ El & (Fl ^ Gl)) >>> 0) + (S1l >>> 0);
    const T1h = Hh + SHA512_K[2 * i] + Wh[j] + (Gh ^ Eh & (Fh ^ Gh)) + S1h;
    const S0h = Ah >>> 28 ^ Al << 4 ^ Ah << 30 ^ Al >>> 2 ^ Ah << 25 ^ Al >>> 7;
    const S0l = Ah << 4 ^ Al >>> 28 ^ Ah >>> 2 ^ Al << 30 ^ Ah >>> 7 ^ Al << 25;
    const MAJh = Ah & Bh ^ Ch & (Ah ^ Bh);
    const MAJl = Al & Bl ^ Cl & (Al ^ Bl);
    Hh = Gh;
    Hl = Gl;
    Gh = Fh;
    Gl = Fl;
    Fh = Eh;
    Fl = El;
    const el = (Dl >>> 0) + t1l;
    Eh = Dh + T1h + (el / 2 ** 32 | 0) | 0;
    El = el | 0;
    Dh = Ch;
    Dl = Cl;
    Ch = Bh;
    Cl = Bl;
    Bh = Ah;
    Bl = Al;
    const al = t1l + (S0l >>> 0) + (MAJl >>> 0);
    Ah = T1h + S0h + MAJh + (al / 2 ** 32 | 0) | 0;
    Al = al | 0;
  }
  let l = (S[1] >>> 0) + (Al >>> 0);
  S[0] += Ah + (l / 2 ** 32 | 0);
  S[1] = l;
  l = (S[3] >>> 0) + (Bl >>> 0);
  S[2] += Bh + (l / 2 ** 32 | 0);
  S[3] = l;
  l = (S[5] >>> 0) + (Cl >>> 0);
  S[4] += Ch + (l / 2 ** 32 | 0);
  S[5] = l;
  l = (S[7] >>> 0) + (Dl >>> 0);
  S[6] += Dh + (l / 2 ** 32 | 0);
  S[7] = l;
  l = (S[9] >>> 0) + (El >>> 0);
  S[8] += Eh + (l / 2 ** 32 | 0);
  S[9] = l;
  l = (S[11] >>> 0) + (Fl >>> 0);
  S[10] += Fh + (l / 2 ** 32 | 0);
  S[11] = l;
  l = (S[13] >>> 0) + (Gl >>> 0);
  S[12] += Gh + (l / 2 ** 32 | 0);
  S[13] = l;
  l = (S[15] >>> 0) + (Hl >>> 0);
  S[14] += Hh + (l / 2 ** 32 | 0);
  S[15] = l;
}
function sha512PaddedWord(input, len, pos) {
  if (pos + 4 <= len)
    return input[pos] << 24 | input[pos + 1] << 16 | input[pos + 2] << 8 | input[pos + 3];
  let word = 0;
  for (let k = 0; k < 4 && pos + k <= len; k++)
    word |= (pos + k < len ? input[pos + k] : 128) << 24 - 8 * k;
  return word;
}
function sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl) {
  S.set(IV);
  const end = len < 112 ? 128 : 256;
  for (let block = 0; block < end; block += 128) {
    for (let i = 0; i < 16; i++) {
      Wh[i] = sha512PaddedWord(input, len, block + i * 8);
      Wl[i] = sha512PaddedWord(input, len, block + i * 8 + 4);
    }
    if (block + 128 === end)
      Wl[15] = len * 8;
    sha512Compress(S, Wh, Wl);
  }
  const out = new Uint8Array(outputLen);
  for (let pos = 0; pos < outputLen; pos += 4)
    setBig32(out, pos, S[pos >>> 2]);
  return out;
}
function sha512HashOneShot(input, len, IV, outputLen) {
  const shared = !sha512OneShotBusy;
  const S = shared ? SHA512_S : new Int32Array(16);
  const Wh = shared ? SHA512_W_H : new Uint32Array(16);
  const Wl = shared ? SHA512_W_L : new Uint32Array(16);
  if (shared)
    sha512OneShotBusy = true;
  try {
    return sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl);
  } finally {
    clean(S, Wh, Wl);
    if (shared)
      sha512OneShotBusy = false;
  }
}
function sha512Wrap(stateful, IV) {
  const outputLen = stateful.outputLen;
  return _wrapShortHash(stateful, 239, (input, len) => sha512HashOneShot(input, len, IV, outputLen));
}
var SHA2_64B = class extends HashMD {
  // Chaining value as sixteen high/low u32 halves: Ah, Al, Bh, Bl, ..., Hh, Hl. The shared
  // compressor updates it in place, so `process()` copies no state in or out. Int32Array matches
  // the compressor's other callers (one element type at every call site).
  S;
  constructor(outputLen, IV) {
    super(128, outputLen, 16, false);
    this.S = new Int32Array(IV);
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 8) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset + 4);
    }
    sha512Compress(this.S, SHA512_W_H, SHA512_W_L);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    this.destroyed = true;
    clean(this.buffer, this.S);
  }
};
var _SHA512 = class extends SHA2_64B {
  constructor() {
    super(64, SHA512_IV);
  }
};
var sha256 = /* @__PURE__ */ sha256Wrap(
  /* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist(1)),
  SHA256_IV
);
var sha512 = /* @__PURE__ */ sha512Wrap(
  /* @__PURE__ */ _createHasher(() => new _SHA512(), /* @__PURE__ */ oidNist(3)),
  SHA512_IV
);

// ../core/dist/crypto/hash.js
function sha256Hex(data) {
  return bytesToHex(sha256(typeof data === "string" ? utf8Encode(data) : data));
}
function sha256Bytes(data) {
  return sha256(data);
}
function sha256Canonical(value) {
  return sha256Hex(canonicalBytes(value));
}
function withoutSignature(artifact) {
  const copy = { ...artifact };
  delete copy.signature;
  return copy;
}

// ../core/dist/jwk.js
var s = (v) => typeof v === "string" && v.length > 0 ? v : null;
var REQUIRED = { RSA: ["e", "kty", "n"], EC: ["crv", "kty", "x", "y"], OKP: ["crv", "kty", "x"], oct: ["k", "kty"] };
var CURVE_BITS = { "P-256": 128, "P-384": 192, "P-521": 256, secp256k1: 128, Ed25519: 128, Ed448: 224, X25519: 128, X448: 224 };
function decodeLoose(v) {
  return base64urlDecodeStrict(v.replace(/=+$/, ""));
}
function jwkThumbprint(jwk) {
  const kty = s(jwk.kty);
  const req = kty ? REQUIRED[kty] : void 0;
  if (!kty || !req)
    throw new Error("Unsupported kty " + String(jwk.kty));
  const members = {};
  for (const k of req) {
    const v = s(jwk[k]);
    if (!v)
      throw new Error("JWK missing " + k);
    members[k] = v;
  }
  return base64urlEncode(sha256Bytes(utf8Encode(canonicalize2(members))));
}
function rsaModulusBits(n) {
  const bytes = decodeLoose(n);
  let i = 0;
  while (i < bytes.length && bytes[i] === 0)
    i++;
  if (i === bytes.length)
    return 0;
  const first = bytes[i];
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(first));
}
function keyFacts(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return null;
  const jwk = raw;
  let thumbprint;
  try {
    thumbprint = jwkThumbprint(jwk);
  } catch {
    return null;
  }
  const kty = s(jwk.kty);
  let bits = null;
  try {
    if (kty === "RSA")
      bits = rsaModulusBits(s(jwk.n));
    else if (kty === "EC" || kty === "OKP")
      bits = CURVE_BITS[s(jwk.crv) ?? ""] ?? null;
    else if (kty === "oct")
      bits = decodeLoose(s(jwk.k)).length * 8;
  } catch {
    return null;
  }
  const has_private = ["d", "p", "q", "dp", "dq", "qi"].some((k) => k in jwk);
  return { kid: s(jwk.kid), thumbprint, kty, alg: s(jwk.alg), use: s(jwk.use), crv: s(jwk.crv), bits, has_private, x5c_count: Array.isArray(jwk.x5c) ? jwk.x5c.length : 0 };
}
function isSigningKey(k) {
  return k.use !== "enc" && k.kty !== "oct";
}

// ../core/dist/normalize.js
var s2 = (v) => typeof v === "string" && v.length > 0 ? v : null;
var arr = (v) => Array.isArray(v) ? [...new Set(v.filter((x) => typeof x === "string"))].sort() : [];
var obj = (v) => v && typeof v === "object" && !Array.isArray(v) ? v : {};
var ENDPOINT_FIELDS = ["jwks_uri", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "end_session_endpoint", "revocation_endpoint", "introspection_endpoint"];
function discoveryFacts(doc) {
  const d = obj(doc);
  return {
    issuer: s2(d.issuer),
    jwks_uri: s2(d.jwks_uri),
    authorization_endpoint: s2(d.authorization_endpoint),
    token_endpoint: s2(d.token_endpoint),
    userinfo_endpoint: s2(d.userinfo_endpoint),
    end_session_endpoint: s2(d.end_session_endpoint),
    revocation_endpoint: s2(d.revocation_endpoint),
    introspection_endpoint: s2(d.introspection_endpoint),
    id_token_signing_alg_values_supported: arr(d.id_token_signing_alg_values_supported),
    token_endpoint_auth_methods_supported: arr(d.token_endpoint_auth_methods_supported),
    response_types_supported: arr(d.response_types_supported),
    grant_types_supported: arr(d.grant_types_supported),
    code_challenge_methods_supported: arr(d.code_challenge_methods_supported)
  };
}
function normalizeState(discovery, jwks) {
  const list = obj(jwks).keys;
  const rawKeys = Array.isArray(list) ? list : [];
  const keys = [];
  let invalid = 0;
  const seen = /* @__PURE__ */ new Set();
  for (const k of rawKeys) {
    const f = keyFacts(k);
    if (!f)
      invalid++;
    else if (!seen.has(f.thumbprint + "|" + (f.kid ?? ""))) {
      seen.add(f.thumbprint + "|" + (f.kid ?? ""));
      keys.push(f);
    }
  }
  keys.sort((a, b) => a.thumbprint < b.thumbprint ? -1 : a.thumbprint > b.thumbprint ? 1 : (a.kid ?? "").localeCompare(b.kid ?? ""));
  return { discovery: discoveryFacts(discovery), keys, invalid_keys: invalid, discovery_sha256: sha256Canonical(discovery ?? null), jwks_sha256: sha256Canonical(jwks ?? null) };
}

// ../core/dist/analyze.js
var H = 36e5;
var INSECURE_ALGS = /* @__PURE__ */ new Set(["none", "HS256", "HS384", "HS512"]);
var keyLabel = (k) => k.kid ? "kid " + k.kid : "thumbprint " + k.thumbprint.slice(0, 12) + "\u2026";
var describeKey = (k) => [k.kty, k.crv, k.bits ? k.bits + "-bit" : null, k.alg].filter(Boolean).join(" ");
function formatDuration(ms) {
  const h = ms / H;
  if (h < 1)
    return Math.round(ms / 6e4) + " min";
  if (h < 48)
    return Math.round(h * 10) / 10 + " h";
  return Math.round(h / 24) + " days";
}
function weakness(k, policy) {
  if (k.kty === "RSA" && k.bits !== null && k.bits < policy.minRsaBits)
    return { severity: k.bits < 1024 ? "critical" : "high", why: "RSA modulus is " + k.bits + " bits (policy minimum " + policy.minRsaBits + ")." };
  if (k.alg && INSECURE_ALGS.has(k.alg) && k.kty !== "oct")
    return { severity: "high", why: "Asymmetric key advertises alg " + k.alg + "." };
  if (k.kty === "EC" && k.crv === "secp256k1")
    return { severity: "low", why: "secp256k1 is not a registered curve for OpenID Connect ID tokens." };
  return null;
}
function issuerMatches(st, issuer) {
  return st.discovery.issuer === issuer;
}
function postureEvents(o, policy, prev) {
  const st = o.state;
  const ev = [];
  const prevThumbs = new Set(prev?.keys.map((k) => k.thumbprint) ?? []);
  for (const k of st.keys) {
    if (prevThumbs.has(k.thumbprint))
      continue;
    if (k.has_private)
      ev.push({ type: "private_key_exposed", severity: "critical", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Private key material published (" + keyLabel(k) + ")", detail: "The public JWKS contains private JWK members (d, p, q\u2026). Treat the key as compromised and rotate immediately." });
    if (k.kty === "oct")
      ev.push({ type: "symmetric_key_published", severity: "critical", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Symmetric key in public JWKS (" + keyLabel(k) + ")", detail: "An oct (shared-secret) key is published; anyone can forge HMAC-signed tokens." });
    const w = weakness(k, policy);
    if (w)
      ev.push({ type: "weak_key", severity: w.severity, at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Weak signing key (" + keyLabel(k) + ")", detail: w.why, after: describeKey(k) });
  }
  const sig = st.keys.filter(isSigningKey);
  const prevSig = prev ? prev.keys.filter(isSigningKey).length : -1;
  if (sig.length === 0 && prevSig !== 0)
    ev.push({ type: "no_signing_keys", severity: "critical", at: o.at, seq: o.seq, title: "JWKS has no usable signing keys", detail: "Relying parties cannot validate any token signature. Expect a full authentication outage." + (st.invalid_keys ? " " + st.invalid_keys + " malformed key(s) were skipped." : "") });
  if (sig.length === 1 && prevSig !== 1)
    ev.push({ type: "single_signing_key", severity: "medium", at: o.at, seq: o.seq, kid: sig[0].kid, title: "Only one signing key published", detail: "No successor key is pre-published, so the next rotation is likely to be a hard cut-over for clients that cache the JWKS." });
  const insecure = st.discovery.id_token_signing_alg_values_supported.filter((a) => INSECURE_ALGS.has(a));
  const prevAlgs = new Set(prev?.discovery.id_token_signing_alg_values_supported ?? []);
  const newInsecure = insecure.filter((a) => !prevAlgs.has(a));
  if (newInsecure.length)
    ev.push({ type: "insecure_alg_advertised", severity: newInsecure.includes("none") ? "critical" : "high", at: o.at, seq: o.seq, title: "Insecure ID token algorithm advertised: " + newInsecure.join(", "), detail: "id_token_signing_alg_values_supported now includes " + newInsecure.join(", ") + ". Relying parties that trust this list can be downgraded.", after: insecure });
  if (!issuerMatches(st, o.issuer) && (!prev || issuerMatches(prev, o.issuer)))
    ev.push({ type: "issuer_mismatch", severity: "high", at: o.at, seq: o.seq, title: "Discovery issuer does not match the configured issuer", detail: "OpenID Connect Discovery 1.0 requires the issuer value to exactly match the URL the document was fetched for. Strict clients will reject tokens.", before: o.issuer, after: st.discovery.issuer });
  return ev;
}
function analyzeHistory(observations, policyIn = {}) {
  const policy = { ...DEFAULT_POLICY, ...policyIn };
  const events = [];
  const firstSeen = /* @__PURE__ */ new Map();
  const kidBinding = /* @__PURE__ */ new Map();
  const staleEmitted = /* @__PURE__ */ new Set();
  let prev = null;
  let failing = false;
  const sorted = [...observations].sort((a, b) => a.seq - b.seq);
  for (const o of sorted) {
    const t = Date.parse(o.at);
    if (!o.state) {
      if (!failing)
        events.push({ type: "fetch_failed", severity: "high", at: o.at, seq: o.seq, title: "Discovery or JWKS fetch failed", detail: o.error ?? "The issuer did not return a valid discovery document and JWKS." });
      failing = true;
      continue;
    }
    if (failing)
      events.push({ type: "recovered", severity: "info", at: o.at, seq: o.seq, title: "Issuer reachable again", detail: "Discovery and JWKS fetched successfully after a failure." });
    failing = false;
    const st = o.state;
    if (!prev)
      events.push({ type: "baseline", severity: "info", at: o.at, seq: o.seq, title: "Baseline captured: " + st.keys.length + " key(s)", detail: "First trust-state snapshot for this issuer. Keys: " + (st.keys.map((k) => keyLabel(k) + " (" + describeKey(k) + ")").join(", ") || "none") + "." });
    events.push(...postureEvents(o, policy, prev));
    if (prev) {
      const d0 = prev.discovery;
      const d1 = st.discovery;
      if (d0.issuer !== d1.issuer)
        events.push({ type: "issuer_changed", severity: "critical", at: o.at, seq: o.seq, title: "Issuer identifier changed", detail: "The iss claim in new tokens will differ from what relying parties expect. Every client pinned to the old value will reject tokens.", before: d0.issuer, after: d1.issuer });
      for (const f of ENDPOINT_FIELDS) {
        if (d0[f] !== d1[f])
          events.push({ type: "endpoint_changed", severity: f === "jwks_uri" || f === "token_endpoint" ? "high" : "medium", at: o.at, seq: o.seq, title: f + " changed", detail: "Discovery field " + f + " changed. Clients that cache or pin endpoints may break.", before: d0[f], after: d1[f] });
      }
      const a0 = d0.id_token_signing_alg_values_supported.join(",");
      const a1 = d1.id_token_signing_alg_values_supported.join(",");
      if (a0 !== a1)
        events.push({ type: "algs_supported_changed", severity: "low", at: o.at, seq: o.seq, title: "Supported ID token algorithms changed", detail: "id_token_signing_alg_values_supported changed from [" + a0 + "] to [" + a1 + "].", before: d0.id_token_signing_alg_values_supported, after: d1.id_token_signing_alg_values_supported });
    }
    const prevByThumb = new Map((prev?.keys ?? []).map((k) => [k.thumbprint, k]));
    const nextByThumb = new Map(st.keys.map((k) => [k.thumbprint, k]));
    const added = st.keys.filter((k) => !prevByThumb.has(k.thumbprint));
    const removed = (prev?.keys ?? []).filter((k) => !nextByThumb.has(k.thumbprint));
    for (const k of added) {
      if (!firstSeen.has(k.thumbprint))
        firstSeen.set(k.thumbprint, t);
      if (prev)
        events.push({ type: "key_added", severity: "info", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Key published: " + keyLabel(k), detail: describeKey(k) + " key added to the JWKS." });
      if (k.kid) {
        const bound = kidBinding.get(k.kid);
        if (bound && bound !== k.thumbprint) {
          const old = prevByThumb.get(bound);
          events.push({ type: "kid_reuse", severity: "high", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "kid reused for different key material: " + k.kid, detail: "The same kid now identifies a different key. Clients that cache keys by kid keep validating with the old material and reject new tokens.", before: bound, after: k.thumbprint });
          if (old && old.kty !== k.kty)
            events.push({ type: "kty_changed", severity: "high", at: o.at, seq: o.seq, kid: k.kid, title: "Key type changed under kid " + k.kid, detail: "kty changed from " + old.kty + " to " + k.kty + ".", before: old.kty, after: k.kty });
        }
        kidBinding.set(k.kid, k.thumbprint);
      }
    }
    for (const k of st.keys) {
      const p = prevByThumb.get(k.thumbprint);
      if (p && p.alg !== k.alg)
        events.push({ type: "alg_changed", severity: "medium", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Algorithm changed on " + keyLabel(k), detail: "alg changed from " + (p.alg ?? "unset") + " to " + (k.alg ?? "unset") + " for the same key material.", before: p.alg, after: k.alg });
    }
    for (const k of removed) {
      const kFirst = firstSeen.get(k.thumbprint) ?? 0;
      const succ = st.keys.filter((n) => isSigningKey(n) && n.kty === k.kty && n.thumbprint !== k.thumbprint && (firstSeen.get(n.thumbprint) ?? t) >= kFirst).sort((a, b) => (firstSeen.get(b.thumbprint) ?? 0) - (firstSeen.get(a.thumbprint) ?? 0))[0];
      if (!succ) {
        events.push({ type: "key_removed", severity: "low", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Key retired: " + keyLabel(k), detail: describeKey(k) + " key removed without a newer successor of the same type." });
        continue;
      }
      const overlap = t - (firstSeen.get(succ.thumbprint) ?? t);
      const base = { at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, before: k.kid ?? k.thumbprint, after: succ.kid ?? succ.thumbprint };
      if (overlap <= 0)
        events.push({ ...base, type: "short_overlap", severity: "critical", title: "Hard cut-over rotation: " + keyLabel(k) + " \u2192 " + keyLabel(succ), detail: "The successor key appeared in the same snapshot that removed the old key (zero overlap). Clients with a cached JWKS reject newly signed tokens until they refetch, and tokens signed by the old key fail immediately." });
      else if (overlap < policy.minOverlapHours * H)
        events.push({ ...base, type: "short_overlap", severity: "high", title: "Overlap window too short: " + formatDuration(overlap), detail: "The retiring key was removed " + formatDuration(overlap) + " after its successor (" + keyLabel(succ) + ") was first published, below the " + policy.minOverlapHours + " h policy. Long-lived JWKS caches risk a rotation outage." });
      else
        events.push({ ...base, type: "key_rotated", severity: "info", title: "Key rotated: " + keyLabel(k) + " \u2192 " + keyLabel(succ), detail: "Clean rotation with " + formatDuration(overlap) + " of overlap." });
    }
    for (const k of st.keys) {
      const first = firstSeen.get(k.thumbprint);
      if (first !== void 0 && !staleEmitted.has(k.thumbprint) && t - first >= policy.maxKeyAgeDays * 24 * H) {
        staleEmitted.add(k.thumbprint);
        events.push({ type: "stale_key", severity: "medium", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Stale key: " + keyLabel(k) + " unrotated for " + policy.maxKeyAgeDays + "+ days", detail: "Observed continuously since " + new Date(first).toISOString().slice(0, 10) + ". Long-lived signing keys widen the blast radius of a compromise." });
      }
    }
    prev = st;
  }
  return events;
}
var PENALTY = { critical: 45, high: 22, medium: 9, low: 2, info: 0 };
function computeHealth(events, now, windowDays = 30, lastFetchFailed = false) {
  const since = Date.parse(now) - windowDays * 24 * H;
  const open = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let score = 100;
  for (const e of events) {
    if (Date.parse(e.at) < since || e.type === "recovered" || e.type === "fetch_failed")
      continue;
    open[e.severity]++;
    score -= PENALTY[e.severity];
  }
  if (lastFetchFailed) {
    score -= 30;
    open.high++;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const status = open.critical > 0 || score < 40 ? "critical" : score < 90 ? "warning" : "healthy";
  return { score, grade, status, open };
}
function atLeast(sev, min) {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[min];
}

// ../../node_modules/.pnpm/@noble+ed25519@3.3.0/node_modules/@noble/ed25519/index.js
var freeze = Object.freeze;
var P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn;
var N = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
var _d = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3n;
var Gx = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51an;
var Gy = 0x6666666666666666666666666666666666666666666666666666666666666658n;
var _a = P - 1n;
var ed25519_CURVE = freeze({
  p: P,
  n: N,
  h: 8n,
  a: _a,
  d: _d,
  Gx,
  Gy
});
var LEN = 32;
var isBytes2 = (a) => {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && a.BYTES_PER_ELEMENT === 1;
};
var abytes2 = (value, length, title = "") => {
  if (isBytes2(value) && (length === void 0 || value.length === length))
    return value;
  const bytes = isBytes2(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = (title ? `"${title}" ` : "") + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
};
var snapshotBytes = (value, title = "", length) => Uint8Array.from(abytes2(value, length, title));
var padh = (n, pad) => n.toString(16).padStart(pad, "0");
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => padh(i, 2));
var bytesToHex2 = (bytes) => {
  const batch = [];
  let hex = "";
  for (const byte of abytes2(bytes)) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
};
var hexToBytes = (hex) => {
  const e = "hex invalid";
  if (typeof hex !== "string")
    throw new TypeError(e);
  if (hex.length % 2 || !/^[\da-f]*$/i.test(hex))
    throw new RangeError(e);
  const array = new Uint8Array(hex.length / 2);
  for (let ai = 0, hi = 0; ai < array.length; ai++, hi += 2) {
    const n1 = hex.charCodeAt(hi);
    const n2 = hex.charCodeAt(hi + 1);
    array[ai] = ((n1 & 15) + (n1 >> 6) * 9) * 16 + (n2 & 15) + (n2 >> 6) * 9;
  }
  return array;
};
var concatBytes = (...arrays) => {
  let sum = 0;
  for (const a of arrays)
    sum += abytes2(a).length;
  const res = new Uint8Array(sum);
  let pad = 0;
  for (const a of arrays) {
    res.set(a, pad);
    pad += a.length;
  }
  return res;
};
var arange = (n, min, max, msg = "bad number: out of range") => {
  if (typeof n !== "bigint")
    throw new TypeError(msg);
  if (min <= n && n < max)
    return n;
  throw new RangeError(msg);
};
var abool2 = (value, title) => {
  if (typeof value !== "boolean")
    throw new TypeError(`"${title}" expected boolean, got type=${typeof value}`);
  return value;
};
var mod = (a, b = P) => {
  if (typeof a !== "bigint" || typeof b !== "bigint")
    throw new TypeError("mod: expected bigint");
  return (a %= b) >= 0n ? a : b + a;
};
var P_MASK = (1n << 255n) - 1n;
var modP = (num) => {
  if (num < 0n)
    throw new RangeError("negative coordinate");
  let r = (num >> 255n) * 19n + (num & P_MASK);
  r = (r >> 255n) * 19n + (r & P_MASK);
  return r % P;
};
var modN = (a) => mod(a, N);
var invert = (number, modulo) => {
  if (number === 0n)
    throw new Error("invert: expected non-zero number");
  if (modulo <= 1n)
    throw new Error("invert: expected modulus > 1, got " + modulo);
  let a = mod(number, modulo);
  let b = modulo;
  let x = 0n, u = 1n;
  while (a !== 0n) {
    const q = b / a;
    const r = b - a * q;
    const m = x - u * q;
    b = a, a = r, x = u, u = m;
  }
  const gcd = b;
  if (gcd !== 1n)
    throw new Error("invert: does not exist");
  return mod(x, modulo);
};
var _hash = (name) => {
  const fn = hashes[name];
  if (typeof fn !== "function")
    throw new Error("hashes." + name + " not set");
  return fn;
};
var callHash = (...m) => abytes2(_hash("sha512")(concatBytes(...m)), 64, "digest");
var apoint = (p) => {
  if (p instanceof Point)
    return p;
  throw new TypeError("Point expected");
};
var B256 = 2n ** 256n;
var TWO_P = 2n * P;
var Point = class _Point {
  static BASE;
  static ZERO;
  X;
  Y;
  Z;
  T;
  // The constructor checks coordinate bounds and that Z is invertible. Use assertValidity()
  // to check the curve equation and the relation between the extended coordinates.
  constructor(X, Y, Z, T) {
    const max = B256;
    this.X = arange(X, 0n, max);
    this.Y = arange(Y, 0n, max);
    this.Z = arange(Z, 1n, max);
    if (Z === P || Z === TWO_P)
      throw new RangeError("bad point: projective Z is zero modulo p");
    this.T = arange(T, 0n, max);
    freeze(this);
  }
  static CURVE() {
    return ed25519_CURVE;
  }
  static fromAffine(p) {
    return new _Point(p.x, p.y, 1n, modP(p.x * p.y));
  }
  /** RFC8032 5.1.3: Uint8Array to Point. */
  static fromBytes(bytes, zip215 = false) {
    const normed = snapshotBytes(bytes, "point", LEN);
    abool2(zip215, "zip215");
    const lastByte = normed[31];
    normed[31] = lastByte & ~128;
    const y = bytesToNumberLE(normed);
    if (!zip215)
      arange(y, 0n, P);
    const y2 = modP(y * y);
    const u = mod(y2 - 1n);
    const v = modP(_d * y2 + 1n);
    let { isValid, value: x } = uvRatio(u, v);
    if (!isValid)
      throw new Error("bad point: y not sqrt");
    const isLastByteOdd = !!(lastByte & 128);
    if (!zip215 && x === 0n && isLastByteOdd)
      throw new Error("bad point: x==0, isLastByteOdd");
    if (isLastByteOdd !== !!(x & 1n))
      x = mod(-x);
    return new _Point(x, y, 1n, modP(x * y));
  }
  static fromHex(hex, zip215) {
    return _Point.fromBytes(hexToBytes(hex), zip215);
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  /** Checks if the point is valid and on-curve. */
  assertValidity() {
    const a = _a;
    const d = _d;
    const p = this;
    if (p.is0())
      throw new Error("bad point: ZERO");
    const { X, Y, Z, T } = p;
    const X2 = modP(X * X);
    const Y2 = modP(Y * Y);
    const Z2 = modP(Z * Z);
    const Z4 = modP(Z2 * Z2);
    const aX2 = modP(X2 * a);
    const left = modP(Z2 * (aX2 + Y2));
    const right = mod(Z4 + modP(d * modP(X2 * Y2)));
    if (left !== right)
      throw new Error("bad point: equation left != right (1)");
    const XY = modP(X * Y);
    const ZT = modP(Z * T);
    if (XY !== ZT)
      throw new Error("bad point: equation left != right (2)");
    return this;
  }
  /** Equality check: compare points P&Q. */
  equals(other) {
    const { X: X1, Y: Y1, Z: Z1 } = this;
    const { X: X2, Y: Y2, Z: Z2 } = apoint(other);
    return modP(X1 * Z2) === modP(X2 * Z1) && modP(Y1 * Z2) === modP(Y2 * Z1);
  }
  is0() {
    return this.equals(I);
  }
  /** Flip point over y coordinate. */
  negate() {
    return new _Point(mod(-this.X), this.Y, this.Z, mod(-this.T));
  }
  /** Point doubling. Complete formula. Cost: `4M + 4S + 1*a + 6add + 1*2`. */
  double() {
    const { X: X1, Y: Y1, Z: Z1 } = this;
    const a = _a;
    const A = modP(X1 * X1);
    const B = modP(Y1 * Y1);
    const C = modP(2n * Z1 * Z1);
    const D = modP(a * A);
    const x1y1 = mod(X1 + Y1);
    const E = mod(modP(x1y1 * x1y1) - A - B);
    const G2 = mod(D + B);
    const F = mod(G2 - C);
    const H2 = mod(D - B);
    const X3 = modP(E * F);
    const Y3 = modP(G2 * H2);
    const T3 = modP(E * H2);
    const Z3 = modP(F * G2);
    return new _Point(X3, Y3, Z3, T3);
  }
  /** Point addition. Complete formula. Cost: `9M + 1*a + 1*d + 7add`. */
  add(other) {
    const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
    const { X: X2, Y: Y2, Z: Z2, T: T2 } = apoint(other);
    const a = _a;
    const d = _d;
    const A = modP(X1 * X2);
    const B = modP(Y1 * Y2);
    const C = modP(modP(T1 * d) * T2);
    const D = modP(Z1 * Z2);
    const E = mod(modP(mod(X1 + Y1) * mod(X2 + Y2)) - A - B);
    const F = mod(D - C);
    const G2 = mod(D + C);
    const H2 = mod(B - modP(a * A));
    const X3 = modP(E * F);
    const Y3 = modP(G2 * H2);
    const T3 = modP(E * H2);
    const Z3 = modP(F * G2);
    return new _Point(X3, Y3, Z3, T3);
  }
  subtract(other) {
    return this.add(apoint(other).negate());
  }
  /**
   * Point-by-scalar multiplication. Safe mode requires `1 <= n < CURVE.n`.
   * Unsafe mode additionally permits `n = 0` and returns the identity point for that case.
   * Uses {@link wNAF} for base point.
   * Uses fake point to mitigate side-channel leakage.
   * @param n - scalar by which point is multiplied
   * @param safe - safe mode guards against timing attacks; unsafe mode is faster
   */
  multiply(n, safe = true) {
    abool2(safe, "safe");
    if (!safe && n === 0n)
      return I;
    arange(n, 1n, N);
    if (!safe && this.is0())
      return I;
    if (n === 1n)
      return this;
    if (this.equals(G))
      return wNAF(n).p;
    let p = I;
    let f = G;
    let d = this;
    for (let i = 0; safe ? i < 256 : n > 0n; i++) {
      if (n & 1n)
        p = p.add(d);
      else if (safe)
        f = f.add(d);
      d = d.double();
      n >>= 1n;
    }
    return p;
  }
  multiplyUnsafe(scalar) {
    return this.multiply(scalar, false);
  }
  /** Convert point to 2d xy affine point. (X, Y, Z) ∋ (x=X/Z, y=Y/Z) */
  toAffine() {
    const { X, Y, Z } = this;
    if (this.equals(I))
      return { x: 0n, y: 1n };
    const iz = invert(Z, P);
    if (modP(Z * iz) !== 1n)
      throw new Error("invalid inverse");
    return { x: modP(X * iz), y: modP(Y * iz) };
  }
  toBytes() {
    const { x, y } = this.toAffine();
    const b = numTo32bLE(y);
    b[31] |= x & 1n ? 128 : 0;
    return b;
  }
  toHex() {
    return bytesToHex2(this.toBytes());
  }
  clearCofactor() {
    return this.multiply(8n, false);
  }
  isSmallOrder() {
    return this.clearCofactor().is0();
  }
  isTorsionFree() {
    return this.multiply(N / 2n, false).double().add(this).is0();
  }
};
var G = new Point(Gx, Gy, 1n, mod(Gx * Gy));
var I = new Point(0n, 1n, 1n, 0n);
Point.BASE = G;
Point.ZERO = I;
var numTo32bLE = (num) => hexToBytes(padh(arange(num, 0n, B256), 64)).reverse();
var bytesToNumberLE = (b) => BigInt("0x" + bytesToHex2(Uint8Array.from(abytes2(b)).reverse()));
var pow2 = (x, power) => {
  let r = x;
  while (power-- > 0) {
    r = modP(r * r);
  }
  return r;
};
var pow_2_252_3 = (x) => {
  const x2 = modP(x * x);
  const b2 = modP(x2 * x);
  const b4 = modP(pow2(b2, 2) * b2);
  const b5 = modP(pow2(b4, 1) * x);
  const b10 = modP(pow2(b5, 5) * b5);
  const b20 = modP(pow2(b10, 10) * b10);
  const b40 = modP(pow2(b20, 20) * b20);
  const b80 = modP(pow2(b40, 40) * b40);
  const b160 = modP(pow2(b80, 80) * b80);
  const b240 = modP(pow2(b160, 80) * b80);
  const b250 = modP(pow2(b240, 10) * b10);
  return modP(pow2(b250, 2) * x);
};
var RM1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0n;
var uvRatio = (u, v) => {
  const v3 = modP(v * modP(v * v));
  const v7 = modP(modP(v3 * v3) * v);
  const pow = pow_2_252_3(modP(u * v7));
  let x = modP(u * modP(v3 * pow));
  const vx2 = modP(v * modP(x * x));
  const root1 = x;
  const root2 = modP(x * RM1);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u);
  const noRoot = vx2 === mod(-u * RM1);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if ((mod(x) & 1n) === 1n)
    x = mod(-x);
  return { isValid: useRoot1 || useRoot2, value: x };
};
var modL_LE = (hash) => modN(bytesToNumberLE(hash));
var hashedToExtK = (hashed) => {
  const copy = snapshotBytes(hashed);
  const head = copy.slice(0, 32);
  head[0] &= 248;
  head[31] &= 127;
  head[31] |= 64;
  const prefix = copy.slice(32);
  const scalar = modL_LE(head);
  const point = G.multiply(scalar);
  const pointBytes = point.toBytes();
  return { head, prefix, scalar, point, pointBytes };
};
var getExtendedPublicKey = (secretKey) => hashedToExtK(callHash(abytes2(secretKey, LEN, "secretKey")));
var getPublicKey = (secretKey) => getExtendedPublicKey(secretKey).pointBytes;
var hashFinishSync = ({ input, finish }) => finish(callHash(input));
var _sign = (e, rBytes, msg) => {
  const { pointBytes: A, scalar: s3 } = e;
  const r = modL_LE(rBytes);
  const R = G.multiply(r).toBytes();
  const hashable = concatBytes(R, A, msg);
  const finish = (hashed) => {
    const S = modN(r + modL_LE(hashed) * s3);
    return abytes2(concatBytes(R, numTo32bLE(S)), 64);
  };
  return { input: hashable, finish };
};
var sign = (message, secretKey) => {
  const m = snapshotBytes(message, "message");
  const e = getExtendedPublicKey(secretKey);
  return hashFinishSync(_sign(e, callHash(e.prefix, m), m));
};
var hashes = {
  sha512Async: async (message) => {
    const s3 = globalThis?.crypto?.subtle;
    if (!s3)
      throw new Error("crypto.subtle must be defined, consider polyfill");
    return new Uint8Array(await s3.digest("SHA-512", concatBytes(message)));
  },
  sha512: void 0
};
var precompute = () => {
  const points = [];
  let p = G;
  let b;
  for (let w = 0; w < 33; w++) {
    b = p;
    points.push(b);
    for (let i = 1; i < 128; i++) {
      b = b.add(p);
      points.push(b);
    }
    p = b.double();
  }
  return points;
};
var Gpows;
var ctneg = (cnd, p) => {
  const n = p.negate();
  return cnd ? n : p;
};
var wNAF = (n) => {
  const comp = Gpows ??= precompute();
  let p = I;
  let f = G;
  for (let w = 0; w < 33; w++) {
    let wbits = Number(n & 255n);
    n >>= 8n;
    if (wbits > 128) {
      wbits -= 256;
      n += 1n;
    }
    const off = w * 128;
    const offP = off + Math.abs(wbits) - 1;
    const isOddW = w % 2 !== 0;
    const isNeg = wbits < 0;
    if (wbits === 0) {
      f = f.add(ctneg(isOddW, comp[off]));
    } else {
      p = p.add(ctneg(isNeg, comp[offP]));
    }
  }
  if (n !== 0n)
    throw new Error("invalid wnaf");
  return { p, f };
};

// ../core/dist/crypto/ed25519.js
hashes.sha512 = sha512;
function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}
function generateKeyPair() {
  const seed = randomBytes(32);
  return { privateKey: base64urlEncode(seed), publicKey: base64urlEncode(getPublicKey(seed)) };
}
function publicKeyFromPrivate(privateKey) {
  return base64urlEncode(getPublicKey(decodePrivateKey(privateKey)));
}
function decodePrivateKey(privateKey) {
  try {
    return base64urlDecodeStrict(privateKey, 32);
  } catch {
    throw new KvError("INVALID_PRIVATE_KEY", "Private key must be a 32-byte base64url Ed25519 seed.");
  }
}
function signBytes(message, privateKey) {
  return base64urlEncode(sign(message, decodePrivateKey(privateKey)));
}

// ../core/dist/snapshot.js
var SNAPSHOT_SCHEMA = "keyvigil.snapshot.v1";
var PROBE_NAME = "keyvigil";
var PROBE_VERSION = "0.2.0";
function keyId(publicKey) {
  return "kv1_" + sha256Hex(base64urlDecodeStrict(publicKey, 32)).slice(0, 16);
}
function snapshotSha256(b) {
  return sha256Canonical(withoutSignature(b));
}
function signingInputFor(schema, b) {
  return utf8Encode(schema + "\n" + canonicalize2(withoutSignature(b)));
}
function signingInput(b) {
  return signingInputFor(SNAPSHOT_SCHEMA, b);
}
function buildSnapshot(input, privateKey) {
  const publicKey = publicKeyFromPrivate(privateKey);
  const ok = !input.source.error && input.discovery !== null && input.jwks !== null;
  const body = {
    schema: SNAPSHOT_SCHEMA,
    issuer: input.issuer,
    seq: input.prev ? input.prev.seq + 1 : 0,
    prev_sha256: input.prev ? snapshotSha256(input.prev) : null,
    observed_at: input.observedAt,
    simulated: input.simulated,
    source: input.source,
    raw: { discovery: input.discovery, jwks: input.jwks },
    state: ok ? normalizeState(input.discovery, input.jwks) : null,
    probe: { name: PROBE_NAME, version: PROBE_VERSION },
    signer: { key_id: keyId(publicKey), public_key: publicKey }
  };
  const snapshot_id = "kvs_" + sha256Canonical(body).slice(0, 24);
  const { schema, ...rest } = body;
  const withId = { schema, snapshot_id, ...rest };
  return { ...withId, signature: { algorithm: "Ed25519", encoding: "base64url", value: signBytes(signingInput(withId), privateKey) } };
}

// ../core/dist/probe.js
function normalizeIssuer(input, allowHttp = false) {
  let u;
  try {
    u = new URL(input.trim());
  } catch {
    throw new Error("Issuer must be an absolute URL: " + input);
  }
  if (u.protocol !== "https:" && !(allowHttp && u.protocol === "http:"))
    throw new Error("Issuer must use https" + (allowHttp ? " or http" : "") + ": " + input);
  if (u.username || u.password)
    throw new Error("Issuer URL must not contain credentials.");
  if (u.search || u.hash)
    throw new Error("Issuer URL must not contain a query or fragment.");
  return u.toString().replace(/\/$/, "");
}
function discoveryUrlFor(issuer) {
  return issuer.replace(/\/$/, "") + "/.well-known/openid-configuration";
}
async function getJson(url, o) {
  const res = await o.fetch(url, { signal: AbortSignal.timeout(o.timeoutMs), headers: { accept: "application/json, application/jwk-set+json", "user-agent": "keyvigil/0.1 (+https://github.com/zelfinberg-cloud/keyvigil)" }, redirect: "follow" });
  const text = await res.text();
  if (!res.ok)
    throw Object.assign(new Error("HTTP " + res.status + " from " + url), { status: res.status });
  if (text.length > o.maxBytes)
    throw Object.assign(new Error("Response from " + url + " exceeds " + o.maxBytes + " bytes"), { status: res.status });
  try {
    return { status: res.status, body: parseStrictJson(text, { maxBytes: o.maxBytes, maxDepth: 32, maxArrayLength: 2e3, maxStringLength: 1e5 }) };
  } catch (e) {
    throw Object.assign(new Error("Invalid JSON from " + url + ": " + e.message), { status: res.status });
  }
}
async function probeIssuer(issuerInput, options = {}) {
  const issuer = normalizeIssuer(issuerInput, options.allowHttp);
  const o = { fetch: options.fetch ?? globalThis.fetch, timeoutMs: options.timeoutMs ?? 1e4, maxBytes: options.maxBytes ?? 1e6 };
  const source = { discovery_url: discoveryUrlFor(issuer), jwks_uri: null, discovery_status: null, jwks_status: null, error: null };
  let discovery = null;
  try {
    const d = await getJson(source.discovery_url, o);
    source.discovery_status = d.status;
    discovery = d.body;
  } catch (e) {
    source.discovery_status = e.status ?? null;
    source.error = "discovery: " + e.message;
    return { source, discovery: null, jwks: null };
  }
  const jwksUri = discovery && typeof discovery === "object" && !Array.isArray(discovery) && typeof discovery.jwks_uri === "string" ? discovery.jwks_uri : null;
  if (!jwksUri) {
    source.error = "discovery: jwks_uri missing";
    return { source, discovery, jwks: null };
  }
  try {
    normalizeIssuer(jwksUri.split("?")[0], options.allowHttp);
  } catch {
    source.error = "jwks_uri is not an allowed https URL: " + jwksUri;
    return { source, discovery, jwks: null };
  }
  source.jwks_uri = jwksUri;
  try {
    const j = await getJson(jwksUri, o);
    source.jwks_status = j.status;
    return { source, discovery, jwks: j.body };
  } catch (e) {
    source.jwks_status = e.status ?? null;
    source.error = "jwks: " + e.message;
    return { source, discovery, jwks: null };
  }
}

// ../core/dist/index.js
function analyzeSnapshots(snapshots, policy = {}) {
  const obs = snapshots.map((s3) => ({ seq: s3.seq, at: s3.observed_at, issuer: s3.issuer, state: s3.state, error: s3.source.error }));
  return analyzeHistory(obs, policy);
}

// src/run.ts
function inputFrom(env) {
  return (name) => (env["INPUT_" + name.replace(/ /g, "_").toUpperCase()] ?? "").trim();
}
function setOutput(env, name, value) {
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, name + "<<__KV__\n" + value + "\n__KV__\n");
}
function historyDir(root, issuer) {
  const u = new URL(issuer);
  return join(root, (u.host + u.pathname).replace(/[^a-zA-Z0-9.-]+/g, "_").replace(/_+$/, ""));
}
function loadHistory(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => /^\d+\.json$/.test(f)).sort().map((f) => JSON.parse(readFileSync(join(dir, f), "utf8"))).filter((s3) => s3.schema === SNAPSHOT_SCHEMA);
}
async function runAction(a) {
  const allowHttp = a.get("allow-http") === "true";
  const issuers = a.get("issuers").split(/[\n,]/).map((s3) => s3.trim()).filter(Boolean).map((s3) => normalizeIssuer(s3, allowHttp));
  if (!issuers.length) throw new Error("Input 'issuers' is required.");
  const failOn = a.get("fail-on") || "high";
  if (failOn !== "none" && !SEVERITIES.includes(failOn)) throw new Error("fail-on must be one of " + SEVERITIES.join(", ") + ", none.");
  const policy = { minOverlapHours: Number(a.get("min-overlap-hours") || 48), maxKeyAgeDays: Number(a.get("max-key-age-days") || 180) };
  const root = a.get("history-dir") || ".keyvigil";
  const privateKey = a.get("signing-key") || generateKeyPair().privateKey;
  const now = a.now ?? (() => /* @__PURE__ */ new Date());
  const all = [];
  const rows = [];
  for (const issuer of issuers) {
    const dir = historyDir(root, issuer);
    const hist = loadHistory(dir);
    const probe = await probeIssuer(issuer, { allowHttp, fetch: a.fetch });
    const snap = buildSnapshot({ issuer, observedAt: now().toISOString(), simulated: false, source: probe.source, discovery: probe.discovery, jwks: probe.jwks, prev: hist[hist.length - 1] ?? null }, privateKey);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, String(snap.seq).padStart(8, "0") + ".json"), JSON.stringify(snap, null, 2) + "\n");
    const events = analyzeSnapshots([...hist, snap], policy);
    const fresh = events.filter((e) => e.seq === snap.seq);
    for (const e of fresh) all.push({ issuer, event: e });
    const h = computeHealth(events, snap.observed_at, 30, !snap.state);
    rows.push("| " + issuer + " | " + h.grade + " (" + h.score + ") | " + (snap.state?.keys.length ?? "fetch failed") + " | " + snap.seq + " | " + (fresh.filter((e) => e.type !== "baseline").map((e) => e.severity.toUpperCase() + " " + e.type).join("<br>") || "no changes") + " |");
  }
  const findings = failOn === "none" ? [] : all.filter((x) => atLeast(x.event.severity, failOn));
  const worst = all.reduce((w, x) => !w || SEVERITY_RANK[x.event.severity] > SEVERITY_RANK[w] ? x.event.severity : w, "");
  const lines = ["## KeyVigil trust-state check", "", "| Issuer | Health | Keys | Seq | New events |", "|---|---|---|---|---|", ...rows, ""];
  if (findings.length) lines.push("**" + findings.length + " event(s) at or above " + failOn + ":**", "", ...findings.map((f) => "- " + f.event.severity.toUpperCase() + " \xB7 " + f.issuer + " \xB7 " + f.event.title + ": " + f.event.detail), "");
  lines.push("Snapshots are Ed25519-signed and hash-chained in " + root + ". Verify with: npx @keyvigil/cli verify " + root);
  const summaryMarkdown = lines.join("\n");
  if (a.env.GITHUB_STEP_SUMMARY) appendFileSync(a.env.GITHUB_STEP_SUMMARY, summaryMarkdown + "\n");
  const eventsPath = join(root, "events-latest.json");
  mkdirSync(root, { recursive: true });
  writeFileSync(eventsPath, JSON.stringify(all, null, 2) + "\n");
  setOutput(a.env, "findings", String(findings.length));
  setOutput(a.env, "worst-severity", worst);
  setOutput(a.env, "events-json", eventsPath);
  return { exitCode: findings.length ? 1 : 0, events: all, summaryMarkdown };
}

// src/main.ts
runAction({ get: inputFrom(process.env), env: process.env }).then((r) => {
  process.stdout.write(r.summaryMarkdown + "\n");
  if (r.exitCode) process.stdout.write("::error::KeyVigil detected risky key-lifecycle changes\n");
  process.exit(r.exitCode);
}).catch((e) => {
  process.stdout.write("::error::" + String(e?.message ?? e).replace(/\r?\n/g, " ") + "\n");
  process.exit(1);
});

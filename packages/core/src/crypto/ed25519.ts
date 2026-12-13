import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { KvError } from "./errors.js";
import { base64urlDecodeStrict, base64urlEncode } from "./encoding.js";

// Enable synchronous Ed25519 everywhere (Node, browsers, workers) with the audited noble SHA-512.
ed.hashes.sha512 = sha512;

export interface Ed25519KeyPair {
  /** 32-byte private seed, base64url. Never upload or log this value. */
  privateKey: string;
  /** 32-byte raw public key, base64url. */
  publicKey: string;
}

export type CryptoEngine = "webcrypto" | "noble";

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function generateKeyPair(): Ed25519KeyPair {
  const seed = randomBytes(32);
  return { privateKey: base64urlEncode(seed), publicKey: base64urlEncode(ed.getPublicKey(seed)) };
}

/** Derives a key pair from a 32-byte seed (used for reproducible demo fixtures only). */
export function keyPairFromSeed(seed: Uint8Array): Ed25519KeyPair {
  if (seed.length !== 32) throw new KvError("INVALID_PRIVATE_KEY", "Ed25519 seed must be 32 bytes.");
  return { privateKey: base64urlEncode(seed), publicKey: base64urlEncode(ed.getPublicKey(seed)) };
}

export function publicKeyFromPrivate(privateKey: string): string {
  return base64urlEncode(ed.getPublicKey(decodePrivateKey(privateKey)));
}

export function decodePrivateKey(privateKey: string): Uint8Array {
  try {
    return base64urlDecodeStrict(privateKey, 32);
  } catch {
    throw new KvError("INVALID_PRIVATE_KEY", "Private key must be a 32-byte base64url Ed25519 seed.");
  }
}

export function decodePublicKey(publicKey: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = base64urlDecodeStrict(publicKey, 32);
  } catch {
    throw new KvError("INVALID_PUBLIC_KEY", "Public key must be a raw 32-byte Ed25519 key encoded as base64url.");
  }
  try {
    ed.Point.fromBytes(bytes);
  } catch {
    throw new KvError("INVALID_PUBLIC_KEY", "Public key is not a valid Ed25519 curve point.");
  }
  return bytes;
}

export function decodeSignature(signature: string): Uint8Array {
  try {
    return base64urlDecodeStrict(signature, 64);
  } catch {
    throw new KvError("INVALID_SIGNATURE_ENCODING", "Signature must be a raw 64-byte Ed25519 signature encoded as base64url.");
  }
}

export function signBytes(message: Uint8Array, privateKey: string): string {
  return base64urlEncode(ed.sign(message, decodePrivateKey(privateKey)));
}

/** Synchronous verification with the bundled audited implementation. */
export function verifyBytesSync(message: Uint8Array, signature: string, publicKey: string): boolean {
  const sig = decodeSignature(signature);
  const pub = decodePublicKey(publicKey);
  try {
    return ed.verify(sig, message, pub, { zip215: false });
  } catch {
    return false;
  }
}

let webCryptoSupport: Promise<boolean> | undefined;

/** Feature-detects native WebCrypto Ed25519 (modern browsers and Node 22+). */
export function webCryptoEd25519Available(): Promise<boolean> {
  if (!webCryptoSupport) {
    webCryptoSupport = (async () => {
      try {
        const subtle = globalThis.crypto?.subtle;
        if (!subtle) return false;
        const probe = ed.getPublicKey(new Uint8Array(32).fill(7));
        await subtle.importKey("raw", probe as BufferSource, { name: "Ed25519" }, false, ["verify"]);
        return true;
      } catch {
        return false;
      }
    })();
  }
  return webCryptoSupport;
}

/**
 * Verifies with native WebCrypto Ed25519 when available and falls back to the bundled
 * noble implementation otherwise. Strict encodings are enforced before either engine runs.
 */
export async function verifyBytes(
  message: Uint8Array,
  signature: string,
  publicKey: string,
  options: { engine?: CryptoEngine | "auto" } = {}
): Promise<{ valid: boolean; engine: CryptoEngine }> {
  const sig = decodeSignature(signature);
  const pub = decodePublicKey(publicKey);
  const want = options.engine ?? "auto";
  if (want !== "noble" && (await webCryptoEd25519Available())) {
    const subtle = globalThis.crypto.subtle;
    const key = await subtle.importKey("raw", pub as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    const valid = await subtle.verify({ name: "Ed25519" }, key, sig as BufferSource, message as BufferSource);
    // Native engines may accept non-canonical encodings; require agreement with the strict engine.
    const strict = verifyBytesSync(message, signature, publicKey);
    return { valid: valid && strict, engine: "webcrypto" };
  }
  return { valid: verifyBytesSync(message, signature, publicKey), engine: "noble" };
}

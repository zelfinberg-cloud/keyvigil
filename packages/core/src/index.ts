export * from "./types.js";
export * from "./jwk.js";
export * from "./normalize.js";
export * from "./analyze.js";
export * from "./snapshot.js";
export * from "./probe.js";
export * from "./alerts.js";
export * from "./simulate.js";
export * from "./revocation.js";
export * from "./revocation-fetch.js";
export * from "./revocation-fixtures.js";
export * from "./simulate-revocation.js";
export { parseCrl, parseOcspResponse, type CrlInfo, type OcspInfo, type RevokedEntry } from "./crl.js";
export { FIXTURE_KEYS } from "./fixture-keys.js";
export { KvError } from "./crypto/errors.js";
export { canonicalize, parseStrictJson, type JsonValue } from "./crypto/jcs.js";
export { sha256Hex, sha256Canonical, withoutSignature } from "./crypto/hash.js";
export { generateKeyPair, keyPairFromSeed, publicKeyFromPrivate, verifyBytes, type Ed25519KeyPair } from "./crypto/ed25519.js";
export { base64urlEncode, base64urlDecodeStrict } from "./crypto/encoding.js";

import { analyzeHistory, type Observation } from "./analyze.js";
import type { SnapshotBundle } from "./snapshot.js";
import type { Policy, TrustEvent } from "./types.js";

/** Convenience: lifecycle events for a list of snapshots of one issuer. */
export function analyzeSnapshots(snapshots: SnapshotBundle[], policy: Partial<Policy> = {}): TrustEvent[] {
  const obs: Observation[] = snapshots.map((s) => ({ seq: s.seq, at: s.observed_at, issuer: s.issuer, state: s.state, error: s.source.error }));
  return analyzeHistory(obs, policy);
}

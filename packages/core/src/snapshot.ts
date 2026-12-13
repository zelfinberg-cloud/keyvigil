import { canonicalize, type JsonValue } from "./crypto/jcs.js";
import { sha256Canonical, sha256Hex, withoutSignature } from "./crypto/hash.js";
import { base64urlDecodeStrict, utf8Encode } from "./crypto/encoding.js";
import { publicKeyFromPrivate, signBytes, verifyBytes } from "./crypto/ed25519.js";
import { normalizeState } from "./normalize.js";
import type { TrustState } from "./types.js";

export const SNAPSHOT_SCHEMA = "keyvigil.snapshot.v1";
export const PROBE_NAME = "keyvigil";
export const PROBE_VERSION = "0.2.0";

export interface SnapshotSource {
  discovery_url: string;
  jwks_uri: string | null;
  discovery_status: number | null;
  jwks_status: number | null;
  error: string | null;
}

export interface SnapshotBundle {
  schema: typeof SNAPSHOT_SCHEMA;
  snapshot_id: string;
  issuer: string;
  /** Position in this issuer's hash chain, starting at 0. */
  seq: number;
  /** SHA-256 of the previous snapshot (JCS without signature), null for the first snapshot. */
  prev_sha256: string | null;
  observed_at: string;
  /** True for snapshots produced from simulated fixtures. Simulated snapshots are never real measurements. */
  simulated: boolean;
  source: SnapshotSource;
  /** The public documents exactly as parsed. They contain no personal data. */
  raw: { discovery: JsonValue | null; jwks: JsonValue | null };
  /** Derived trust state; verifiers recompute it from raw. Null when the fetch failed. */
  state: TrustState | null;
  probe: { name: string; version: string };
  signer: { key_id: string; public_key: string };
  signature: { algorithm: "Ed25519"; encoding: "base64url"; value: string };
}

/** Stable key identifier: "kv1_" + first 16 hex of SHA-256(raw Ed25519 public key). */
export function keyId(publicKey: string): string {
  return "kv1_" + sha256Hex(base64urlDecodeStrict(publicKey, 32)).slice(0, 16);
}

/** Content hash used for chaining: SHA-256 over RFC 8785 JCS of the snapshot without its signature. */
export function snapshotSha256(b: object): string {
  return sha256Canonical(withoutSignature(b));
}

/** Signing input shared by every keyvigil signed artifact: schema + newline + JCS(body without signature). */
export function signingInputFor(schema: string, b: object): Uint8Array {
  return utf8Encode(schema + "\n" + canonicalize(withoutSignature(b)));
}

function signingInput(b: object): Uint8Array {
  return signingInputFor(SNAPSHOT_SCHEMA, b);
}

export interface BuildSnapshotInput {
  issuer: string;
  observedAt: string;
  simulated: boolean;
  source: SnapshotSource;
  discovery: JsonValue | null;
  jwks: JsonValue | null;
  prev?: SnapshotBundle | null;
}

/** Builds and signs a snapshot: Ed25519 over "keyvigil.snapshot.v1\n" + JCS(snapshot without signature). */
export function buildSnapshot(input: BuildSnapshotInput, privateKey: string): SnapshotBundle {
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
  return { ...withId, signature: { algorithm: "Ed25519", encoding: "base64url", value: signBytes(signingInput(withId), privateKey) } } as SnapshotBundle;
}

export interface VerifyCheck {
  id: "schema" | "signature" | "signer" | "state" | "trust";
  ok: boolean;
  detail: string;
}

export interface SnapshotVerification {
  valid: boolean;
  trusted: boolean | null;
  sha256: string | null;
  key_id: string | null;
  checks: VerifyCheck[];
}

/** Offline verification: schema, Ed25519 signature, signer key id, and derived state recomputed from raw documents. */
export async function verifySnapshot(input: unknown, options: { trustedKeyIds?: string[] } = {}): Promise<SnapshotVerification> {
  const checks: VerifyCheck[] = [];
  const fail = (id: VerifyCheck["id"], detail: string): SnapshotVerification => {
    checks.push({ id, ok: false, detail });
    return { valid: false, trusted: null, sha256: null, key_id: null, checks };
  };
  if (!input || typeof input !== "object" || Array.isArray(input)) return fail("schema", "Snapshot must be a JSON object.");
  const b = input as Partial<SnapshotBundle>;
  if (b.schema !== SNAPSHOT_SCHEMA) return fail("schema", "Expected schema " + SNAPSHOT_SCHEMA + ".");
  if (typeof b.issuer !== "string" || typeof b.seq !== "number" || !b.raw || !b.signer || !b.signature || !b.source) return fail("schema", "Snapshot is missing required sections.");
  checks.push({ id: "schema", ok: true, detail: SNAPSHOT_SCHEMA });
  let sigOk = false;
  try {
    if (b.signature.algorithm !== "Ed25519" || b.signature.encoding !== "base64url") throw new Error("Unsupported signature algorithm.");
    sigOk = (await verifyBytes(signingInput(b), b.signature.value, b.signer.public_key)).valid;
    checks.push({ id: "signature", ok: sigOk, detail: sigOk ? "Ed25519 signature matches the RFC 8785 canonical payload." : "SIGNATURE_INVALID: the snapshot was modified after signing or signed by another key." });
  } catch (e) {
    checks.push({ id: "signature", ok: false, detail: "SIGNATURE_INVALID: " + String((e as Error).message) });
  }
  let kidOk = false;
  try {
    kidOk = keyId(b.signer.public_key) === b.signer.key_id;
  } catch {
    kidOk = false;
  }
  checks.push({ id: "signer", ok: kidOk, detail: kidOk ? b.signer.key_id : "Signer key_id does not match the public key." });
  let stateOk = false;
  try {
    const expected = b.state === null ? null : normalizeState(b.raw.discovery, b.raw.jwks);
    stateOk = canonicalize(expected) === canonicalize(b.state ?? null) && (b.state !== null || Boolean(b.source.error));
  } catch {
    stateOk = false;
  }
  checks.push({ id: "state", ok: stateOk, detail: stateOk ? (b.state ? "Trust state recomputed from the raw documents (" + b.state.keys.length + " keys)." : "Failed observation: " + b.source.error) : "STATE_MISMATCH: derived state does not match the raw documents." });
  let trusted: boolean | null = null;
  if (options.trustedKeyIds) {
    trusted = options.trustedKeyIds.includes(b.signer.key_id);
    checks.push({ id: "trust", ok: trusted, detail: trusted ? "Signer is in the trusted key list." : "Signer is not in the trusted key list." });
  }
  return { valid: sigOk && kidOk && stateOk, trusted, sha256: snapshotSha256(b), key_id: b.signer.key_id, checks };
}

export interface ChainVerification {
  valid: boolean;
  length: number;
  issuer: string | null;
  first_seq: number | null;
  head_sha256: string | null;
  /** True when the chain starts at seq 0 with prev_sha256 null (complete history). */
  anchored: boolean;
  breaks: { seq: number; reason: string }[];
}

/** Verifies hash-chain links (seq continuity, prev_sha256, single issuer) and every snapshot signature. */
export async function verifyChain(snapshots: unknown[], options: { trustedKeyIds?: string[] } = {}): Promise<ChainVerification> {
  const list = snapshots.filter((s): s is SnapshotBundle => !!s && typeof s === "object" && (s as SnapshotBundle).schema === SNAPSHOT_SCHEMA).sort((a, b) => a.seq - b.seq);
  const breaks: { seq: number; reason: string }[] = [];
  if (list.length !== snapshots.length) breaks.push({ seq: -1, reason: (snapshots.length - list.length) + " item(s) are not keyvigil snapshots." });
  const issuer = list[0]?.issuer ?? null;
  for (let i = 0; i < list.length; i++) {
    const s = list[i]!;
    const v = await verifySnapshot(s, options);
    if (!v.valid) breaks.push({ seq: s.seq, reason: v.checks.filter((c) => !c.ok).map((c) => c.detail).join(" ") });
    if (options.trustedKeyIds && v.trusted === false) breaks.push({ seq: s.seq, reason: "Untrusted signer " + s.signer.key_id + "." });
    if (s.issuer !== issuer) breaks.push({ seq: s.seq, reason: "Issuer differs from the chain issuer." });
    if (i > 0) {
      const p = list[i - 1]!;
      if (s.seq !== p.seq + 1) breaks.push({ seq: s.seq, reason: "Gap or duplicate: expected seq " + (p.seq + 1) + "." });
      if (s.prev_sha256 !== snapshotSha256(p)) breaks.push({ seq: s.seq, reason: "CHAIN_BROKEN: prev_sha256 does not match snapshot " + p.seq + "." });
    }
  }
  const first = list[0];
  const anchored = !!first && first.seq === 0 && first.prev_sha256 === null;
  if (first && first.seq === 0 && first.prev_sha256 !== null) breaks.push({ seq: 0, reason: "First snapshot must have prev_sha256 null." });
  const last = list[list.length - 1];
  return { valid: list.length > 0 && breaks.length === 0, length: list.length, issuer, first_seq: first?.seq ?? null, head_sha256: last ? snapshotSha256(last) : null, anchored, breaks };
}

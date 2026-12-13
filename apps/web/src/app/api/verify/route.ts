import { verifyChain, verifySnapshot } from "@keyvigil/core";
import { getRepository } from "@/server/context";
import { handler, HttpError, json, rateLimit, readJsonBody } from "@/server/security/http";
import { serverSigningKey } from "@/server/services/live";
import { demoSigningKey, keyId } from "@keyvigil/core";

/** Stateless verification of one snapshot or a chain (JSON array or { snapshots: [...] }). Nothing is stored. */
export const POST = handler(async (req: Request) => {
  rateLimit(req, "verify", 60);
  const body = await readJsonBody(req, 8 * 1024 * 1024);
  const known = { [keyId(demoSigningKey().publicKey)]: "KeyVigil demo signer (public fixture key - simulated data only)", [serverSigningKey(getRepository()).key_id]: "This server's live signing key" };
  const list = Array.isArray(body) ? body : body && typeof body === "object" && Array.isArray((body as { snapshots?: unknown }).snapshots) ? (body as { snapshots: unknown[] }).snapshots : null;
  if (list) {
    if (list.length > 5000) throw new HttpError(413, "TOO_MANY_SNAPSHOTS", "At most 5000 snapshots per request.");
    const chain = await verifyChain(list);
    return json({ kind: "chain", chain, signer_note: null, known_signers: known });
  }
  const v = await verifySnapshot(body);
  return json({ kind: "snapshot", snapshot: v, signer_note: v.key_id ? known[v.key_id] ?? "Unknown signer: compare the key id with the publisher's /.well-known/keyvigil-keys.json" : null, known_signers: known });
});

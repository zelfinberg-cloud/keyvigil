import { demoSigningKey, keyId } from "@keyvigil/core";
import { getRepository } from "@/server/context";
import { handler, json } from "@/server/security/http";
import { serverSigningKey } from "@/server/services/live";

export const dynamic = "force-dynamic";

/** Published snapshot-signing keys. The demo key is a public fixture: it only ever signs simulated data. */
export const GET = handler(async () => {
  const demo = demoSigningKey();
  const live = serverSigningKey(getRepository());
  return json({
    schema: "keyvigil.keys.v1",
    keys: [
      { key_id: live.key_id, algorithm: "Ed25519", public_key: live.publicKey, purpose: "live-snapshots" },
      { key_id: keyId(demo.publicKey), algorithm: "Ed25519", public_key: demo.publicKey, purpose: "simulated-demo", trust: "never: public fixture key that signs only simulated snapshots" }
    ]
  }, 200, { "Cache-Control": "public, max-age=300" });
});

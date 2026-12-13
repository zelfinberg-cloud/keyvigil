import { getRepository } from "@/server/context";
import { handler, json, rateLimit, readJsonBody, requireAdmin } from "@/server/security/http";
import { fleetOverview } from "@/server/services/overview";
import { addIssuer } from "@/server/services/live";

export const dynamic = "force-dynamic";

export const GET = handler(async (req: Request) => {
  rateLimit(req, "read", 240);
  const items = fleetOverview(getRepository()).map((o) => ({ slug: o.issuer.slug, issuer: o.issuer.issuer_url, name: o.issuer.name, simulated: o.issuer.simulated, health: o.health, keys: o.keyCount, snapshots: o.snapshots, observed_at: o.observedAt }));
  return json({ issuers: items });
});

export const POST = handler(async (req: Request) => {
  rateLimit(req, "write", 20);
  requireAdmin(req);
  const row = await addIssuer(getRepository(), await readJsonBody(req, 4096));
  return json({ issuer: row }, 201);
});

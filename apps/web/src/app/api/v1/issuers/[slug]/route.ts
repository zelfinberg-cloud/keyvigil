import { getRepository } from "@/server/context";
import { handler, HttpError, json, rateLimit } from "@/server/security/http";
import { issuerOverview, keyLifelines } from "@/server/services/overview";

export const dynamic = "force-dynamic";

export const GET = handler(async (req: Request, ctx: { params: Promise<{ slug: string }> }) => {
  rateLimit(req, "read", 240);
  const repo = getRepository();
  const iss = repo.getIssuer((await ctx.params).slug);
  if (!iss) throw new HttpError(404, "NOT_FOUND", "Unknown issuer.");
  const o = issuerOverview(repo, iss);
  return json({ issuer: iss, health: o.health, latest_snapshot: o.latest ? { id: o.latest.snapshot_id, seq: o.latest.seq, observed_at: o.latest.observed_at } : null, keys: keyLifelines(repo.allSnapshots(iss.slug)), events: repo.listEvents({ slug: iss.slug, limit: 500 }) });
});

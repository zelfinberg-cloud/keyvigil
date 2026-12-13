import { getRepository } from "@/server/context";
import { handler, HttpError, json, rateLimit } from "@/server/security/http";
import { verifyStoredChain } from "@/server/services/live";

export const dynamic = "force-dynamic";

/** Public trust-state archive export: the full signed, hash-chained snapshot history of a public issuer. */
export const GET = handler(async (req: Request, ctx: { params: Promise<{ slug: string }> }) => {
  rateLimit(req, "export", 30);
  const repo = getRepository();
  const iss = repo.getIssuer((await ctx.params).slug);
  if (!iss || !iss.public) throw new HttpError(404, "NOT_FOUND", "Unknown issuer.");
  const verification = await verifyStoredChain(repo, iss.slug);
  return json({ issuer: iss.issuer_url, simulated: iss.simulated, verification, snapshots: repo.allSnapshots(iss.slug) }, 200, { "Content-Disposition": 'attachment; filename="' + iss.slug + '-trust-state-chain.json"' });
});

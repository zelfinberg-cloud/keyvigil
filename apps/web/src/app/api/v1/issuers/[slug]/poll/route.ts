import { getRepository } from "@/server/context";
import { handler, json, rateLimit, requireAdmin } from "@/server/security/http";
import { pollIssuer } from "@/server/services/live";

export const POST = handler(async (req: Request, ctx: { params: Promise<{ slug: string }> }) => {
  rateLimit(req, "write", 30);
  requireAdmin(req);
  const snap = await pollIssuer(getRepository(), (await ctx.params).slug);
  return json({ snapshot_id: snap.snapshot_id, seq: snap.seq, error: snap.source.error });
});

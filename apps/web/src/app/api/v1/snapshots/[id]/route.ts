import { getRepository } from "@/server/context";
import { handler, HttpError, json, rateLimit } from "@/server/security/http";

export const GET = handler(async (req: Request, ctx: { params: Promise<{ id: string }> }) => {
  rateLimit(req, "read", 240);
  const id = (await ctx.params).id;
  if (!/^kvs_[0-9a-f]{24}$/.test(id)) throw new HttpError(404, "NOT_FOUND", "Unknown snapshot.");
  const repo = getRepository();
  const s = repo.getSnapshot(id);
  const iss = s ? repo.getIssuerByUrl(s.issuer) : null;
  if (!s || (iss && !iss.public)) throw new HttpError(404, "NOT_FOUND", "Unknown snapshot.");
  return json(s, 200, { "Content-Disposition": 'attachment; filename="' + id + '.json"' });
});

import { getRepository } from "@/server/context";
import { handler, HttpError, json, rateLimit, requireSameOrigin } from "@/server/security/http";

export const DELETE = handler(async (req: Request, ctx: { params: Promise<{ id: string }> }) => {
  rateLimit(req, "write", 30);
  requireSameOrigin(req);
  if (!getRepository().deleteAlertRule((await ctx.params).id)) throw new HttpError(404, "NOT_FOUND", "Unknown rule.");
  return json({ deleted: true });
});

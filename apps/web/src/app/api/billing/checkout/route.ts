import { handler, HttpError, json, rateLimit, readJsonBody, requireSameOrigin } from "@/server/security/http";
import { createCheckout } from "@/server/services/billing";

export const POST = handler(async (req: Request) => {
  rateLimit(req, "billing", 20);
  requireSameOrigin(req);
  const body = await readJsonBody(req, 1024);
  if (!body || typeof body !== "object" || Array.isArray(body) || typeof (body as Record<string, unknown>).plan !== "string") throw new HttpError(400, "INVALID_BODY", "Expected { plan }.");
  return json(await createCheckout((body as { plan: string }).plan));
});

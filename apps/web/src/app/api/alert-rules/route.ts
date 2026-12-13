import { getRepository } from "@/server/context";
import { handler, json, rateLimit, readJsonBody, requireSameOrigin } from "@/server/security/http";
import { createRule, previewRule } from "@/server/services/alerts";

export const dynamic = "force-dynamic";

export const GET = handler(async (req: Request) => {
  rateLimit(req, "read", 240);
  const repo = getRepository();
  return json({ rules: repo.listAlertRules().map((r) => previewRule(repo, r)) });
});

export const POST = handler(async (req: Request) => {
  rateLimit(req, "write", 30);
  requireSameOrigin(req);
  const repo = getRepository();
  const rule = createRule(repo, await readJsonBody(req, 8192));
  return json(previewRule(repo, rule), 201);
});

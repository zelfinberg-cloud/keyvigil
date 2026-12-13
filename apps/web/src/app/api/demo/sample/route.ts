import { getRepository } from "@/server/context";
import { handler, HttpError, json, rateLimit } from "@/server/security/http";

/** Signed SIMULATED samples for the verify page: ?issuer=slug&kind=snapshot|chain. */
export const GET = handler(async (req: Request) => {
  rateLimit(req, "read", 120);
  const url = new URL(req.url);
  const slug = url.searchParams.get("issuer") ?? "contoso";
  const repo = getRepository();
  const iss = repo.getIssuer(slug);
  if (!iss || !iss.simulated) throw new HttpError(404, "NOT_FOUND", "Unknown simulated issuer.");
  const all = repo.allSnapshots(slug);
  if (url.searchParams.get("kind") === "chain") return json(all.slice(-8));
  return json(all[all.length - 1]);
});

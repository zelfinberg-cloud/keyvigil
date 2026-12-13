import { json } from "@/server/security/http";

export const dynamic = "force-dynamic";
export function GET() {
  return json({ status: "ok", service: "keyvigil", version: "0.2.0" });
}

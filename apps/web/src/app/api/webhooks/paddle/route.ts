import { config } from "@/server/config";
import { getRepository } from "@/server/context";
import { handler, HttpError, json } from "@/server/security/http";
import { handlePaddleEvent, verifyPaddleSignature } from "@/server/services/billing";

/** Paddle Billing webhook: raw-body HMAC-SHA256, timestamp tolerance, idempotent event store. 503 until configured. */
export const POST = handler(async (req: Request) => {
  const secret = config.paddle.webhookSecret;
  if (!secret) throw new HttpError(503, "WEBHOOK_NOT_CONFIGURED", "PADDLE_WEBHOOK_SECRET is not set.");
  const raw = new Uint8Array(await req.arrayBuffer());
  if (raw.length > 1024 * 1024) throw new HttpError(413, "PAYLOAD_TOO_LARGE", "Webhook body too large.");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
  } catch {
    throw new HttpError(400, "INVALID_ENCODING", "Webhook body must be UTF-8.");
  }
  if (!verifyPaddleSignature(text, req.headers.get("paddle-signature"), secret)) throw new HttpError(401, "INVALID_SIGNATURE", "Paddle signature verification failed.");
  const out = handlePaddleEvent(getRepository(), text);
  return json({ received: true, ...out });
});

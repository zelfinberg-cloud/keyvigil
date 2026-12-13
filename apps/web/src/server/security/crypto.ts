import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

export const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
export const newId = () => randomUUID();
export const nowIso = () => new Date().toISOString();

/** 256-bit random token, base64url. */
export const randomToken = (bytes = 32) => randomBytes(bytes).toString("base64url");

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || !/^[0-9a-f]*$/i.test(a) || !/^[0-9a-f]*$/i.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

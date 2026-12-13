import { join, resolve } from "node:path";

/** Centralised server configuration. Secrets come from the environment only. */
export const config = {
  get databasePath(): string {
    const url = process.env.DATABASE_URL ?? "file:./.data/keyvigil.db";
    if (!url.startsWith("file:")) throw new Error("Only file: SQLite URLs are supported by the bundled repository adapter.");
    return resolve(url.slice("file:".length));
  },
  get migrationsDir(): string {
    return process.env.KEYVIGIL_MIGRATIONS_DIR ?? join(process.cwd(), "migrations", "sqlite");
  },
  /** Seed the clearly-labelled simulated identity providers on first boot (default on). */
  get autoSeed(): boolean {
    return process.env.KEYVIGIL_DEMO !== "false";
  },
  /** Opt-in: allow adding real issuers and polling their public endpoints from this server. */
  get livePolling(): boolean {
    return process.env.KEYVIGIL_LIVE_POLLING === "true";
  },
  /** Permit private/loopback issuer hosts (development only). */
  get allowPrivateHosts(): boolean {
    return process.env.KEYVIGIL_ALLOW_PRIVATE_HOSTS === "true";
  },
  /** Base64url Ed25519 seed for signing live snapshots. If unset, one is generated and stored in the database. */
  get signingKey(): string {
    return process.env.KEYVIGIL_SIGNING_KEY ?? "";
  },
  get appUrl(): string {
    return (process.env.APP_URL ?? "http://localhost:3300").replace(/\/$/, "");
  },
  paddle: {
    get apiKey() { return process.env.PADDLE_API_KEY ?? ""; },
    get webhookSecret() { return process.env.PADDLE_WEBHOOK_SECRET ?? ""; },
    get apiBase() { return process.env.PADDLE_ENVIRONMENT === "production" ? "https://api.paddle.com" : "https://sandbox-api.paddle.com"; },
    get prices(): Record<"starter" | "team" | "scale", string> {
      return { starter: process.env.PADDLE_PRICE_STARTER ?? "", team: process.env.PADDLE_PRICE_TEAM ?? "", scale: process.env.PADDLE_PRICE_SCALE ?? "" };
    },
    get webhookToleranceSeconds() { return Number(process.env.PADDLE_WEBHOOK_TOLERANCE_SECONDS ?? 300); }
  }
};

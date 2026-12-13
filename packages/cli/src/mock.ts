import { createServer, type Server } from "node:http";
import { SIM_DAYS, SIM_ISSUERS, simDayAt, simIssuerUrl, simulateDocs } from "@keyvigil/core";

export interface MockServer {
  server: Server;
  base: string;
  getDay(): number;
  setDay(day: number): void;
  close(): Promise<void>;
}

/**
 * Local mock OpenID Connect provider serving every simulated issuer (fixtures only) at
 * http://127.0.0.1:PORT/<slug>/... with a controllable simulation clock:
 *   GET  /_sim                 → { day, date, issuers }
 *   POST /_sim/advance?days=N  → move the clock forward
 *   POST /_sim/day/N           → jump to day N
 */
export async function startMockServer(port = 3390, startDay = 0, host = "127.0.0.1"): Promise<MockServer> {
  let day = startDay;
  let base = "";
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const send = (status: number, body: unknown, type = "application/json") => {
      res.writeHead(status, { "content-type": type, "cache-control": "no-store", "x-keyvigil-simulated": "true" });
      res.end(typeof body === "string" ? body : JSON.stringify(body, null, 2));
    };
    if (url.pathname === "/_sim" && req.method === "GET") return send(200, { simulated: true, day, date: simDayAt(day), days: SIM_DAYS, issuers: SIM_ISSUERS.map((d) => ({ slug: d.slug, name: d.name, issuer: simIssuerUrl(d, base), scenario: d.scenario })) });
    if (url.pathname === "/_sim/advance" && req.method === "POST") {
      day = Math.max(0, Math.min(SIM_DAYS - 1, day + Number(url.searchParams.get("days") ?? "1")));
      return send(200, { day, date: simDayAt(day) });
    }
    const m = /^\/_sim\/day\/(\d+)$/.exec(url.pathname);
    if (m && req.method === "POST") {
      day = Math.max(0, Math.min(SIM_DAYS - 1, Number(m[1])));
      return send(200, { day, date: simDayAt(day) });
    }
    if (req.method !== "GET") return send(405, { error: "method not allowed" });
    for (const def of SIM_ISSUERS) {
      const issuer = simIssuerUrl(def, base);
      const prefix = new URL(issuer).pathname;
      if (!url.pathname.startsWith(prefix + "/")) continue;
      const docs = simulateDocs(def, day, issuer);
      if ("error" in docs) return send(docs.status, { error: "simulated outage" });
      if (url.pathname === prefix + "/.well-known/openid-configuration") return send(200, docs.discovery);
      const jwksUri = (docs.discovery as Record<string, unknown>).jwks_uri;
      if (typeof jwksUri === "string" && new URL(jwksUri).pathname === url.pathname) return send(200, docs.jwks, "application/jwk-set+json");
    }
    return send(404, { error: "not found" });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  base = "http://" + host + ":" + (typeof addr === "object" && addr ? addr.port : port);
  return {
    server,
    base,
    getDay: () => day,
    setDay: (d) => { day = d; },
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}

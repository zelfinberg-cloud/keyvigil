import Link from "next/link";
import { LogoMark } from "@/components/ui";
import { PLANS } from "@/server/services/billing";

export const dynamic = "force-dynamic";

const DETECTORS = [
  { t: "Rotation without overlap", d: "The successor key appears in the same poll that removes the old one. Clients with a cached JWKS start rejecting tokens.", sev: "critical" },
  { t: "Overlap window too short", d: "A retiring key disappears hours after its successor was published, shorter than typical JWKS cache lifetimes.", sev: "high" },
  { t: "kid reuse", d: "The same kid now points at different key material, so caches keyed by kid validate with the wrong key.", sev: "high" },
  { t: "Weak, private or symmetric keys", d: "RSA moduli below 2048 bits, private JWK members (d, p, q…) or shared-secret keys in a public JWKS.", sev: "high" },
  { t: "Issuer and endpoint drift", d: "issuer, jwks_uri or token_endpoint change, or a trailing slash appears and strict validators break.", sev: "critical" },
  { t: "alg / kty changes", d: "RS256 becomes PS256 on the same key, or HS256 and none appear in id_token_signing_alg_values_supported.", sev: "medium" },
  { t: "Stale keys", d: "Signing keys that have been unrotated for longer than your policy allows, measured from first observation.", sev: "medium" },
  { t: "Outages", d: "Discovery or JWKS stops answering. Failures are recorded as signed observations too.", sev: "high" }
];
const SEV: Record<string, string> = { critical: "text-red-300 bg-red-500/10 ring-red-400/30", high: "text-orange-200 bg-orange-500/10 ring-orange-400/30", medium: "text-amber-200 bg-amber-500/10 ring-amber-400/30" };
const ACTION_SNIPPET = "$ npx @keyvigil/cli watch https://your-tenant.okta.com/oauth2/default \\\n    --dir .keyvigil --interval 300 --webhook $HOOK\n\n# GitHub Action (cron)\n- uses: zelfinberg-cloud/keyvigil/packages/action@v0.1.0\n  with:\n    issuers: |\n      https://login.example.com\n    signing-key: ${{ secrets.KEYVIGIL_KEY }}\n\n$ npx @keyvigil/cli verify .keyvigil\nVALID   chain .keyvigil/login.example.com (412 snapshots)";

export default function Landing() {
  return (
    <div className="bg-midnight text-white">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-6 py-5">
        <Link href="/" className="flex items-center gap-2.5" aria-label="KeyVigil home"><LogoMark size={30} /><span className="text-[16px] font-semibold tracking-tight">KeyVigil</span></Link>
        <nav aria-label="Site" className="flex items-center gap-1 text-[14px] text-white/70">
          <a href="#how" className="hidden rounded-lg px-3 py-1.5 hover:text-white sm:inline">How it works</a>
          <a href="#pricing" className="hidden rounded-lg px-3 py-1.5 hover:text-white sm:inline">Pricing</a>
          <Link href="/archive" className="hidden rounded-lg px-3 py-1.5 hover:text-white sm:inline">Archive</Link>
          <a href="https://github.com/zelfinberg-cloud/keyvigil" className="rounded-lg px-3 py-1.5 hover:text-white">GitHub</a>
          <Link href="/dashboard" className="ml-2 rounded-[10px] bg-white/10 px-3.5 py-1.5 font-medium text-white hover:bg-white/15">Open dashboard</Link>
        </nav>
      </header>

      <section className="relative overflow-hidden">
        <div aria-hidden="true" className="pointer-events-none absolute inset-0 bg-[radial-gradient(60%_50%_at_70%_10%,rgba(45,212,191,0.18),transparent_70%)]" />
        <div className="relative mx-auto grid max-w-6xl gap-12 px-6 pb-20 pt-12 lg:grid-cols-[1.05fr_1fr] lg:pt-20">
          <div>
            <p className="mono inline-flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.04] px-3 py-1 text-[11.5px] uppercase tracking-[0.14em] text-vigil">OAuth 2.0 · OpenID Connect · JWKS</p>
            <h1 className="mt-5 text-[40px] font-bold leading-[1.06] tracking-tight sm:text-[52px]">Know the moment your identity provider&apos;s signing keys change.</h1>
            <p className="mt-5 max-w-xl text-[17px] leading-relaxed text-white/70">KeyVigil watches the public discovery documents and JWKS of every issuer you depend on, flags rotations that will break token validation, and keeps a signed, hash-chained archive of every change. It reads only public endpoints with cheap HTTPS polling and stores no personal data.</p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link href="/dashboard" data-testid="cta-demo" className="rounded-[10px] bg-vigil px-5 py-2.5 text-[15px] font-semibold text-midnight hover:bg-teal-300">Explore the live demo</Link>
              <a href="#oss" className="mono rounded-[10px] border border-white/15 px-5 py-2.5 text-[14px] font-semibold text-white hover:bg-white/5">npx @keyvigil/cli</a>
            </div>
            <p className="mt-4 text-[13px] text-white/45">Demo data is simulated: six fictional identity providers with scripted rotations.</p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-panel p-5 shadow-2xl shadow-black/30" aria-label="Example alert">
            <div className="flex items-center justify-between">
              <p className="mono text-[11.5px] uppercase tracking-[0.14em] text-white/45">keyvigil watch · contoso-sim.example</p>
              <span className="mono rounded-md bg-red-500/15 px-2 py-0.5 text-[11px] font-semibold text-red-300 ring-1 ring-inset ring-red-400/30">CRITICAL</span>
            </div>
            <p className="mt-4 text-[18px] font-semibold">Hard cut-over rotation: kid ct-b2 → kid ct-c3</p>
            <p className="mt-2 text-[14px] leading-relaxed text-white/65">The successor key appeared in the same snapshot that removed the old key. Clients with a cached JWKS reject newly signed tokens until they refetch.</p>
            <div className="mono mt-5 space-y-1.5 rounded-xl bg-midnight/70 p-4 text-[12px] leading-relaxed text-white/70">
              <p><span className="text-white/40">09-03</span> <span className="text-sky-300">INFO</span> key_added kid ct-b2</p>
              <p><span className="text-white/40">09-04</span> <span className="text-orange-300">HIGH</span> short_overlap 24 h &lt; 48 h policy</p>
              <p><span className="text-white/40">11-26</span> <span className="text-red-300">CRIT</span> short_overlap ct-b2 → ct-c3 (0 h)</p>
              <p className="pt-1 text-white/40">snapshot #178 · Ed25519 ✓ · hash chain ✓</p>
            </div>
          </div>
        </div>
      </section>

      <section className="border-y border-white/[0.06] bg-panel/60">
        <div className="mx-auto grid max-w-6xl gap-8 px-6 py-14 md:grid-cols-3">
          {[
            ["Rotations happen on the provider's schedule", "Identity platforms rotate signing keys automatically, and some vendor docs tell customers to build their own monitoring if they want to be notified."],
            ["Breakage shows up as login failures", "A missing overlap window, a reused kid or a changed issuer shows up as a wave of 401s, often hours later and hard to trace."],
            ["Nobody keeps the history", "When something breaks, there is rarely a record of what the JWKS looked like yesterday. KeyVigil keeps a signed, verifiable one."]
          ].map(([t, d]) => (
            <div key={t}><h2 className="text-[16px] font-semibold">{t}</h2><p className="mt-2 text-[14px] leading-relaxed text-white/60">{d}</p></div>
          ))}
        </div>
      </section>

      <section id="how" className="mx-auto max-w-6xl px-6 py-20">
        <h2 className="text-[30px] font-bold tracking-tight">What KeyVigil detects</h2>
        <p className="mt-2 max-w-2xl text-[15px] text-white/60">Each poll fetches <span className="mono text-white/80">/.well-known/openid-configuration</span> and its <span className="mono text-white/80">jwks_uri</span>, normalizes every key by its RFC 7638 thumbprint, and compares it against the full history.</p>
        <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {DETECTORS.map((d) => (
            <div key={d.t} className="rounded-2xl border border-white/[0.08] bg-panel p-5">
              <span className={"mono inline-flex rounded-md px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wider ring-1 ring-inset " + SEV[d.sev]}>{d.sev}</span>
              <h3 className="mt-3 text-[15px] font-semibold">{d.t}</h3>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-white/60">{d.d}</p>
            </div>
          ))}
        </div>
        <div className="mt-14 grid gap-6 md:grid-cols-3">
          {[
            ["1 · Poll", "Cheap HTTPS GETs of public endpoints from the CLI, the GitHub Action, or the hosted service. No credentials and no tokens."],
            ["2 · Sign and chain", "Every observation becomes an Ed25519-signed snapshot (RFC 8785 JCS + SHA-256) linked to the previous one by hash."],
            ["3 · Detect and alert", "Lifecycle analysis over the whole chain. Alert rules emit signed webhook payloads you can route anywhere."]
          ].map(([t, d]) => (
            <div key={t} className="border-l-2 border-vigil/60 pl-5"><h3 className="text-[16px] font-semibold">{t}</h3><p className="mt-1.5 text-[14px] leading-relaxed text-white/60">{d}</p></div>
          ))}
        </div>
      </section>

      <section id="oss" className="border-y border-white/[0.06] bg-panel/60">
        <div className="mx-auto grid max-w-6xl items-center gap-10 px-6 py-16 lg:grid-cols-2">
          <div>
            <h2 className="text-[28px] font-bold tracking-tight">Open source at the core</h2>
            <p className="mt-3 text-[15px] leading-relaxed text-white/65">The probe, the CLI and the GitHub Action are Apache-2.0. Run them on a cron, commit the snapshot chain to a repo, and verify it anywhere with one command. The hosted dashboard adds fleet views, alert routing and public archive pages.</p>
            <div className="mt-6 flex gap-3"><Link href="/verify" className="rounded-[10px] bg-white/10 px-4 py-2 text-[14px] font-medium hover:bg-white/15">Try the verifier</Link><Link href="/archive" className="rounded-[10px] px-4 py-2 text-[14px] font-medium text-vigil hover:underline">Browse the archive →</Link></div>
          </div>
          <pre className="mono overflow-x-auto rounded-2xl border border-white/10 bg-midnight p-5 text-[12.5px] leading-relaxed text-white/80"><code>{ACTION_SNIPPET}</code></pre>
        </div>
      </section>

      <section id="pricing" className="mx-auto max-w-6xl px-6 py-20">
        <h2 className="text-[30px] font-bold tracking-tight">Pricing</h2>
        <p className="mt-2 text-[15px] text-white/60">Billed monthly in USD through Paddle, our merchant of record. Self-hosting is free forever.</p>
        <div className="mt-10 grid gap-4 md:grid-cols-2 lg:grid-cols-4" data-testid="pricing">
          {PLANS.map((p) => (
            <div key={p.id} className={"flex flex-col rounded-2xl border p-6 " + (p.id === "team" ? "border-vigil/60 bg-panel-raised" : "border-white/[0.08] bg-panel")}>
              <div className="flex items-center justify-between"><h3 className="text-[16px] font-semibold">{p.name}</h3>{p.id === "team" && <span className="rounded-full bg-vigil/15 px-2 py-0.5 text-[11px] font-semibold text-vigil">Popular</span>}</div>
              <p className="mt-3"><span className="text-[34px] font-bold tracking-tight">${p.price}</span><span className="text-[14px] text-white/50">{p.price ? "/mo" : ""}</span></p>
              <p className="mt-2 text-[13.5px] leading-relaxed text-white/60">{p.blurb}</p>
              <ul className="mt-5 mb-6 space-y-2 text-[13.5px] text-white/80">
                {p.features.map((x) => <li key={x} className="flex gap-2"><span className="text-vigil" aria-hidden="true">✓</span>{x}</li>)}
              </ul>
              <Link href={p.price ? "/settings#billing" : "https://github.com/zelfinberg-cloud/keyvigil"} className={"mt-auto block rounded-[10px] px-4 py-2 text-center text-[14px] font-semibold " + (p.id === "team" ? "bg-vigil text-midnight hover:bg-teal-300" : "bg-white/10 hover:bg-white/15")}>{p.price ? "Choose " + p.name : "Self-host"}</Link>
            </div>
          ))}
        </div>
      </section>

      <footer className="border-t border-white/[0.06]">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-8 text-[13px] text-white/45">
          <p>© 2026 Zelfinberg Studios · Apache-2.0 core · Monitors public metadata only; stores no personal data.</p>
          <div className="flex gap-4"><Link href="/archive" className="hover:text-white">Archive</Link><Link href="/verify" className="hover:text-white">Verify</Link><Link href="/revocation" className="hover:text-white">Revocation Reality</Link><a href="/.well-known/keyvigil-keys.json" className="hover:text-white">Signing keys</a></div>
        </div>
      </footer>
    </div>
  );
}

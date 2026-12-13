import type { Metadata } from "next";
import { DEFAULT_POLICY, demoSigningKey, keyId } from "@keyvigil/core";
import { AppShell } from "@/components/app-shell";
import { CheckoutButton } from "@/components/checkout-button";
import { Card, PageHeader } from "@/components/ui";
import { config } from "@/server/config";
import { getRepository } from "@/server/context";
import { billingConfigured, currentPlan, PLANS } from "@/server/services/billing";
import { serverSigningKey } from "@/server/services/live";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Settings & billing" };

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return <div className="grid gap-1 py-2.5 sm:grid-cols-[200px_1fr]"><dt className="text-[13px] text-muted">{k}</dt><dd className="min-w-0 break-words text-[13px] text-ink">{v}</dd></div>;
}

export default function SettingsPage() {
  const repo = getRepository();
  const live = serverSigningKey(repo);
  const demo = demoSigningKey();
  const plan = currentPlan(repo);
  return (
    <AppShell active="/settings">
      <PageHeader eyebrow="Configuration" title="Settings & billing" />
      <div className="grid gap-6 px-5 py-6 md:px-10 xl:grid-cols-2">
        <Card title="Snapshot signing keys">
          <dl className="divide-y divide-line">
            <Row k="Live signing key" v={<span className="mono">{live.key_id}</span>} />
            <Row k="Source" v={config.signingKey ? "KEYVIGIL_SIGNING_KEY" : "Generated and stored in the database"} />
            <Row k="Demo key (public fixture)" v={<span className="mono">{keyId(demo.publicKey)}</span>} />
            <Row k="Published at" v={<a className="mono text-link hover:underline" href="/.well-known/keyvigil-keys.json">/.well-known/keyvigil-keys.json</a>} />
          </dl>
        </Card>
        <Card title="Polling & policy">
          <dl className="divide-y divide-line">
            <Row k="Live polling" v={<span data-testid="live-status" className={config.livePolling ? "font-medium text-emerald-700" : "font-medium text-amber-800"}>{config.livePolling ? "Enabled" : "Disabled. Set KEYVIGIL_LIVE_POLLING=true to enable."}</span>} />
            <Row k="Private hosts" v={config.allowPrivateHosts ? "Allowed (development)" : "Blocked"} />
            <Row k="Minimum overlap" v={DEFAULT_POLICY.minOverlapHours + " h"} />
            <Row k="Stale after" v={DEFAULT_POLICY.maxKeyAgeDays + " days"} />
            <Row k="Minimum RSA modulus" v={DEFAULT_POLICY.minRsaBits + " bits"} />
            <Row k="Scheduling" v="Run keyvigil watch, the GitHub Action on a cron, or POST /api/v1/issuers/:slug/poll from your scheduler." />
          </dl>
        </Card>
        <section id="billing" className="xl:col-span-2">
          <Card title="Plan & billing" action={<span className="text-[12.5px] text-muted">Current plan: <strong data-testid="current-plan" className="capitalize text-ink">{plan}</strong></span>}>
            {!billingConfigured() && <p data-testid="billing-unconfigured" className="mb-4 rounded-xl border border-line bg-paper px-4 py-3 text-[13px] text-sub">Billing is not configured on this server. Paddle (merchant of record) checkout returns 503 until <span className="mono">PADDLE_API_KEY</span>, <span className="mono">PADDLE_WEBHOOK_SECRET</span> and the plan price ids are set.</p>}
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
              {PLANS.map((p) => (
                <div key={p.id} className={"flex flex-col rounded-2xl border p-5 " + (p.id === "team" ? "border-teal-400" : "border-line")}>
                  <p className="text-[15px] font-semibold">{p.name}</p>
                  <p className="mt-1"><span className="text-[26px] font-bold">{"$" + p.price}</span><span className="text-[13px] text-muted">{p.price ? "/mo" : ""}</span></p>
                  <ul className="mb-4 mt-3 space-y-1.5 text-[13px] text-sub">{p.features.map((x) => <li key={x}>· {x}</li>)}</ul>
                  <div className="mt-auto">{p.id === "community" ? <p className="text-[12.5px] text-muted">Free, Apache-2.0.</p> : <CheckoutButton plan={p.id} label={"Upgrade to " + p.name} />}</div>
                </div>
              ))}
            </div>
          </Card>
        </section>
      </div>
    </AppShell>
  );
}

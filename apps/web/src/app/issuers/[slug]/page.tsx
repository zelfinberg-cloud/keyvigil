import Link from "next/link";
import { notFound } from "next/navigation";
import type { Metadata } from "next";
import { SEVERITY_RANK, type Severity } from "@keyvigil/core";
import { AppShell } from "@/components/app-shell";
import { EventList } from "@/components/event-list";
import { LifecycleChart } from "@/components/lifecycle-chart";
import { Card, Grade, PageHeader, SimBanner, StatusPill } from "@/components/ui";
import { getRepository } from "@/server/context";
import { issuerOverview, keyLifelines } from "@/server/services/overview";
import { verifyStoredChain } from "@/server/services/live";
import { daysBetween, fmtDate, shortHash } from "@/lib/format";

export const dynamic = "force-dynamic";

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const iss = getRepository().getIssuer((await params).slug);
  return { title: iss ? iss.name : "Issuer" };
}

const FILTERS: { id: string; label: string; min: Severity }[] = [
  { id: "all", label: "All", min: "info" },
  { id: "risk", label: "Medium+", min: "medium" },
  { id: "high", label: "High+", min: "high" }
];

export default async function IssuerPage({ params, searchParams }: { params: Promise<{ slug: string }>; searchParams: Promise<{ filter?: string }> }) {
  const { slug } = await params;
  const { filter = "all" } = await searchParams;
  const repo = getRepository();
  const iss = repo.getIssuer(slug);
  if (!iss) notFound();
  const o = issuerOverview(repo, iss);
  const history = repo.allSnapshots(slug);
  const lines = keyLifelines(history);
  const events = repo.listEvents({ slug, limit: 2000 });
  const chain = await verifyStoredChain(repo, slug);
  const min = FILTERS.find((x) => x.id === filter)?.min ?? "info";
  const shown = events.filter((e) => SEVERITY_RANK[e.severity] >= SEVERITY_RANK[min]);
  const current = lines.filter((l) => l.present);
  const end = o.latest?.observed_at ?? new Date().toISOString();
  return (
    <AppShell active="/dashboard">
      <PageHeader eyebrow={iss.simulated ? "Simulated issuer" : "Live issuer"} title={iss.name} sub={<span className="mono break-all text-[13px]">{iss.issuer_url}</span>}>
        <div className="flex items-center gap-3">
          <Grade grade={o.health.grade} size="lg" />
          <div><StatusPill status={o.health.status} /><p className="tabular mt-1 text-[13px] text-sub">score {o.health.score} / 100</p></div>
        </div>
      </PageHeader>
      <div className="space-y-6 px-5 py-6 md:px-10">
        {iss.simulated && <SimBanner compact />}
        <p className="max-w-3xl text-[14px] text-sub">{iss.description}</p>
        <Card title="Key lifecycle" action={<span className="text-[12.5px] text-muted">{fmtDate(history[0]?.observed_at)} → {fmtDate(end)} · {history.length} snapshots</span>}>
          {history[0] && <LifecycleChart lines={lines} events={events} start={history[0].observed_at} end={end} />}
          <div className="mt-3 flex flex-wrap gap-4 text-[12px] text-muted">
            <span className="flex items-center gap-1.5"><span className="h-2.5 w-5 rounded bg-teal-500" />published now</span>
            <span className="flex items-center gap-1.5"><span className="h-2.5 w-5 rounded bg-slate-400/60" />retired</span>
            <span className="flex items-center gap-1.5"><span className="h-2.5 w-5 rounded bg-orange-500" />weak key</span>
            <span className="flex items-center gap-1.5"><span className="size-2.5 rounded-full bg-red-600" />risk event</span>
          </div>
        </Card>
        <div className="grid gap-6 xl:grid-cols-[1.4fr_1fr]">
          <Card title={"Current keys (" + current.length + ")"} padded={false} testId="current-keys">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] text-left text-[13px]">
                <thead className="text-[11.5px] uppercase tracking-wide text-muted"><tr className="border-b border-line"><th scope="col" className="px-5 py-2.5 font-medium">kid</th><th scope="col" className="px-3 py-2.5 font-medium">Type</th><th scope="col" className="px-3 py-2.5 font-medium">Thumbprint</th><th scope="col" className="px-3 py-2.5 font-medium">First seen</th><th scope="col" className="px-5 py-2.5 font-medium">Age</th></tr></thead>
                <tbody>
                  {current.map((l) => (
                    <tr key={l.thumbprint + l.kid} className="border-b border-line last:border-0">
                      <td className="mono px-5 py-3 text-[12.5px] font-medium">{l.kid ?? "—"}</td>
                      <td className="px-3 py-3 text-sub">{l.label}</td>
                      <td className="mono px-3 py-3 text-[11.5px] text-muted" title={l.thumbprint}>{shortHash(l.thumbprint, 14)}</td>
                      <td className="px-3 py-3 text-sub">{fmtDate(l.first)}</td>
                      <td className="tabular px-5 py-3 text-sub">{daysBetween(l.first, end)} d</td>
                    </tr>
                  ))}
                  {!current.length && <tr><td colSpan={5} className="px-5 py-5 text-muted">No keys in the latest successful snapshot.</td></tr>}
                </tbody>
              </table>
            </div>
          </Card>
          <Card title="Tamper-evident history" testId="chain-card">
            <div className={"flex items-center gap-3 rounded-xl px-4 py-3 " + (chain.valid ? "bg-emerald-50 text-emerald-800" : "bg-red-50 text-red-800")}>
              <span className={"grid size-8 shrink-0 place-items-center rounded-full text-[15px] font-bold text-white " + (chain.valid ? "bg-emerald-500" : "bg-red-500")} aria-hidden="true">{chain.valid ? "✓" : "✕"}</span>
              <div><p data-testid="chain-status" className="text-[14.5px] font-semibold">{chain.valid ? "Chain verified" : "Chain broken"}</p><p className="text-[12.5px] opacity-80">{chain.length} Ed25519 signatures and hash links checked{chain.anchored ? ", anchored at seq 0" : ""}.</p></div>
            </div>
            <dl className="mt-4 space-y-2 text-[12.5px]">
              <div className="flex justify-between gap-3"><dt className="text-muted">Head sha256</dt><dd className="mono truncate text-sub" title={chain.head_sha256 ?? ""}>{shortHash(chain.head_sha256, 20)}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-muted">Signer</dt><dd className="mono text-sub">{o.latest?.signer.key_id}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-muted">Archive</dt><dd>{iss.public ? <Link className="text-link hover:underline" href={"/archive/" + slug}>public page →</Link> : "private"}</dd></div>
            </dl>
            <div className="mt-4 flex flex-wrap gap-2">
              <a href={"/api/v1/issuers/" + slug + "/chain"} className="rounded-[10px] border border-line px-3 py-1.5 text-[13px] font-medium hover:bg-paper">Download chain JSON</a>
              <Link href={"/diff/" + slug} className="rounded-[10px] border border-line px-3 py-1.5 text-[13px] font-medium hover:bg-paper">Open diff viewer</Link>
            </div>
          </Card>
        </div>
        <Card title={"Timeline (" + shown.length + ")"} padded={false} testId="timeline" action={
          <nav aria-label="Severity filter" className="flex gap-1 rounded-lg bg-paper p-0.5">
            {FILTERS.map((x) => <Link key={x.id} href={"/issuers/" + slug + "?filter=" + x.id} aria-current={filter === x.id ? "true" : undefined} className={"rounded-md px-2.5 py-1 text-[12.5px] " + (filter === x.id ? "bg-surface font-medium text-ink shadow-sm" : "text-muted hover:text-ink")}>{x.label}</Link>)}
          </nav>
        }>
          <EventList events={shown} slug={slug} />
        </Card>
      </div>
    </AppShell>
  );
}

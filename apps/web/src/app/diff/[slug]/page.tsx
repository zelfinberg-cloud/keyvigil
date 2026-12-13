import Link from "next/link";
import { notFound } from "next/navigation";
import type { Metadata } from "next";
import { diffStates, type JsonValue, type SnapshotBundle } from "@keyvigil/core";
import { AppShell } from "@/components/app-shell";
import { EventList } from "@/components/event-list";
import { SideDiff } from "@/components/side-diff";
import { Card, PageHeader, SimBanner } from "@/components/ui";
import { getRepository } from "@/server/context";
import { EVENT_LABEL, fmtDate, fmtDateTime } from "@/lib/format";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Diff viewer" };

/** Pretty JSON with long key material shortened so structural changes stay readable. */
function pretty(v: JsonValue | null): string {
  const shorten = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(shorten);
    if (x && typeof x === "object") return Object.fromEntries(Object.keys(x).sort().map((k) => [k, (k === "n" || k === "x" || k === "y" || k === "x5c") && typeof (x as Record<string, unknown>)[k] === "string" && ((x as Record<string, string>)[k]!.length > 28) ? (x as Record<string, string>)[k]!.slice(0, 22) + "…" + (x as Record<string, string>)[k]!.slice(-4) : shorten((x as Record<string, unknown>)[k])]));
    return x;
  };
  return v === null ? "(fetch failed: no document)" : JSON.stringify(shorten(v), null, 2);
}

export default async function DiffPage({ params, searchParams }: { params: Promise<{ slug: string }>; searchParams: Promise<{ from?: string; to?: string }> }) {
  const { slug } = await params;
  const sp = await searchParams;
  const repo = getRepository();
  const iss = repo.getIssuer(slug);
  if (!iss) notFound();
  const snaps = repo.listSnapshots(slug);
  if (!snaps.length) notFound();
  const events = repo.listEvents({ slug, limit: 2000 });
  const notable = events.filter((e) => e.type !== "baseline" && e.seq > 0);
  const lastSeq = snaps[snaps.length - 1]!.seq;
  const clamp = (n: number) => Math.max(0, Math.min(lastSeq, Number.isFinite(n) ? Math.trunc(n) : 0));
  const to = clamp(sp.to !== undefined ? Number(sp.to) : notable[0]?.seq ?? lastSeq);
  const from = clamp(sp.from !== undefined ? Number(sp.from) : to - 1);
  const a = repo.getSnapshotBySeq(slug, from) as SnapshotBundle;
  const b = repo.getSnapshotBySeq(slug, to) as SnapshotBundle;
  const changes = diffStates(iss.issuer_url, { at: a.observed_at, state: a.state }, { at: b.observed_at, state: b.state });
  const options = [...new Map(notable.map((e) => [e.seq, e])).values()];
  const issuers = repo.listIssuers();
  return (
    <AppShell active={"/diff/" + slug}>
      <PageHeader eyebrow="Diff viewer" title={iss.name} sub={<span>Snapshot <span className="mono">#{from}</span> ({fmtDate(a.observed_at)}) → <span className="mono">#{to}</span> ({fmtDate(b.observed_at)})</span>}>
        <nav aria-label="Issuer" className="flex flex-wrap gap-1">
          {issuers.map((i) => <Link key={i.slug} href={"/diff/" + i.slug} aria-current={i.slug === slug ? "page" : undefined} className={"rounded-lg px-2.5 py-1 text-[12.5px] " + (i.slug === slug ? "bg-ink text-white" : "bg-paper text-sub hover:text-ink")}>{i.name.split(" ")[0]}</Link>)}
        </nav>
      </PageHeader>
      <div className="space-y-6 px-5 py-6 md:px-10">
        {iss.simulated && <SimBanner compact />}
        <Card title="Compare snapshots">
          <form method="get" className="flex flex-wrap items-end gap-3" data-testid="diff-form">
            <label className="text-[13px] font-medium text-sub">From seq
              <input name="from" type="number" min={0} max={lastSeq} defaultValue={from} className="tabular mt-1 block w-28 rounded-[10px] border border-line px-3 py-2 text-[14px] text-ink" />
            </label>
            <label className="min-w-[260px] flex-1 text-[13px] font-medium text-sub">To (snapshots with events)
              <select name="to" defaultValue={String(to)} className="mt-1 block w-full rounded-[10px] border border-line bg-surface px-3 py-2 text-[14px] text-ink">
                {!options.some((o) => o.seq === to) && <option value={to}>#{to} · {fmtDate(b.observed_at)}</option>}
                {options.map((e) => <option key={e.seq} value={e.seq}>#{e.seq} · {fmtDate(e.at)} · {EVENT_LABEL[e.type]}: {e.title.slice(0, 60)}</option>)}
              </select>
            </label>
            <button type="submit" className="rounded-[10px] bg-ink px-4 py-2 text-[14px] font-medium text-white hover:bg-ink/90">Compare</button>
            <p className="w-full text-[12px] text-muted">Tip: set From to the previous snapshot to see exactly what one poll revealed. Observed {fmtDateTime(a.observed_at)} and {fmtDateTime(b.observed_at)}.</p>
          </form>
        </Card>
        <Card title={"Detected changes (" + changes.length + ")"} padded={false} testId="diff-events">
          <EventList events={changes.map((e) => ({ ...e, seq: to }))} slug={slug} linkDiff={false} />
        </Card>
        <Card title="JWKS" padded={false}>
          <SideDiff testId="jwks-diff" label="jwks_uri document (key material shortened)" before={pretty(a.raw.jwks)} after={pretty(b.raw.jwks)} />
        </Card>
        <Card title="Discovery document" padded={false}>
          <SideDiff testId="discovery-diff" label="/.well-known/openid-configuration" before={pretty(a.raw.discovery)} after={pretty(b.raw.discovery)} />
        </Card>
      </div>
    </AppShell>
  );
}

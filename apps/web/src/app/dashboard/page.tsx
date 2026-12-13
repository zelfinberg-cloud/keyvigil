import Link from "next/link";
import type { Metadata } from "next";
import { AppShell } from "@/components/app-shell";
import { EventList } from "@/components/event-list";
import { Card, Grade, Kpi, PageHeader, SimBanner, StatusPill } from "@/components/ui";
import { getRepository } from "@/server/context";
import { fleetOverview } from "@/server/services/overview";
import { fmtDate } from "@/lib/format";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Issuers" };

export default function Dashboard() {
  const repo = getRepository();
  const fleet = fleetOverview(repo).sort((a, b) => a.health.score - b.health.score || a.issuer.name.localeCompare(b.issuer.name));
  const anySim = fleet.some((o) => o.issuer.simulated);
  const critical = fleet.filter((o) => o.health.status === "critical").length;
  const keys = fleet.reduce((n, o) => n + o.keyCount, 0);
  const snaps = fleet.reduce((n, o) => n + o.snapshots, 0);
  const names = Object.fromEntries(fleet.map((o) => [o.issuer.slug, o.issuer.name]));
  const recent = repo.listEvents({ limit: 400 }).filter((e) => e.severity !== "info").sort((a, b) => b.at.localeCompare(a.at)).slice(0, 6);
  return (
    <AppShell active="/dashboard">
      <PageHeader eyebrow="Trust state" title="Monitored issuers" sub="Health over the trailing 30 days of observations for each identity provider." />
      <div className="space-y-6 px-5 py-6 md:px-10">
        {anySim && <SimBanner />}
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Kpi testId="kpi-issuers" label="Issuers monitored" value={fleet.length} hint={anySim ? "simulated fixtures" : "live"} />
          <Kpi testId="kpi-critical" label="Critical right now" value={critical} tone={critical ? "bad" : "good"} hint="health status" />
          <Kpi label="Signing keys tracked" value={keys} hint="by RFC 7638 thumbprint" />
          <Kpi label="Signed snapshots" value={snaps.toLocaleString("en-US")} hint="hash-chained per issuer" />
        </div>
        <Card title="Issuers" padded={false} testId="issuer-table">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-[13.5px]">
              <thead className="text-[12px] uppercase tracking-wide text-muted">
                <tr className="border-b border-line">
                  <th scope="col" className="px-5 py-3 font-medium">Issuer</th>
                  <th scope="col" className="px-3 py-3 font-medium">Health</th>
                  <th scope="col" className="px-3 py-3 font-medium">Keys</th>
                  <th scope="col" className="px-3 py-3 font-medium">Last rotation</th>
                  <th scope="col" className="px-3 py-3 font-medium">Latest risk</th>
                  <th scope="col" className="px-5 py-3 font-medium">Snapshots</th>
                </tr>
              </thead>
              <tbody>
                {fleet.map((o) => (
                  <tr key={o.issuer.slug} data-testid="issuer-row" data-slug={o.issuer.slug} data-grade={o.health.grade} className="border-b border-line last:border-0 hover:bg-paper/60">
                    <td className="px-5 py-3.5">
                      <Link href={"/issuers/" + o.issuer.slug} className="font-semibold text-ink hover:text-link">{o.issuer.name}</Link>
                      <p className="mono mt-0.5 max-w-[300px] truncate text-[11.5px] text-muted">{o.issuer.issuer_url}</p>
                    </td>
                    <td className="px-3 py-3.5"><div className="flex items-center gap-2.5"><Grade grade={o.health.grade} /><div><StatusPill status={o.health.status} /><p className="tabular mt-0.5 text-[11.5px] text-muted">score {o.health.score}</p></div></div></td>
                    <td className="tabular px-3 py-3.5">{o.keyCount}</td>
                    <td className="px-3 py-3.5 text-sub">{o.lastRotation ? fmtDate(o.lastRotation.at) : "—"}</td>
                    <td className="max-w-[280px] px-3 py-3.5 text-sub"><p className="truncate">{o.lastRisk ? o.lastRisk.title : "None"}</p>{o.lastRisk && <p className="text-[11.5px] text-muted">{fmtDate(o.lastRisk.at)}</p>}</td>
                    <td className="tabular px-5 py-3.5 text-sub">{o.snapshots}<p className="text-[11.5px] text-muted">last {fmtDate(o.observedAt)}</p></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="Recent risk events" padded={false} action={<Link href="/alerts" className="text-[13px] text-link hover:underline">Alert rules →</Link>}>
          <EventList events={recent} issuerName={names} showIssuer />
        </Card>
      </div>
    </AppShell>
  );
}

import type { Metadata } from "next";
import { simulateRevocationReports } from "@keyvigil/core";
import { AppShell } from "@/components/app-shell";
import { RevocationLagChart } from "@/components/revocation-chart";
import { Card, Kpi, PageHeader, SimBanner } from "@/components/ui";

export const metadata: Metadata = { title: "Revocation Reality" };

const h = (x: number | null) => (x === null ? "n/a" : x.toFixed(2).replace(/\.?0+$/, "") + " h");

export default async function RevocationPage() {
  const data = await simulateRevocationReports();
  const reports = data.map((d) => d.report);
  const slowest = [...reports].sort((a, b) => (b.observed_lag.median_hours ?? 0) - (a.observed_lag.median_hours ?? 0))[0]!;
  const lateRefreshes = reports.reduce((n, r) => n + r.overdue_refreshes.length, 0);
  const staleObs = reports.reduce((n, r) => n + r.stale_observations, 0);
  const allValid = data.every((d) => d.chain.valid);
  return (
    <AppShell active="/revocation">
      <PageHeader eyebrow="Revocation Reality" title="How fast does revocation really propagate?" sub="Publication lag, stale CRLs, late refreshes and OCSP freshness, kept in the same signed, hash-chained history as key lifecycle snapshots." />
      <div className="space-y-6 px-5 py-6 md:px-10">
        <SimBanner />
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Kpi label="Simulated CAs" value={reports.length} hint="Fictional, on *-sim.example" testId="kpi-cas" />
          <Kpi label="Slowest median lag" value={h(slowest.observed_lag.median_hours)} hint={slowest.ca} tone="bad" testId="kpi-slowest" />
          <Kpi label="Late CRL refreshes" value={lateRefreshes} hint={staleObs + " stale observation(s)"} tone={lateRefreshes ? "bad" : "good"} testId="kpi-late" />
          <Kpi label="Signed chains" value={allValid ? "All verify" : "BROKEN"} hint="Recomputed from raw DER" tone={allValid ? "good" : "bad"} testId="kpi-chains" />
        </div>
        <Card title="Publication lag per CA (simulated)">
          <RevocationLagChart reports={reports} />
        </Card>
        <Card title="Per-CA metrics" padded={false}>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-[13px]" data-testid="revocation-table">
              <thead className="border-b border-line text-[11px] uppercase tracking-wide text-muted"><tr>{["CA", "Chain", "Serials", "Median", "p95", "Max", "Stale obs.", "Late refreshes", "OCSP"].map((c) => <th key={c} className="px-4 py-3 font-semibold">{c}</th>)}</tr></thead>
              <tbody className="divide-y divide-line">
                {data.map(({ report: r, chain }) => (
                  <tr key={r.ca} data-testid={"row-" + r.ca.split(" ")[0]!.toLowerCase()}>
                    <td className="px-4 py-3 font-medium text-ink">{r.ca}<span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">SIMULATED</span></td>
                    <td className="px-4 py-3">{chain.valid ? <span className="font-medium text-emerald-700">valid · {chain.length}</span> : <span className="font-medium text-red-700">broken</span>}</td>
                    <td className="mono px-4 py-3">{r.observed_lag.count}</td>
                    <td className="mono px-4 py-3">{h(r.observed_lag.median_hours)}</td>
                    <td className="mono px-4 py-3">{h(r.observed_lag.p95_hours)}</td>
                    <td className="mono px-4 py-3">{h(r.observed_lag.max_hours)}</td>
                    <td className="mono px-4 py-3">{r.stale_observations ? r.stale_observations + " (" + r.max_stale_hours + " h)" : "0"}</td>
                    <td className="mono px-4 py-3">{r.overdue_refreshes.length ? r.overdue_refreshes.map((o) => "+" + o.overdue_hours + " h").join(", ") : "0"}</td>
                    <td className="px-4 py-3">{r.ocsp ? <span className={r.ocsp.fresh ? "font-medium text-emerald-700" : "font-medium text-red-700"}>{r.ocsp.cert_status} · {r.ocsp.fresh ? "fresh" : "stale"} ({h(r.ocsp.age_hours)} of {h(r.ocsp.validity_hours)})</span> : "n/a"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="Revoked serials: observed vs. stated lag" padded={false}>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]" data-testid="serial-table">
              <thead className="border-b border-line text-[11px] uppercase tracking-wide text-muted"><tr>{["CA", "Serial", "Revoked (UTC)", "First seen (UTC)", "Observed lag", "Stated lag", ""].map((c) => <th key={c} className="px-4 py-3 font-semibold">{c}</th>)}</tr></thead>
              <tbody className="divide-y divide-line">
                {reports.flatMap((r) => r.serials.map((s) => (
                  <tr key={r.ca + s.serial}>
                    <td className="px-4 py-2.5">{r.ca.split(" ")[0]}</td>
                    <td className="mono px-4 py-2.5">{s.serial}</td>
                    <td className="mono px-4 py-2.5">{s.revocation_date.slice(0, 16).replace("T", " ")}</td>
                    <td className="mono px-4 py-2.5">{s.first_seen_at.slice(0, 16).replace("T", " ")}</td>
                    <td className="mono px-4 py-2.5">{s.baseline ? "n/a" : h(s.observed_lag_hours)}</td>
                    <td className="mono px-4 py-2.5">{s.baseline ? "n/a" : h(s.stated_lag_hours)}</td>
                    <td className="px-4 py-2.5 text-[12px] text-muted">{s.baseline ? "baseline: already listed when observation began" : ""}</td>
                  </tr>
                )))}
              </tbody>
            </table>
          </div>
        </Card>
        <p className="text-[12px] leading-relaxed text-muted">All CAs, CRLs and OCSP responses on this page are fictional fixtures generated with openssl, signed by a public demo key. Observed lag is an upper bound: a CRL may have appeared between two of our polls. Live CRL fetching is off unless <span className="mono">KEYVIGIL_LIVE_POLLING=true</span> (CLI: <span className="mono">keyvigil revocation snapshot</span>).</p>
      </div>
    </AppShell>
  );
}

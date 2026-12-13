import type { CaRevocationReport } from "@keyvigil/core";

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const tone = (h: number) => (h > 24 ? "#ea580c" : h > 12 ? "#d97706" : "#14b8a6");

/** Per-CA publication lag: one dot per revoked serial (observed lag), a median-to-p95 band and the median tick. Server-rendered SVG. */
export function RevocationLagChart({ reports }: { reports: CaRevocationReport[] }) {
  const W = 1000, left = 190, right = 24, top = 34, row = 78;
  const H = top + reports.length * row + 40;
  const maxLag = Math.max(24, ...reports.flatMap((r) => r.serials.filter((s) => !s.baseline).map((s) => s.observed_lag_hours)));
  const step = maxLag > 72 ? 24 : maxLag > 36 ? 12 : 6;
  const axisMax = Math.ceil(maxLag / step) * step;
  const x = (h: number) => left + (h / axisMax) * (W - left - right);
  const parts: string[] = [];
  for (let h = 0; h <= axisMax; h += step) parts.push('<line x1="' + x(h) + '" x2="' + x(h) + '" y1="' + (top - 10) + '" y2="' + (H - 34) + '" stroke="#e2e8f0"/><text x="' + x(h) + '" y="' + (top - 16) + '" font-size="11" text-anchor="middle" fill="#64748b">' + h + "h</text>");
  reports.forEach((r, i) => {
    const y = top + i * row;
    const mid = y + row / 2 - 4;
    parts.push('<text x="0" y="' + (mid - 2) + '" font-size="13" font-weight="600" fill="#0f172a">' + esc(r.ca.replace(/ CA$/, "")) + '</text><text x="0" y="' + (mid + 15) + '" font-size="11" fill="#64748b">SIMULATED · n=' + r.observed_lag.count + "</text>");
    parts.push('<line x1="' + left + '" x2="' + (W - right) + '" y1="' + mid + '" y2="' + mid + '" stroke="#f1f5f9" stroke-width="22" stroke-linecap="round"/>');
    if (r.observed_lag.median_hours !== null && r.observed_lag.p95_hours !== null) {
      parts.push('<rect x="' + x(r.observed_lag.median_hours) + '" y="' + (mid - 11) + '" width="' + Math.max(2, x(r.observed_lag.p95_hours) - x(r.observed_lag.median_hours)) + '" height="22" rx="6" fill="#0f172a" opacity="0.08"><title>' + esc("median " + r.observed_lag.median_hours + "h → p95 " + r.observed_lag.p95_hours + "h") + "</title></rect>");
      parts.push('<line x1="' + x(r.observed_lag.median_hours) + '" x2="' + x(r.observed_lag.median_hours) + '" y1="' + (mid - 16) + '" y2="' + (mid + 16) + '" stroke="#0f172a" stroke-width="2"/><text x="' + x(r.observed_lag.median_hours) + '" y="' + (mid + 31) + '" font-size="10.5" text-anchor="middle" fill="#334155">median ' + r.observed_lag.median_hours + "h</text>");
    }
    for (const s of r.serials.filter((q) => !q.baseline)) parts.push('<circle cx="' + x(s.observed_lag_hours) + '" cy="' + mid + '" r="6.5" fill="' + tone(s.observed_lag_hours) + '" stroke="#fff" stroke-width="1.5"><title>' + esc("serial " + s.serial + " · observed lag " + s.observed_lag_hours + "h · stated lag " + s.stated_lag_hours + "h") + "</title></circle>");
    for (const o of r.overdue_refreshes) parts.push('<text x="' + (W - right) + '" y="' + (mid - 20) + '" font-size="11" text-anchor="end" fill="#b45309">' + esc("late refresh +" + o.overdue_hours + "h") + "</text>");
  });
  parts.push('<text x="' + left + '" y="' + (H - 10) + '" font-size="11" fill="#64748b">Hours from stated revocation date to first appearance in our observed CRL snapshots. Dots: serials · band: median to p95 · baseline serials excluded.</text>');
  const svg = '<svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Publication lag per simulated CA" xmlns="http://www.w3.org/2000/svg" font-family="Inter Variable, sans-serif">' + parts.join("") + "</svg>";
  return <div className="overflow-x-auto"><div className="kv-chart min-w-[680px]" data-testid="revocation-chart" dangerouslySetInnerHTML={{ __html: svg }} /></div>;
}

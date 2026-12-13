import type { TrustEvent } from "@keyvigil/core";
import type { KeyLifeline } from "@/server/services/overview";

const SEV_COLOR: Record<string, string> = { critical: "#dc2626", high: "#ea580c", medium: "#d97706", low: "#0284c7", info: "#94a3b8" };
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Key presence bars over time with event markers. Rendered on the server as an accessible SVG. */
export function LifecycleChart({ lines, events, start, end }: { lines: KeyLifeline[]; events: TrustEvent[]; start: string; end: string }) {
  const W = 1000, left = 150, right = 16, top = 30, row = 30;
  const H = top + lines.length * row + 34;
  const t0 = Date.parse(start), t1 = Math.max(Date.parse(end), t0 + 86_400_000);
  const x = (iso: string) => left + ((Date.parse(iso) - t0) / (t1 - t0)) * (W - left - right);
  const months: string[] = [];
  const d = new Date(t0);
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + 1);
  while (d.getTime() <= t1) {
    months.push(d.toISOString());
    d.setUTCMonth(d.getUTCMonth() + 1);
  }
  const markers = events.filter((e) => e.severity !== "info" || e.type === "key_rotated");
  const parts: string[] = [];
  for (const m of months) parts.push('<line x1="' + x(m) + '" x2="' + x(m) + '" y1="' + (top - 8) + '" y2="' + (H - 26) + '" stroke="#e2e8f0"/><text x="' + (x(m) + 4) + '" y="' + (top - 12) + '" font-size="11" fill="#64748b">' + new Date(m).toLocaleDateString("en-US", { month: "short", timeZone: "UTC" }) + "</text>");
  lines.forEach((l, i) => {
    const y = top + i * row;
    const weak = l.facts.kty === "RSA" && (l.facts.bits ?? 9999) < 2048;
    const color = weak ? "#f97316" : l.present ? "#14b8a6" : "#94a3b8";
    parts.push('<text x="0" y="' + (y + 17) + '" font-size="12" font-family="JetBrains Mono Variable, monospace" fill="#0f172a">' + esc((l.kid ?? l.thumbprint.slice(0, 10)).slice(0, 18)) + "</text>");
    const x1 = x(l.first), x2 = Math.max(x(l.last), x1 + 4);
    parts.push('<rect x="' + x1 + '" y="' + (y + 6) + '" width="' + (x2 - x1) + '" height="16" rx="5" fill="' + color + '" opacity="' + (l.present ? 0.95 : 0.55) + '"><title>' + esc((l.kid ?? "no kid") + " · " + l.label + " · " + l.first.slice(0, 10) + " → " + (l.present ? "present" : l.last.slice(0, 10))) + "</title></rect>");
  });
  for (const e of markers) {
    const cx = x(e.at);
    parts.push('<g><line x1="' + cx + '" x2="' + cx + '" y1="' + top + '" y2="' + (H - 22) + '" stroke="' + SEV_COLOR[e.severity] + '" stroke-dasharray="3 3" opacity="0.55"/><circle cx="' + cx + '" cy="' + (H - 16) + '" r="5" fill="' + SEV_COLOR[e.severity] + '"><title>' + esc(e.at.slice(0, 10) + " · " + e.severity + " · " + e.title) + "</title></circle></g>");
  }
  const svg = '<svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Key lifecycle: ' + lines.length + ' keys, ' + markers.length + ' notable events" xmlns="http://www.w3.org/2000/svg" font-family="Inter Variable, sans-serif">' + parts.join("") + "</svg>";
  return <div className="overflow-x-auto"><div className="kv-chart min-w-[640px]" data-testid="lifecycle-chart" dangerouslySetInnerHTML={{ __html: svg }} /></div>;
}

import type { Metadata } from "next";
import { crlPublicationLag, REVOCATION_ROADMAP } from "@keyvigil/core";
import { AppShell } from "@/components/app-shell";
import { Card, PageHeader } from "@/components/ui";

export const metadata: Metadata = { title: "Revocation Reality (preview)" };

export default function RevocationPage() {
  const example = crlPublicationLag({ this_update: "2026-12-01T00:00:00Z", next_update: "2026-12-08T00:00:00Z", observed_at: "2026-12-01T06:30:00Z" });
  return (
    <AppShell active="/revocation">
      <PageHeader eyebrow="Preview module" title="Revocation Reality" sub="How late do certificate authorities really publish CRLs and OCSP data? Planned for v0.2." />
      <div className="grid gap-6 px-5 py-6 md:px-10 xl:grid-cols-2">
        <Card title="What ships today">
          <p className="text-[14px] leading-relaxed text-sub">v0.1 includes the pure publication-lag calculation in <span className="mono">@keyvigil/core</span> (<span className="mono">crlPublicationLag</span>). Collection, dashboards and alerts are not built yet.</p>
          <pre className="mono mt-4 overflow-x-auto rounded-xl bg-midnight p-4 text-[12px] leading-relaxed text-teal-100">{"crlPublicationLag({\n  this_update: \"2026-12-01T00:00:00Z\",\n  next_update: \"2026-12-08T00:00:00Z\",\n  observed_at: \"2026-12-01T06:30:00Z\"\n})\n// → " + JSON.stringify(example)}</pre>
          <p className="mt-3 text-[12px] text-muted">Example input only, not a measurement.</p>
        </Card>
        <Card title="Roadmap">
          <ol className="space-y-3" data-testid="roadmap">
            {REVOCATION_ROADMAP.map((r) => (
              <li key={r.item} className="flex gap-3"><span className="mono h-fit rounded-md bg-paper px-1.5 py-0.5 text-[11px] font-semibold text-sub">{r.milestone}</span><span className="text-[14px] text-ink">{r.item}</span></li>
            ))}
          </ol>
        </Card>
      </div>
    </AppShell>
  );
}

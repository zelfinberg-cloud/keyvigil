import Link from "next/link";
import type { Metadata } from "next";
import { PublicShell } from "@/components/public-shell";
import { Grade, SimBanner } from "@/components/ui";
import { getRepository } from "@/server/context";
import { fleetOverview } from "@/server/services/overview";
import { fmtDate } from "@/lib/format";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Trust-state archive" };

export default function ArchiveIndex() {
  const fleet = fleetOverview(getRepository()).filter((o) => o.issuer.public);
  return (
    <PublicShell>
      <p className="mono text-[11px] uppercase tracking-[0.16em] text-muted">Public archive</p>
      <h1 className="mt-1.5 text-[30px] font-bold tracking-tight">Identity provider trust-state archive</h1>
      <p className="mt-2 max-w-2xl text-[15px] text-sub">A verifiable record of what each issuer published: discovery metadata, signing keys and every change between observations.</p>
      {fleet.some((o) => o.issuer.simulated) && <div className="mt-6"><SimBanner /></div>}
      <ul className="mt-6 grid gap-4 sm:grid-cols-2" data-testid="archive-list">
        {fleet.map((o) => (
          <li key={o.issuer.slug}>
            <Link href={"/archive/" + o.issuer.slug} className="flex items-start gap-4 rounded-2xl border border-line bg-surface p-5 shadow-[0_1px_2px_rgba(15,23,42,0.04)] transition hover:border-slate-300 hover:shadow-md">
              <Grade grade={o.health.grade} />
              <div className="min-w-0">
                <p className="text-[15px] font-semibold text-ink">{o.issuer.name}{o.issuer.simulated && <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 align-middle text-[10.5px] font-semibold uppercase tracking-wide text-amber-800">simulated</span>}</p>
                <p className="mono mt-0.5 truncate text-[11.5px] text-muted">{o.issuer.issuer_url}</p>
                <p className="mt-2 text-[12.5px] text-sub">{o.snapshots} snapshots · {o.keyCount} keys · last observed {fmtDate(o.observedAt)}</p>
              </div>
            </Link>
          </li>
        ))}
      </ul>
    </PublicShell>
  );
}

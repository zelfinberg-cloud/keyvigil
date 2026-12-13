import Link from "next/link";
import { notFound } from "next/navigation";
import type { Metadata } from "next";
import { describeKey } from "@keyvigil/core";
import { EventList } from "@/components/event-list";
import { PublicShell } from "@/components/public-shell";
import { Card, Grade, SimBanner, StatusPill } from "@/components/ui";
import { getRepository } from "@/server/context";
import { issuerOverview } from "@/server/services/overview";
import { verifyStoredChain } from "@/server/services/live";
import { fmtDate, fmtDateTime, shortHash } from "@/lib/format";

export const dynamic = "force-dynamic";

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const iss = getRepository().getIssuer((await params).slug);
  return { title: iss ? iss.name + " trust state" : "Archive" };
}

export default async function ArchiveIssuer({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const repo = getRepository();
  const iss = repo.getIssuer(slug);
  if (!iss || !iss.public) notFound();
  const o = issuerOverview(repo, iss);
  const chain = await verifyStoredChain(repo, slug);
  const events = repo.listEvents({ slug, limit: 2000 }).filter((e) => e.type !== "baseline");
  const recent = repo.listSnapshots(slug, { limit: 10, desc: true });
  const d = o.latest?.state?.discovery;
  return (
    <PublicShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="mono text-[11px] uppercase tracking-[0.16em] text-muted">Trust-state archive</p>
          <h1 className="mt-1.5 text-[30px] font-bold tracking-tight">{iss.name}</h1>
          <p className="mono mt-1 break-all text-[13px] text-sub">{iss.issuer_url}</p>
        </div>
        <div className="flex items-center gap-3"><Grade grade={o.health.grade} size="lg" /><StatusPill status={o.health.status} /></div>
      </div>
      {iss.simulated && <div className="mt-6"><SimBanner /></div>}
      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card title="Published signing keys" testId="archive-keys">
          <ul className="space-y-2.5">
            {(o.latest?.state?.keys ?? []).map((k) => (
              <li key={k.thumbprint + k.kid} className="flex items-baseline justify-between gap-3 text-[13px]"><span className="mono font-medium">{k.kid ?? "(no kid)"}</span><span className="text-sub">{describeKey(k)}</span></li>
            ))}
          </ul>
          <p className="mt-4 text-[12px] text-muted">As of {fmtDateTime(o.observedAt)}.</p>
        </Card>
        <Card title="Discovery">
          <dl className="space-y-2 text-[12.5px]">
            {[["issuer", d?.issuer], ["jwks_uri", d?.jwks_uri], ["token_endpoint", d?.token_endpoint], ["id_token algs", d?.id_token_signing_alg_values_supported.join(", ")]].map(([k, v]) => (
              <div key={k} className="grid grid-cols-[120px_1fr] gap-3"><dt className="text-muted">{k}</dt><dd className="mono break-all text-sub">{v || "—"}</dd></div>
            ))}
          </dl>
        </Card>
      </div>
      <Card className="mt-6" title="Integrity" testId="archive-integrity">
        <p className="text-[14px]"><strong data-testid="archive-chain" className={chain.valid ? "text-emerald-700" : "text-red-700"}>{chain.valid ? "✓ Hash chain verified" : "✕ Hash chain broken"}</strong> <span className="text-sub">· {chain.length} signed snapshots · head <span className="mono">{shortHash(chain.head_sha256, 16)}</span> · signer <span className="mono">{o.latest?.signer.key_id}</span></span></p>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-[12.5px]">
            <thead className="text-[11px] uppercase tracking-wide text-muted"><tr className="border-b border-line"><th scope="col" className="py-2 pr-3 font-medium">Seq</th><th scope="col" className="py-2 pr-3 font-medium">Observed</th><th scope="col" className="py-2 pr-3 font-medium">Keys</th><th scope="col" className="py-2 pr-3 font-medium">sha256</th><th scope="col" className="py-2 font-medium">Download</th></tr></thead>
            <tbody>
              {recent.map((s) => (
                <tr key={s.id} className="border-b border-line last:border-0">
                  <td className="tabular py-2 pr-3">#{s.seq}</td>
                  <td className="py-2 pr-3 text-sub">{fmtDate(s.observed_at)}</td>
                  <td className="tabular py-2 pr-3">{s.ok ? s.key_count : <span className="text-red-700">fetch failed</span>}</td>
                  <td className="mono py-2 pr-3 text-muted">{shortHash(s.sha256, 18)}</td>
                  <td className="py-2"><a className="text-link hover:underline" href={"/api/v1/snapshots/" + s.id}>{s.id}.json</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          <a data-testid="download-chain" href={"/api/v1/issuers/" + slug + "/chain"} className="rounded-[10px] bg-ink px-3.5 py-2 text-[13px] font-medium text-white hover:bg-ink/90">Download full chain</a>
          <Link href="/verify" className="rounded-[10px] border border-line px-3.5 py-2 text-[13px] font-medium hover:bg-paper">Verify a snapshot</Link>
        </div>
      </Card>
      <Card className="mt-6" title={"Change log (" + events.length + ")"} padded={false}>
        <EventList events={events} slug={slug} linkDiff={false} />
      </Card>
    </PublicShell>
  );
}

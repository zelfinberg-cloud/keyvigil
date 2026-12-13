import type { Metadata } from "next";
import { EVENT_TYPES } from "@keyvigil/core";
import { AppShell } from "@/components/app-shell";
import { AlertRules } from "@/components/alert-rules";
import { PageHeader, SimBanner } from "@/components/ui";
import { getRepository } from "@/server/context";
import { previewRule } from "@/server/services/alerts";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Alert rules" };

export default function AlertsPage() {
  const repo = getRepository();
  const previews = repo.listAlertRules().map((r) => previewRule(repo, r));
  const issuers = repo.listIssuers();
  return (
    <AppShell active="/alerts">
      <PageHeader eyebrow="Routing" title="Alert rules" sub="Match lifecycle events by issuer, type and severity, and emit signed webhook payloads." />
      <div className="space-y-6 px-5 py-6 md:px-10">
        {issuers.some((i) => i.simulated) && <SimBanner compact />}
        <AlertRules initial={JSON.parse(JSON.stringify(previews))} eventTypes={EVENT_TYPES.filter((t) => t !== "baseline")} issuers={issuers.map((i) => ({ url: i.issuer_url, name: i.name }))} />
      </div>
    </AppShell>
  );
}

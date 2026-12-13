import Link from "next/link";
import type { TrustEvent } from "@keyvigil/core";
import { EVENT_LABEL, fmtDateTime } from "@/lib/format";
import { SeverityBadge } from "./ui";

export function EventList({ events, slug, issuerName, showIssuer = false, linkDiff = true }: { events: (TrustEvent & { issuer_slug?: string })[]; slug?: string; issuerName?: Record<string, string>; showIssuer?: boolean; linkDiff?: boolean }) {
  if (!events.length) return <p className="px-5 py-6 text-[14px] text-muted">No events in this range.</p>;
  return (
    <ol className="divide-y divide-line" data-testid="event-list">
      {events.map((e, i) => {
        const s = slug ?? e.issuer_slug ?? "";
        return (
          <li key={s + e.seq + e.type + i} data-testid="event-item" data-type={e.type} data-severity={e.severity} className="flex gap-4 px-5 py-3.5">
            <div className="w-[92px] shrink-0 pt-0.5"><SeverityBadge severity={e.severity} /></div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <p className="text-[14px] font-semibold text-ink">{e.title}</p>
                <span className="mono rounded bg-paper px-1.5 py-0.5 text-[11px] text-sub">{EVENT_LABEL[e.type] ?? e.type}</span>
              </div>
              <p className="mt-0.5 text-[13px] leading-relaxed text-sub">{e.detail}</p>
              <p className="mt-1 text-[12px] text-muted">
                {fmtDateTime(e.at)} · snapshot #{e.seq}
                {showIssuer && issuerName && <> · <Link className="text-link hover:underline" href={"/issuers/" + s}>{issuerName[s] ?? s}</Link></>}
                {linkDiff && e.seq > 0 && <> · <Link className="text-link hover:underline" href={"/diff/" + s + "?from=" + (e.seq - 1) + "&to=" + e.seq}>view diff</Link></>}
              </p>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

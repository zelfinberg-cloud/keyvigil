"use client";

import { useState } from "react";

type Rule = { id: string; name: string; issuer: string; events: string[]; min_severity: string; webhook_url: string; enabled: boolean };
export type Preview = { rule: Rule; matches: number; sample: unknown; signatureHeader: string | null };

const SEVS = ["critical", "high", "medium", "low", "info"];

export function AlertRules({ initial, eventTypes, issuers }: { initial: Preview[]; eventTypes: string[]; issuers: { url: string; name: string }[] }) {
  const [rules, setRules] = useState(initial);
  const [open, setOpen] = useState<string | null>(initial[0]?.rule.id ?? null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [picked, setPicked] = useState<string[]>(["short_overlap", "kid_reuse"]);

  async function create(form: HTMLFormElement) {
    setBusy(true);
    setError(null);
    const fd = new FormData(form);
    const res = await fetch("/api/alert-rules", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: fd.get("name"), issuer: fd.get("issuer"), min_severity: fd.get("min_severity"), webhook_url: fd.get("webhook_url"), events: picked.length ? picked : ["*"] }) });
    const json = await res.json();
    setBusy(false);
    if (!res.ok) return setError(json?.error?.message ?? "Could not create the rule.");
    setRules((r) => [...r, json]);
    setOpen(json.rule.id);
    form.reset();
  }

  async function remove(id: string) {
    const res = await fetch("/api/alert-rules/" + encodeURIComponent(id), { method: "DELETE" });
    if (res.ok) setRules((r) => r.filter((x) => x.rule.id !== id));
  }

  const toggle = (t: string) => setPicked((p) => (p.includes(t) ? p.filter((x) => x !== t) : [...p, t]));

  return (
    <div className="grid gap-6 xl:grid-cols-[1.25fr_1fr]">
      <section className="space-y-4" aria-label="Rules">
        {rules.map((p) => (
          <article key={p.rule.id} data-testid="rule" data-rule={p.rule.id} className="rounded-2xl border border-line bg-surface shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
            <div className="flex flex-wrap items-start justify-between gap-3 px-5 py-4">
              <div className="min-w-0">
                <h3 className="text-[15px] font-semibold">{p.rule.name}</h3>
                <p className="mt-1 text-[12.5px] text-sub">{p.rule.issuer === "*" ? "All issuers" : p.rule.issuer} · severity ≥ <strong>{p.rule.min_severity}</strong> · {p.rule.events.includes("*") ? "any event" : p.rule.events.join(", ")}</p>
                <p className="mono mt-1 truncate text-[11.5px] text-muted">POST {p.rule.webhook_url}</p>
              </div>
              <div className="flex items-center gap-2">
                <span data-testid="rule-matches" className="tabular rounded-full bg-paper px-2.5 py-1 text-[12px] font-medium text-sub">{p.matches} historical match{p.matches === 1 ? "" : "es"}</span>
                <button type="button" onClick={() => setOpen(open === p.rule.id ? null : p.rule.id)} aria-expanded={open === p.rule.id} className="rounded-lg border border-line px-2.5 py-1 text-[12.5px] font-medium hover:bg-paper">{open === p.rule.id ? "Hide payload" : "Show payload"}</button>
                <button type="button" onClick={() => remove(p.rule.id)} aria-label={"Delete rule " + p.rule.name} className="rounded-lg px-2.5 py-1 text-[12.5px] font-medium text-red-700 hover:bg-red-50">Delete</button>
              </div>
            </div>
            {open === p.rule.id && (
              <div className="border-t border-line px-5 py-4" data-testid="payload">
                {p.sample ? (
                  <>
                    <p className="text-[12.5px] text-muted">Most recent payload this rule would have sent (simulated data; nothing is delivered in demo mode):</p>
                    <p className="mono mt-2 break-all rounded-lg bg-paper px-3 py-2 text-[11px] text-sub">KeyVigil-Signature: {p.signatureHeader}</p>
                    <pre className="mono mt-2 max-h-[340px] overflow-auto rounded-xl bg-midnight p-4 text-[11.5px] leading-relaxed text-teal-100">{JSON.stringify(p.sample, null, 2)}</pre>
                  </>
                ) : <p className="text-[13px] text-muted">No stored event matches this rule yet.</p>}
              </div>
            )}
          </article>
        ))}
        {!rules.length && <p className="rounded-2xl border border-dashed border-line px-5 py-8 text-center text-[14px] text-muted">No alert rules yet.</p>}
      </section>
      <section aria-labelledby="new-rule" className="h-fit rounded-2xl border border-line bg-surface p-5 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
        <h2 id="new-rule" className="text-[15px] font-semibold">New rule</h2>
        <form className="mt-4 space-y-4" onSubmit={(e) => { e.preventDefault(); void create(e.currentTarget); }}>
          <label className="block text-[13px] font-medium text-sub">Name<input required name="name" maxLength={80} placeholder="Page on rotation risk" className="mt-1 block w-full rounded-[10px] border border-line px-3 py-2 text-[14px] text-ink" /></label>
          <label className="block text-[13px] font-medium text-sub">Issuer
            <select name="issuer" className="mt-1 block w-full rounded-[10px] border border-line bg-surface px-3 py-2 text-[14px] text-ink">
              <option value="*">All issuers</option>
              {issuers.map((i) => <option key={i.url} value={i.url}>{i.name}</option>)}
            </select>
          </label>
          <label className="block text-[13px] font-medium text-sub">Minimum severity
            <select name="min_severity" defaultValue="high" className="mt-1 block w-full rounded-[10px] border border-line bg-surface px-3 py-2 text-[14px] text-ink">{SEVS.map((s) => <option key={s}>{s}</option>)}</select>
          </label>
          <fieldset>
            <legend className="text-[13px] font-medium text-sub">Event types <span className="font-normal text-muted">(none selected = all)</span></legend>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {eventTypes.map((t) => <button type="button" key={t} aria-pressed={picked.includes(t)} onClick={() => toggle(t)} className={"mono rounded-md px-2 py-1 text-[11px] ring-1 ring-inset " + (picked.includes(t) ? "bg-ink text-white ring-ink" : "bg-paper text-sub ring-line hover:text-ink")}>{t}</button>)}
            </div>
          </fieldset>
          <label className="block text-[13px] font-medium text-sub">Webhook URL (https)<input required name="webhook_url" type="url" placeholder="https://hooks.example.com/keyvigil" className="mono mt-1 block w-full rounded-[10px] border border-line px-3 py-2 text-[13px] text-ink" /></label>
          {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-[13px] text-red-700">{error}</p>}
          <button type="submit" disabled={busy} data-testid="create-rule" className="w-full rounded-[10px] bg-ink px-4 py-2 text-[14px] font-medium text-white hover:bg-ink/90 disabled:opacity-50">{busy ? "Saving…" : "Create rule"}</button>
          <p className="text-[12px] leading-relaxed text-muted">Payloads use schema <span className="mono">keyvigil.alert.v1</span>, signed with <span className="mono">KeyVigil-Signature: t=…,v1=HMAC-SHA256(secret, t + &quot;.&quot; + body)</span>. The demo never sends webhooks.</p>
        </form>
      </section>
    </div>
  );
}

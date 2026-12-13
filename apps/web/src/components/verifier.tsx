"use client";

import { useState } from "react";

type Check = { id: string; ok: boolean; detail: string };
type SnapResult = { valid: boolean; trusted: boolean | null; sha256: string | null; key_id: string | null; checks: Check[] };
type ChainResult = { valid: boolean; length: number; issuer: string | null; anchored: boolean; head_sha256: string | null; breaks: { seq: number; reason: string }[] };
type Result = { kind: "snapshot"; snapshot: SnapResult; signer_note: string | null } | { kind: "chain"; chain: ChainResult };

const LABEL: Record<string, string> = { schema: "Snapshot format", signature: "Ed25519 signature", signer: "Signer key id", state: "Trust state ↔ raw documents", trust: "Trusted signer" };

export function Verifier() {
  const [text, setText] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  async function verify(body = text) {
    setBusy(true);
    setError(null);
    try {
      JSON.parse(body);
    } catch {
      setBusy(false);
      setResult(null);
      setError("That is not valid JSON.");
      return;
    }
    const res = await fetch("/api/verify", { method: "POST", headers: { "content-type": "application/json" }, body });
    const json = await res.json();
    setBusy(false);
    if (!res.ok) {
      setResult(null);
      setError(json?.error?.message ?? "Verification failed.");
      return;
    }
    setResult(json);
  }

  async function load(kind: "snapshot" | "chain") {
    const res = await fetch("/api/demo/sample?issuer=contoso&kind=" + kind);
    const t = JSON.stringify(await res.json(), null, 2);
    setText(t);
    setNote(kind === "chain" ? "Loaded the last 8 signed, SIMULATED snapshots of Contoso Workforce." : "Loaded the latest signed, SIMULATED snapshot of Contoso Workforce.");
    await verify(t);
  }

  async function tamper() {
    try {
      const v = JSON.parse(text);
      const s = Array.isArray(v) ? v[Math.floor(v.length / 2)] : v;
      const k = s.raw.jwks.keys[0];
      k.kid = (k.kid ?? "key") + "-x";
      const t = JSON.stringify(v, null, 2);
      setText(t);
      setNote("Changed one kid in the raw JWKS" + (Array.isArray(v) ? " of snapshot #" + s.seq : "") + ". Nothing else changed.");
      await verify(t);
    } catch {
      setError("Load a snapshot first.");
    }
  }

  async function onFile(file: File | undefined) {
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) return setError("File is larger than 8 MB.");
    const t = await file.text();
    setText(t);
    setNote("Loaded " + file.name);
    await verify(t);
  }

  const valid = result ? (result.kind === "chain" ? result.chain.valid : result.snapshot.valid) : null;
  const overall = valid === null ? "NONE" : valid ? "VALID" : "INVALID";
  return (
    <div className="grid gap-6 xl:grid-cols-[1.15fr_1fr]">
      <section className="rounded-2xl border border-line bg-surface p-5">
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" data-testid="load-sample" onClick={() => load("snapshot")} className="rounded-[10px] bg-ink px-3.5 py-2 text-[13.5px] font-medium text-white hover:bg-ink/90">Load signed snapshot</button>
          <button type="button" data-testid="load-chain" onClick={() => load("chain")} className="rounded-[10px] border border-line px-3.5 py-2 text-[13.5px] font-medium hover:bg-paper">Load chain</button>
          <button type="button" data-testid="tamper" onClick={tamper} disabled={!text} className="rounded-[10px] border border-red-200 bg-red-50 px-3.5 py-2 text-[13.5px] font-medium text-red-700 hover:bg-red-100 disabled:opacity-40">Tamper with one kid</button>
          <label className="cursor-pointer rounded-[10px] border border-line px-3.5 py-2 text-[13.5px] font-medium focus-within:outline focus-within:outline-2 focus-within:outline-link hover:bg-paper">
            Upload JSON…
            <input type="file" accept="application/json,.json" className="sr-only" onChange={(e) => onFile(e.target.files?.[0])} />
          </label>
        </div>
        <label htmlFor="snapshot" className="mt-4 block text-[13px] font-medium text-sub">Snapshot JSON, or a JSON array of snapshots (chain)</label>
        <textarea id="snapshot" data-testid="snapshot-input" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} placeholder='{"schema":"keyvigil.snapshot.v1", …}' className="mono mt-1.5 h-[380px] w-full resize-y rounded-xl border border-line bg-paper/60 p-3 text-[12px] leading-relaxed text-ink outline-none focus:border-link" />
        <div className="mt-3 flex items-center justify-between gap-3">
          <p className="text-[12.5px] text-muted" aria-live="polite">{note}</p>
          <button type="button" data-testid="verify" onClick={() => verify()} disabled={!text || busy} className="rounded-[10px] bg-link px-4 py-2 text-[14px] font-semibold text-white hover:bg-blue-700 disabled:opacity-40">{busy ? "Verifying…" : "Verify"}</button>
        </div>
      </section>
      <section aria-live="polite" className="rounded-2xl border border-line bg-surface p-5" data-testid="verify-result" data-overall={overall}>
        {!result && !error && <p className="text-[14px] text-muted">Load the signed sample or paste a snapshot. Verification is stateless: nothing is stored.</p>}
        {error && <p role="alert" className="rounded-xl bg-red-50 px-4 py-3 text-[14px] text-red-700">{error}</p>}
        {result && (
          <>
            <div className={"flex items-center gap-3 rounded-xl px-4 py-3 " + (valid ? "bg-emerald-50 text-emerald-800" : "bg-red-50 text-red-800")}>
              <span className={"grid size-9 shrink-0 place-items-center rounded-full text-[18px] font-bold text-white " + (valid ? "bg-emerald-500" : "bg-red-500")} aria-hidden="true">{valid ? "✓" : "✕"}</span>
              <div><p className="text-[16px] font-semibold" data-testid="verify-status">{overall}</p><p className="text-[12.5px] opacity-80">{valid ? "Every byte matches what was signed." : "Modified after signing, out of order, or malformed."}</p></div>
            </div>
            {result.kind === "snapshot" ? (
              <>
                <ul className="mt-4 divide-y divide-line rounded-xl border border-line">
                  {result.snapshot.checks.map((c) => (
                    <li key={c.id} data-check={c.id} data-ok={c.ok ? "true" : "false"} className="flex items-start gap-3 px-4 py-3">
                      <span className={"mt-0.5 grid size-5 shrink-0 place-items-center rounded-full text-[11px] font-bold text-white " + (c.ok ? "bg-emerald-500" : "bg-red-500")} aria-hidden="true">{c.ok ? "✓" : "✕"}</span>
                      <div className="min-w-0"><p className="text-[13.5px] font-medium">{LABEL[c.id] ?? c.id}</p><p className="mono break-words text-[11.5px] text-muted">{c.detail}</p></div>
                    </li>
                  ))}
                </ul>
                {result.snapshot.sha256 && <p className="mono mt-3 break-all text-[11px] text-muted">sha256 {result.snapshot.sha256}<br />signer {result.snapshot.key_id}</p>}
                {result.signer_note && <p className="mt-2 rounded-lg bg-amber-50 px-3 py-2 text-[12px] text-amber-900">{result.signer_note}</p>}
              </>
            ) : (
              <div className="mt-4 space-y-2 text-[13px]">
                <p><span className="text-muted">Snapshots</span> <span className="tabular font-medium">{result.chain.length}</span>{result.chain.anchored ? " · anchored at seq 0" : " · partial chain"}</p>
                <p className="mono break-all text-[11.5px] text-muted">issuer {result.chain.issuer}<br />head {result.chain.head_sha256}</p>
                {result.chain.breaks.length > 0 && <ul className="mt-2 space-y-1.5" data-testid="chain-breaks">{result.chain.breaks.map((b, i) => <li key={i} className="rounded-lg bg-red-50 px-3 py-2 text-[12px] text-red-800">seq {b.seq}: {b.reason}</li>)}</ul>}
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}

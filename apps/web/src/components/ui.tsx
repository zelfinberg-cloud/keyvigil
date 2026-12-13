import Link from "next/link";
import type { Health, Severity } from "@keyvigil/core";

export function LogoMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <rect width="64" height="64" rx="15" fill="#18243D" />
      <path d="M32 11 15 17.5v12.2C15 41.4 22.3 50 32 53c9.7-3 17-11.6 17-23.3V17.5L32 11Z" fill="none" stroke="#2DD4BF" strokeWidth="4.5" strokeLinejoin="round" />
      <circle cx="32" cy="29" r="6" fill="#F8FAFC" />
      <path d="M32 34v9" stroke="#F8FAFC" strokeWidth="4.5" strokeLinecap="round" />
    </svg>
  );
}

export function Logo({ dark = true, size = 28 }: { dark?: boolean; size?: number }) {
  return (
    <Link href="/" className="flex items-center gap-2.5" aria-label="KeyVigil home">
      <LogoMark size={size} />
      <span className={"text-[15.5px] font-semibold tracking-tight " + (dark ? "text-white" : "text-ink")}>KeyVigil</span>
    </Link>
  );
}

export function Card({ title, action, children, className = "", padded = true, testId }: { title?: React.ReactNode; action?: React.ReactNode; children: React.ReactNode; className?: string; padded?: boolean; testId?: string }) {
  return (
    <section data-testid={testId} className={"min-w-0 rounded-2xl border border-line bg-surface shadow-[0_1px_2px_rgba(15,23,42,0.04)] " + className}>
      {title && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3.5">
          <h2 className="text-[14.5px] font-semibold text-ink">{title}</h2>
          {action}
        </div>
      )}
      <div className={padded ? "p-5" : ""}>{children}</div>
    </section>
  );
}

export function PageHeader({ eyebrow, title, children, sub }: { eyebrow: string; title: React.ReactNode; children?: React.ReactNode; sub?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line bg-surface px-5 py-6 md:px-10">
      <div className="min-w-0">
        <p className="mono text-[11px] uppercase tracking-[0.16em] text-muted">{eyebrow}</p>
        <h1 className="mt-1.5 break-words text-[26px] font-bold tracking-tight text-ink md:text-[28px]">{title}</h1>
        {sub && <div className="mt-1 text-[14px] text-sub">{sub}</div>}
      </div>
      {children}
    </div>
  );
}

export function SimBanner({ compact = false }: { compact?: boolean }) {
  return (
    <div role="note" data-testid="sim-banner" className={"flex items-start gap-2.5 rounded-xl border border-amber-300/70 bg-amber-50 text-amber-900 " + (compact ? "px-3 py-2 text-[12.5px]" : "px-4 py-3 text-[13.5px]")}>
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="mt-0.5 shrink-0" aria-hidden="true"><path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" /></svg>
      <p><strong className="font-semibold">Simulated fixtures.</strong> Issuers on <span className="mono text-[0.92em]">*-sim.example</span> are fictional identity providers with scripted key rotations, signed by a public demo key. Nothing here is a measurement of any real provider. Enable live polling or run the CLI to monitor real issuers.</p>
    </div>
  );
}

const SEV: Record<Severity, string> = { critical: "bg-red-50 text-red-700 ring-red-200", high: "bg-orange-50 text-orange-700 ring-orange-200", medium: "bg-amber-50 text-amber-800 ring-amber-200", low: "bg-sky-50 text-sky-700 ring-sky-200", info: "bg-slate-50 text-slate-600 ring-slate-200" };

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={"mono inline-flex items-center rounded-md px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wider ring-1 ring-inset " + SEV[severity]}>{severity}</span>;
}

const GRADE: Record<string, string> = { A: "bg-emerald-100 text-emerald-800", B: "bg-teal-100 text-teal-800", C: "bg-yellow-100 text-yellow-800", D: "bg-orange-100 text-orange-800", F: "bg-red-100 text-red-800" };

export function Grade({ grade, size = "sm" }: { grade: string; size?: "sm" | "lg" }) {
  const s = size === "lg" ? "size-14 rounded-2xl text-[28px]" : "size-8 rounded-lg text-[15px]";
  return <span aria-label={"Health grade " + grade} className={"inline-grid shrink-0 place-items-center font-bold " + s + " " + (GRADE[grade] ?? GRADE.C)}>{grade}</span>;
}

export function StatusPill({ status }: { status: Health["status"] }) {
  const m = { healthy: ["bg-emerald-50 text-emerald-700 ring-emerald-200", "bg-emerald-500", "Healthy"], warning: ["bg-amber-50 text-amber-800 ring-amber-200", "bg-amber-500", "Warning"], critical: ["bg-red-50 text-red-700 ring-red-200", "bg-red-500", "Critical"] }[status];
  return <span className={"inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[12px] font-medium ring-1 ring-inset " + m[0]}><span className={"size-1.5 rounded-full " + m[1]} />{m[2]}</span>;
}

export function Kpi({ label, value, hint, tone = "default", testId }: { label: string; value: React.ReactNode; hint?: React.ReactNode; tone?: "default" | "bad" | "good"; testId?: string }) {
  const color = tone === "bad" ? "text-red-600" : tone === "good" ? "text-emerald-600" : "text-ink";
  return (
    <div data-testid={testId} className="rounded-2xl border border-line bg-surface px-5 py-4 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
      <p className="text-[12.5px] font-medium text-muted">{label}</p>
      <p className={"tabular mt-1 text-[26px] font-bold tracking-tight " + color}>{value}</p>
      {hint && <p className="mt-0.5 text-[12.5px] text-muted">{hint}</p>}
    </div>
  );
}

export function Button({ href, children, variant = "primary", testId }: { href: string; children: React.ReactNode; variant?: "primary" | "ghost" | "dark"; testId?: string }) {
  const cls = variant === "primary" ? "bg-vigil text-midnight hover:bg-teal-300" : variant === "dark" ? "bg-ink text-white hover:bg-ink/90" : "border border-line bg-surface text-ink hover:bg-paper";
  return <Link href={href} data-testid={testId} className={"inline-flex items-center gap-2 rounded-[10px] px-4 py-2 text-[14px] font-semibold transition " + cls}>{children}</Link>;
}

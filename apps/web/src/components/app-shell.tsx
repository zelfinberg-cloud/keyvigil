import Link from "next/link";
import { Logo } from "./ui";

const NAV = [
  { href: "/dashboard", label: "Issuers", icon: "M3 12h4l3-8 4 16 3-8h4" },
  { href: "/diff/contoso", match: "/diff", label: "Diff viewer", icon: "M8 3v18M16 3v18M3 8h5M16 16h5" },
  { href: "/alerts", label: "Alert rules", icon: "M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0" },
  { href: "/archive", label: "Public archive", icon: "M21 8v13H3V8M1 3h22v5H1zM10 12h4" },
  { href: "/verify", label: "Verify", icon: "M12 3 4 6v6c0 5 3.4 8.4 8 9 4.6-.6 8-4 8-9V6l-8-3Zm-3 9 2 2 4-4" },
  { href: "/settings", label: "Settings & billing", icon: "M15 7a4 4 0 1 1-3.9 4.9L4 19v2h3v-2h2v-2h2l1.1-1.1A4 4 0 0 1 15 7Zm1 2h.01" },
  { href: "/revocation", label: "Revocation (preview)", icon: "M4 4h16v16H4zM4 9h16M9 4v16" }
];

function Icon({ d }: { d: string }) {
  return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>;
}

export function AppShell({ active, children }: { active: string; children: React.ReactNode }) {
  const isActive = (n: (typeof NAV)[number]) => active === n.href || ("match" in n && n.match ? active.startsWith(n.match) : false);
  return (
    <div className="min-h-screen bg-paper md:flex">
      <div className="hidden w-[240px] shrink-0 bg-midnight md:block">
        <aside className="sticky top-0 flex h-screen flex-col px-4 py-5 text-white">
          <div className="px-2"><Logo /></div>
          <nav aria-label="Primary" className="mt-8 space-y-1">
            {NAV.map((n) => (
              <Link key={n.href} href={n.href} aria-current={isActive(n) ? "page" : undefined} className={"flex items-center gap-3 rounded-[10px] px-3 py-2 text-[14px] transition " + (isActive(n) ? "bg-white/[0.09] font-medium text-white" : "text-white/60 hover:bg-white/[0.05] hover:text-white")}>
                <Icon d={n.icon} />
                {n.label}
              </Link>
            ))}
          </nav>
          <div className="mt-auto rounded-xl border border-white/[0.08] bg-panel p-3 text-[12px] leading-relaxed text-white/55">
            <p className="font-medium text-white/80">Self-hosted · SQLite</p>
            <p className="mt-1">Snapshots <span className="mono text-vigil">keyvigil.snapshot.v1</span></p>
            <a className="mt-1 inline-block text-vigil hover:underline" href="/.well-known/keyvigil-keys.json">signing keys ↗</a>
          </div>
        </aside>
      </div>
      <header className="sticky top-0 z-30 bg-midnight px-4 pb-2 pt-3 text-white md:hidden">
        <Logo size={26} />
        <nav aria-label="Primary" className="-mx-1 mt-2 flex gap-1 overflow-x-auto pb-1">
          {NAV.map((n) => (
            <Link key={n.href} href={n.href} aria-current={isActive(n) ? "page" : undefined} className={"whitespace-nowrap rounded-lg px-3 py-1.5 text-[13px] " + (isActive(n) ? "bg-white/10 text-white" : "text-white/65")}>{n.label}</Link>
          ))}
        </nav>
      </header>
      <main className="min-w-0 flex-1">{children}</main>
    </div>
  );
}

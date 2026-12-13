import Link from "next/link";
import { Logo } from "./ui";

export function PublicShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-paper">
      <header className="bg-midnight text-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <Logo />
          <nav aria-label="Archive" className="flex gap-1 text-[13.5px] text-white/70">
            <Link href="/archive" className="rounded-lg px-3 py-1.5 hover:text-white">Archive</Link>
            <Link href="/verify" className="rounded-lg px-3 py-1.5 hover:text-white">Verify</Link>
            <Link href="/dashboard" className="rounded-lg px-3 py-1.5 hover:text-white">Dashboard</Link>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-10">{children}</main>
      <footer className="mx-auto max-w-5xl px-6 pb-10 text-[12.5px] text-muted">Trust-state archive by KeyVigil. Snapshots contain public discovery documents and JWKS only. Every snapshot is Ed25519-signed and hash-chained; verify offline with <span className="mono">npx @keyvigil/cli verify</span>.</footer>
    </div>
  );
}

import Link from "next/link";

export default function NotFound() {
  return (
    <main className="grid min-h-screen place-items-center bg-paper px-6">
      <div className="text-center">
        <p className="mono text-[12px] uppercase tracking-[0.16em] text-muted">404</p>
        <h1 className="mt-2 text-[28px] font-bold">Not found</h1>
        <p className="mt-2 text-sub">That issuer, snapshot or page does not exist.</p>
        <Link href="/dashboard" className="mt-5 inline-block rounded-[10px] bg-ink px-4 py-2 text-[14px] font-medium text-white">Back to issuers</Link>
      </div>
    </main>
  );
}

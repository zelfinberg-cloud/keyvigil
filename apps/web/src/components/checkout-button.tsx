"use client";

import { useState } from "react";

export function CheckoutButton({ plan, label }: { plan: "starter" | "team" | "scale"; label: string }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function go() {
    setBusy(true);
    setMsg(null);
    const res = await fetch("/api/billing/checkout", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ plan }) });
    const json = await res.json();
    setBusy(false);
    if (res.ok && json.checkout_url) window.location.assign(json.checkout_url);
    else setMsg(json?.error?.message ?? "Checkout is unavailable.");
  }
  return (
    <div>
      <button type="button" data-testid={"checkout-" + plan} onClick={go} disabled={busy} className="w-full rounded-[10px] bg-ink px-4 py-2 text-[14px] font-medium text-white hover:bg-ink/90 disabled:opacity-50">{busy ? "Opening checkout…" : label}</button>
      {msg && <p role="status" data-testid={"checkout-msg-" + plan} className="mt-2 text-[12.5px] text-amber-800">{msg}</p>}
    </div>
  );
}

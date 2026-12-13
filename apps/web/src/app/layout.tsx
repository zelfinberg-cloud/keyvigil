import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "KeyVigil: know when your identity provider's signing keys change", template: "%s · KeyVigil" },
  description: "Open-source OAuth 2.0 / OpenID Connect trust-state observatory: archives discovery documents and JWKS, detects risky key rotations, kid reuse, weak or stale keys and issuer drift, with signed, hash-chained history.",
  icons: { icon: "/icon.svg" }
};

export const viewport: Viewport = { themeColor: "#0a1020", width: "device-width", initialScale: 1 };

/** Rendered per request so the proxy's CSP nonce reaches Next.js scripts. */
export default async function RootLayout({ children }: { children: React.ReactNode }) {
  await headers();
  return (
    <html lang="en">
      <body className="min-h-screen bg-paper font-sans text-ink">{children}</body>
    </html>
  );
}

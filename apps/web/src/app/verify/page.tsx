import type { Metadata } from "next";
import { AppShell } from "@/components/app-shell";
import { PageHeader } from "@/components/ui";
import { Verifier } from "@/components/verifier";

export const metadata: Metadata = { title: "Verify" };

export default function VerifyPage() {
  return (
    <AppShell active="/verify">
      <PageHeader eyebrow="Offline-verifiable" title="Verify a snapshot or chain" sub="Checks the Ed25519 signature over the RFC 8785 canonical form, the signer key id, the derived trust state, and hash links between snapshots." />
      <div className="px-5 py-6 md:px-10"><Verifier /></div>
    </AppShell>
  );
}

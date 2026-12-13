import { createPublicKey, verify, X509Certificate } from "node:crypto";
import { crlSignedParts, SIG_ALG_OIDS } from "./crl.js";
import { pemOrDerToBytes } from "./der.js";

/**
 * Node-only: verifies a CRL's signature with the issuing CA certificate (PEM or DER) using node:crypto.
 * Exposed as "@keyvigil/core/x509" so browser bundles never import node:crypto.
 */
export function verifyCrlSignature(crl: Uint8Array | string, issuerCert: Uint8Array | string): boolean {
  const { tbs, signatureAlgorithmOid, signature } = crlSignedParts(crl);
  const alg = SIG_ALG_OIDS[signatureAlgorithmOid];
  if (!alg) throw new Error("Unsupported CRL signature algorithm " + signatureAlgorithmOid + ".");
  const cert = new X509Certificate(Buffer.from(pemOrDerToBytes(issuerCert)));
  const key = createPublicKey(cert.publicKey.export({ type: "spki", format: "pem" }));
  return verify(alg.hash, tbs, key, signature);
}

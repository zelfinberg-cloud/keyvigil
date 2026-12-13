#!/usr/bin/env node
// Generates the SIMULATED revocation fixtures (fictional CAs) with openssl and writes:
//   packages/core/fixtures/revocation/<ca>/{ca.crt,*.crl,ocsp.der}  and  packages/core/src/revocation-fixtures.ts
// The outputs are committed; tests never run this script. Needs: openssl >= 3.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(root, "packages/core/fixtures/revocation");
const T = Date.UTC(2026, 11, 1, 0, 0, 0);
const H = 3_600_000;
const p2 = (n) => String(n).padStart(2, "0");
const gen = (ms) => { const d = new Date(ms); return d.getUTCFullYear() + p2(d.getUTCMonth() + 1) + p2(d.getUTCDate()) + p2(d.getUTCHours()) + p2(d.getUTCMinutes()) + p2(d.getUTCSeconds()) + "Z"; };
const idx = (ms) => gen(ms).slice(2);
const iso = (ms) => new Date(ms).toISOString();
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const ossl = (args, cwd) => execFileSync("openssl", args, { cwd, stdio: ["ignore", "pipe", "pipe"] });

const CAS = [
  { slug: "aurora", name: "Aurora Sim Issuing CA", key: ["ec", "prime256v1"], md: "sha256", validityH: 8, thisH: [0, 2, 4, 6],
    obs: [{ crl: 0, atH: 5 / 60 }, { crl: 1, atH: 2 + 5 / 60 }, { crl: 2, atH: 4 + 5 / 60 }, { crl: 3, atH: 6 + 5 / 60 }],
    entries: [["A1", -20, 0], ["A2", 0.5, 1], ["A3", 2.25, 2], ["A4", 4.5, 3]], ocsp: { serial: "2001", args: ["-nmin", "240"], observeAfterH: 1 } },
  { slug: "birch", name: "Birch Sim Trust CA", key: ["rsa", 2048], md: "sha256", validityH: 24, thisH: [0, 12, 24, 36],
    obs: [{ crl: 0, atH: 1 / 3 }, { crl: 1, atH: 12 + 1 / 3 }, { crl: 2, atH: 24 + 1 / 3 }, { crl: 3, atH: 36 + 1 / 3 }],
    entries: [["B1", -30, 0], ["B2", 1, 1], ["B3", 14, 2], ["B4", 20, 2], ["B5", 25, 3]], ocsp: { serial: "B1", args: ["-ndays", "4"], observeAfterH: 30 } },
  { slug: "cobalt", name: "Cobalt Sim Authority CA", key: ["ec", "secp384r1"], md: "sha384", validityH: 24, thisH: [0, 24, 48, 96],
    obs: [{ crl: 0, atH: 2 / 3 }, { crl: 1, atH: 24 + 2 / 3 }, { crl: 2, atH: 48 + 2 / 3 }, { crl: 2, atH: 80 }, { crl: 3, atH: 96 + 2 / 3 }],
    entries: [["C1", -40, 0], ["C2", 2, 1], ["C3", 30, 2], ["C4", 50, 3], ["C5", 60, 3]], ocsp: { serial: "3001", args: ["-ndays", "1"], observeAfterH: 49 } }
];

const tmp = mkdtempSync(join(tmpdir(), "kv-rev-"));
const ts = [];
try {
  for (const ca of CAS) {
    const w = join(tmp, ca.slug);
    const o = join(outDir, ca.slug);
    mkdirSync(w, { recursive: true });
    mkdirSync(o, { recursive: true });
    const genArgs = ca.key[0] === "rsa" ? ["-newkey", "rsa:2048"] : ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" + ca.key[1]];
    ossl(["req", "-x509", ...genArgs, "-nodes", "-subj", "/O=" + ca.name.split(" ")[0] + " Sim (FICTIONAL)/CN=" + ca.name, "-days", "3650", "-keyout", "ca.key", "-out", "ca.crt", "-" + ca.md], w);
    writeFileSync(join(w, "ca.cnf"), "[ca]\ndefault_ca=c\n[c]\ndatabase=index.txt\ncrlnumber=crlnumber\ndefault_md=" + ca.md + "\ndefault_crl_days=1\ncrl_extensions=crl_ext\n[crl_ext]\nauthorityKeyIdentifier=keyid:always\n");
    const snaps = [];
    let n = 0;
    const lastIdx = (ca.thisH.length);
    for (let i = 0; i < ca.thisH.length; i++) {
      const lines = ca.entries.filter(([, , from]) => from <= i).map(([s, rev]) => "R\t301201000000Z\t" + idx(T + rev * H) + "\t" + s.padStart(4, "0").replace(/^([0-9A-F]*)$/, "$1") + "\tunknown\t/CN=leaf-" + s);
      writeFileSync(join(w, "index.txt"), lines.join("\n") + (lines.length ? "\n" : ""));
      writeFileSync(join(w, "crlnumber"), "0" + (i + 1) + "\n");
      const this_ms = T + ca.thisH[i] * H;
      ossl(["ca", "-gencrl", "-config", "ca.cnf", "-keyfile", "ca.key", "-cert", "ca.crt", "-md", ca.md, "-crl_lastupdate", gen(this_ms), "-crl_nextupdate", gen(this_ms + ca.validityH * H), "-out", "crl.pem"], w);
      ossl(["crl", "-in", "crl.pem", "-outform", "DER", "-out", "crl" + i + ".der"], w);
      const der = readFileSync(join(w, "crl" + i + ".der"));
      writeFileSync(join(o, "crl-" + i + ".crl"), der);
      snaps.push({ b64u: b64u(der) });
    }
    ca.obs.forEach((ob, k) => { ob.observed_at = iso(T + Math.round(ob.atH * 3600) * 1000); ob.b64u = snaps[ob.crl].b64u; });
    // OCSP: final index plus one good leaf.
    const finalLines = ca.entries.map(([s, rev]) => "R\t301201000000Z\t" + idx(T + rev * H) + "\t" + s + "\tunknown\t/CN=leaf-" + s);
    finalLines.push("V\t301201000000Z\t\t" + ca.ocsp.serial + "\tunknown\t/CN=leaf-ok");
    if (!ca.entries.some(([s]) => s === ca.ocsp.serial)) writeFileSync(join(w, "index.txt"), finalLines.join("\n") + "\n");
    else writeFileSync(join(w, "index.txt"), finalLines.filter((l) => !l.startsWith("V")).join("\n") + "\n");
    ossl(["ocsp", "-issuer", "ca.crt", "-serial", "0x" + ca.ocsp.serial, "-reqout", "req.der"], w);
    ossl(["ocsp", "-index", "index.txt", "-CA", "ca.crt", "-rsigner", "ca.crt", "-rkey", "ca.key", "-reqin", "req.der", "-respout", "ocsp.der", ...ca.ocsp.args], w);
    const ocsp = readFileSync(join(w, "ocsp.der"));
    writeFileSync(join(o, "ocsp.der"), ocsp);
    const certPem = readFileSync(join(w, "ca.crt"), "utf8");
    writeFileSync(join(o, "ca.crt"), certPem);
    ts.push({ slug: ca.slug, name: ca.name, crl_url: "https://crl." + ca.slug + "-sim.example/issuing.crl", ocsp_url: "https://ocsp." + ca.slug + "-sim.example/", ca_cert_pem: certPem, md: ca.md, observations: ca.obs.map((x) => ({ observed_at: x.observed_at, crl_b64u: x.b64u })), ocsp: { der_b64u: b64u(ocsp), serial: ca.ocsp.serial, observe_after_hours: ca.ocsp.observeAfterH } });
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
const header = "// GENERATED by scripts/gen-revocation-fixtures.mjs with openssl. SIMULATED: fictional CAs on *-sim.example, throwaway keys, never real data.\n";
writeFileSync(join(root, "packages/core/src/revocation-fixtures.ts"), header + "export interface RevocationFixtureCa {\n  slug: string; name: string; crl_url: string; ocsp_url: string; ca_cert_pem: string; md: string;\n  observations: { observed_at: string; crl_b64u: string }[];\n  ocsp: { der_b64u: string; serial: string; observe_after_hours: number };\n}\nexport const REVOCATION_FIXTURES: RevocationFixtureCa[] = " + JSON.stringify(ts, null, 2) + ";\n");
console.log("wrote fixtures for " + ts.map((t) => t.slug).join(", "));

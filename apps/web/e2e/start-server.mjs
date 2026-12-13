// Starts the production server against a fresh SQLite database so every E2E run is deterministic.
import { rmSync } from "node:fs";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";

for (const suffix of ["", "-wal", "-shm"]) rmSync(".data/e2e.db" + suffix, { force: true });
const next = createRequire(import.meta.url).resolve("next/dist/bin/next");
const child = spawn(process.execPath, [next, "start", "-p", process.env.PORT ?? "3301"], { stdio: "inherit", env: process.env });
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill(sig));
child.on("exit", (code) => process.exit(code ?? 0));

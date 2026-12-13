import { inputFrom, runAction } from "./run.js";

runAction({ get: inputFrom(process.env), env: process.env })
  .then((r) => {
    process.stdout.write(r.summaryMarkdown + "\n");
    if (r.exitCode) process.stdout.write("::error::KeyVigil detected risky key-lifecycle changes\n");
    process.exit(r.exitCode);
  })
  .catch((e: unknown) => {
    process.stdout.write("::error::" + String((e as Error)?.message ?? e).replace(/\r?\n/g, " ") + "\n");
    process.exit(1);
  });

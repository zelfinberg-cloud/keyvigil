import { chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

chmodSync(join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js"), 0o755);

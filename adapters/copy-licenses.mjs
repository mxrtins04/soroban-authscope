import { copyFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
for (const name of ["LICENSE-APACHE", "LICENSE-MIT"]) {
  copyFileSync(resolve(root, name), resolve(process.cwd(), name));
}

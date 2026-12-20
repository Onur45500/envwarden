import { readFileSync } from "node:fs";

// Read from package.json so a release only bumps one place.
export const VERSION: string = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;

import { rmSync } from "node:fs";
import { authFile } from "./auth-file";

export default function globalTeardown() {
  rmSync(authFile, { force: true });
}

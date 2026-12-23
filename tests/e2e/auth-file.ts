import os from "node:os";
import path from "node:path";

// Session cookie of the operator, written by global-setup.ts and deleted by global-teardown.ts.
// Outside the repository so it can never be committed.
export const authFile = path.join(os.tmpdir(), "cspm-e2e-operator-session.json");

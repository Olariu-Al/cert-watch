// The one live test (ONECLAW_SMOKE=1, real agent key in .env). About 4 1Claw calls.
// Stores a throwaway certificate under cert-watch/smoke-test, then checks it with the real list endpoint.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { main } from "../src/cert-watch.ts";

test("live: add a cert expiring in 10 days, check flags it", { skip: process.env.ONECLAW_SMOKE !== "1" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "cert-watch-smoke-"));
  execFileSync(join(import.meta.dirname, "../scripts/make-certs.sh"), [dir], { stdio: "ignore" });
  const lines: string[] = [];
  const log = (s: string) => lines.push(s);
  assert.equal(await main(["add", join(dir, "api.pem"), "--name", "smoke-test"], log), 0);
  assert.equal(await main(["check"], log), 1);
  assert.match(lines.join("\n"), /EXPIRING\s+smoke-test\s+\d+d/);
});

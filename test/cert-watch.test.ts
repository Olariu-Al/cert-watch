import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fakeApi } from "./fake.ts";
import { main } from "../src/cert-watch.ts";

const NOW = new Date("2026-12-13T12:00:00Z");
const dir = mkdtempSync(join(tmpdir(), "cert-watch-"));
async function cli(...argv: string[]) {
  const lines: string[] = [];
  const code = await main(argv, (s) => lines.push(s), NOW);
  return { code, out: lines.join("\n") };
}
const put = (rows: ReturnType<typeof fakeApi>["rows"], name: string, version: number, expires_at?: string) =>
  rows.push({ id: name + version, path: `cert-watch/${name}`, type: "certificate", version, metadata: expires_at ? { expires_at } : {}, created_at: "", value: "PEM-BODY-NEVER-READ" });

test("check: flags expired and <30 days, sorted, exit 1, no secret value is ever fetched", async () => {
  const { rows, calls } = fakeApi();
  put(rows, "www", 1, "2027-07-01T00:00:00Z");
  put(rows, "api", 1, "2026-12-23T00:00:00Z");
  put(rows, "legacy", 1, "2026-12-01T00:00:00Z");
  const r = await cli("check");
  assert.equal(r.code, 1);
  assert.match(r.out, /EXPIRED\s+legacy\s+-13d[\s\S]*EXPIRING\s+api\s+9d[\s\S]*ok\s+www\s+199d/);
  assert.match(r.out, /FAIL: 2 certificate/);
  assert.deepEqual(calls.filter((c) => c.startsWith("GET /v1/vaults")), [`GET /v1/vaults/11111111-1111-4111-8111-111111111111/secrets?prefix=cert-watch%2F`]);
  assert.doesNotMatch(r.out, /PEM-BODY/);
});

test("check: exit 0 when all certs are fine; --days moves the threshold", async () => {
  const { rows } = fakeApi();
  put(rows, "api", 1, "2026-12-23T00:00:00Z");
  assert.equal((await cli("check", "--days", "5")).code, 0);
  assert.equal((await cli("check", "--days", "30")).code, 1);
});

test("check: only the newest version of a path counts (list has one row per version)", async () => {
  const { rows } = fakeApi();
  put(rows, "api", 1, "2026-12-01T00:00:00Z"); // old cert, expired
  put(rows, "api", 2, "2027-03-01T00:00:00Z"); // renewed
  const r = await cli("check");
  assert.equal(r.code, 0);
  assert.match(r.out, /1 certificate\(s\)/);
});

test("check: missing or garbage expiry is flagged, never passed", async () => {
  const { rows } = fakeApi();
  put(rows, "a", 1);
  put(rows, "b", 1, "not-a-date");
  const r = await cli("check");
  assert.equal(r.code, 1);
  assert.equal(r.out.match(/NO-DATE/g)?.length, 2);
});

test("add: stores the cert with expiry in metadata; refuses private keys, non-certs and bad names", async () => {
  const { rows } = fakeApi();
  const key = join(dir, "k.pem"), crt = join(dir, "app.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=app.test", "-days", "90", "-keyout", key, "-out", crt], { stdio: "ignore" });
  const r = await cli("add", crt);
  assert.equal(r.code, 0);
  assert.match(r.out, /stored cert-watch\/app v1, expires 2027-0[23]-\d\d/);
  assert.equal(rows[0].type, "certificate");
  assert.equal(rows[0].value, readFileSync(crt, "utf8"));
  assert.match(String(rows[0].metadata.expires_at), /^20\d\d-\d\d-\d\dT/);
  assert.equal(rows[0].metadata.subject, "CN=app.test");
  const before = rows.length;
  await assert.rejects(cli("add", key), /private key/); // the file with the key is refused
  writeFileSync(join(dir, "junk.pem"), "hello");
  await assert.rejects(cli("add", join(dir, "junk.pem")));
  await assert.rejects(cli("add", crt, "--name", "../x"), /name must match/);
  assert.equal(rows.length, before);
});

test("bad input is rejected before any API call; a 402 stops with a clear message", async () => {
  const { calls } = fakeApi({ status: 402 });
  await assert.rejects(cli("check", "--days", "abc"), /--days/);
  assert.equal(calls.length, 0);
  await assert.rejects(cli("check"), /402 quota or payment required\. Stopping/);
  assert.equal(calls.filter((c) => c.startsWith("GET /v1/vaults")).length, 1); // not retried
  assert.equal((await cli("nope")).code, 2);
});

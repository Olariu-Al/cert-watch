#!/usr/bin/env node
// cert-watch: expiry watch for TLS certificates kept in a 1Claw vault.
//   cert-watch add <cert.pem> [--name n]   store the certificate with its expiry in metadata
//   cert-watch check [--days 30]           list from metadata only (nothing decrypted); exit 1 if any cert is expired or expiring
import { createClient } from "@1claw/sdk";
import { X509Certificate } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";

type Client = ReturnType<typeof createClient>;
type Envelope<T> = { data: T | null; error: { message: string; detail?: string } | null; meta?: { status: number } };
export type Ctx = { c: Client; vault: string; log: (s: string) => void; now: Date };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NAME = /^[A-Za-z0-9._-]{1,64}$/;
const PREFIX = "cert-watch/";
const MAX_BYTES = 64 * 1024;
const DAY = 86_400_000;

export class ApiError extends Error {}

/** Unwrap an SDK envelope. A 402 is quota or payment: stop, never retry. */
function must<T>(res: Envelope<T>, what: string): T {
  if (!res.error) return res.data as T;
  const status = res.meta?.status ?? 0;
  if (status === 402) throw new ApiError(`${what}: 402 quota or payment required. Stopping (not retrying). Check \`1claw billing usage\`.`);
  throw new ApiError(`${what}: HTTP ${status} ${res.error.detail ?? res.error.message}`);
}

export async function add(ctx: Ctx, file: string | undefined, name?: string): Promise<number> {
  if (!file || !existsSync(file)) throw new Error("usage: cert-watch add <cert.pem> [--name n]");
  if (statSync(file).size > MAX_BYTES) throw new Error(`${file} is over ${MAX_BYTES / 1024} KB`);
  const pem = readFileSync(file, "utf8");
  // Trust boundary: this tool stores certificates, never private keys.
  if (/PRIVATE KEY/.test(pem)) throw new Error(`${file} contains a private key: pass the certificate only`);
  const cert = new X509Certificate(pem); // throws on anything that is not a certificate
  const path = PREFIX + (name ?? basename(file).replace(/\.(pem|crt|cer)$/, ""));
  if (!NAME.test(path.slice(PREFIX.length))) throw new Error(`name must match ${NAME}`);
  const expires = cert.validToDate.toISOString();
  const metadata = { expires_at: expires, subject: cert.subject.replace(/\n/g, ", "), fingerprint: cert.fingerprint256 };
  // The expiry lives in metadata, not in the secret's own expires_at: an expired secret would answer 410 and drop out of the list.
  const saved = must(await ctx.c.secrets.set(ctx.vault, path, pem, { type: "certificate", metadata }), `write ${path}`);
  ctx.log(`stored ${path} v${saved.version}, expires ${expires.slice(0, 10)}`);
  return 0;
}

export async function check(ctx: Ctx, days = 30): Promise<number> {
  const { secrets } = must(await ctx.c.secrets.list(ctx.vault, PREFIX), "list certificates");
  // The list returns one row per version: keep the newest of each path.
  const latest = new Map<string, (typeof secrets)[number]>();
  for (const s of secrets) if (s.version > (latest.get(s.path)?.version ?? 0)) latest.set(s.path, s);
  const rows = [...latest.values()].map((s) => {
    const at = typeof s.metadata?.expires_at === "string" ? new Date(s.metadata.expires_at) : new Date(NaN);
    const left = Number.isNaN(at.getTime()) ? NaN : Math.floor((at.getTime() - ctx.now.getTime()) / DAY);
    const status = Number.isNaN(left) ? "NO-DATE" : left < 0 ? "EXPIRED" : left < days ? "EXPIRING" : "ok";
    return { name: s.path.slice(PREFIX.length), left, status, date: Number.isNaN(left) ? "?" : at.toISOString().slice(0, 10) };
  }).sort((a, b) => (a.left || 0) - (b.left || 0));
  ctx.log(`${rows.length} certificate(s) in ${PREFIX}, flagging anything under ${days} days (metadata only, nothing decrypted)`);
  for (const r of rows) ctx.log(`  ${r.status.padEnd(8)} ${r.name.padEnd(24)} ${String(Number.isNaN(r.left) ? "?" : r.left + "d").padStart(6)}  ${r.date}`);
  const bad = rows.filter((r) => r.status !== "ok").length;
  ctx.log(bad ? `FAIL: ${bad} certificate(s) need attention` : "ok: all certificates have more than the threshold left");
  return bad ? 1 : 0;
}

export async function main(argv: string[], log: (s: string) => void = console.log, now = new Date()): Promise<number> {
  const args = [...argv];
  const flag = (f: string) => {
    const i = args.indexOf(f);
    return i < 0 ? undefined : args.splice(i, 2)[1];
  };
  const name = flag("--name");
  const daysArg = flag("--days");
  const days = daysArg === undefined ? 30 : Number(daysArg);
  const [command, file] = args;
  if (!Number.isInteger(days) || days < 1) throw new Error(`--days must be a positive integer, got ${JSON.stringify(daysArg)}`);
  const key = process.env.ONECLAW_AGENT_API_KEY;
  const vault = process.env.ONECLAW_VAULT_ID ?? "";
  if (!key) throw new Error("missing ONECLAW_AGENT_API_KEY (see .env.example)");
  if (!UUID.test(vault)) throw new Error("ONECLAW_VAULT_ID must be a vault UUID (see .env.example)");
  let client: Client | undefined;
  const ctx: Ctx = {
    // Lazy: the SDK swaps the key for a token on creation, so bad input must not even get that far.
    get c() {
      return (client ??= createClient({ baseUrl: process.env.ONECLAW_BASE_URL ?? "https://api.1claw.co", apiKey: key }));
    },
    vault,
    log,
    now,
  };
  switch (command) {
    case "add": return add(ctx, file, name);
    case "check": return check(ctx, days);
    default:
      log("usage: cert-watch <add <cert.pem> [--name n] | check [--days 30]>");
      return 2;
  }
}
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1])) {
  // Credentials come from the environment, or from the .env next to this install (so it works from any folder).
  const own = fileURLToPath(new URL("../.env", import.meta.url));
  if (!process.env.ONECLAW_AGENT_API_KEY && existsSync(own)) process.loadEnvFile(own);
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err: Error) => {
      console.error(`cert-watch: ${err.message}`);
      process.exit(2);
    },
  );
}

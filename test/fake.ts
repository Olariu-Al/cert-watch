// In-memory fake of the 1Claw secrets API. Never touches the network.
export const VAULT = "11111111-1111-4111-8111-111111111111";
type Row = { id: string; path: string; type: string; version: number; metadata: Record<string, unknown>; created_at: string; value: string };

export function fakeApi(opts: { status?: number } = {}) {
  const rows: Row[] = [];
  const calls: string[] = [];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const meta = ({ value: _, ...r }: Row) => r;
  globalThis.fetch = (async (url: string | URL, init?: RequestInit) => {
    const u = new URL(String(url));
    const method = init?.method ?? "GET";
    calls.push(`${method} ${u.pathname}${u.search}`);
    if (u.pathname.startsWith("/v1/auth/")) return json(200, { access_token: "jwt", expires_in: 3600, agent_id: "a" });
    if (opts.status) return json(opts.status, { detail: "forced" });
    const m = new RegExp(`^/v1/vaults/${VAULT}/secrets(?:/(.+))?$`).exec(u.pathname);
    if (m && method === "PUT") {
      const body = JSON.parse(String(init!.body));
      const version = rows.filter((r) => r.path === m[1]).length + 1;
      const row = { id: `s${rows.length}`, path: m[1], type: body.type, version, metadata: body.metadata ?? {}, created_at: "2026-12-13T10:00:00Z", value: body.value };
      rows.push(row);
      return json(201, meta(row));
    }
    if (m && !m[1] && method === "GET") return json(200, { secrets: rows.filter((r) => r.path.startsWith(u.searchParams.get("prefix") ?? "")).map(meta) });
    return json(500, { detail: `unmocked ${method} ${u.pathname}` });
  }) as typeof fetch;
  return { rows, calls };
}

process.env.ONECLAW_AGENT_API_KEY = "test-agent-key";
process.env.ONECLAW_VAULT_ID = VAULT;
process.env.ONECLAW_BASE_URL = "http://mock.local";

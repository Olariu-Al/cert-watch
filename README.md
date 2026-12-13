# cert-watch

**Expiry watch for TLS certificates kept in a [1Claw](https://1claw.co) vault.** `cert-watch check` lists every
certificate from secret **metadata only** (no certificate is decrypted to answer), flags anything expired or
expiring in under 30 days, and **exits 1** so CI can fail the build before the cert does.

![cert-watch demo: add three certs, check exits 1, renew one, check again](docs/demo.gif)

## How 1Claw is used

| 1Claw feature | Where | Endpoint |
|---|---|---|
| Certificates stored as `certificate` secrets under `cert-watch/<name>` | `add()` in `src/cert-watch.ts` | `PUT /v1/vaults/:id/secrets/cert-watch/<name>` |
| **Secret metadata** carries `expires_at`, subject and fingerprint, written at `add` time | `add()` | same `PUT` (`metadata`) |
| **Metadata-only listing**: `check` never reads a value | `check()` | `GET /v1/vaults/:id/secrets?prefix=cert-watch/` |
| **Secret versions**: renewing a cert is a new version; the list has one row per version, so `check` keeps the newest | `check()` | same `PUT`, same `GET` |
| Scoped agent: pinned to one vault, read+write on `cert-watch/**` only, 300 s token TTL | setup below | `ocv_` key -> `POST /v1/auth/agent-token` |
| 402 = stop, never retried | `must()` | any |

The expiry sits in metadata, not in the secret's own `expires_at`: an expired secret answers 410 and would vanish
from the list, which is exactly when you need to see it.

## Commands

```text
cert-watch add <cert.pem> [--name n]   store the cert (PEM, public part only); expiry read from the cert itself
cert-watch check [--days 30]           list from metadata, flag expired / expiring / missing expiry
```

Exit codes: `0` all fine, `1` something to renew (CI fails), `2` usage or API error. `add` refuses a file that
contains a private key. Example output:

```text
3 certificate(s) in cert-watch/, flagging anything under 30 days (metadata only, nothing decrypted)
  EXPIRED  legacy                     -13d  2026-12-01
  EXPIRING api                          9d  2026-12-23
  ok       www                        199d  2027-07-01
FAIL: 2 certificate(s) need attention
```

## Setup

Node 22.18+ (runs the TypeScript directly).

```bash
npm install
cp .env.example .env     # ONECLAW_AGENT_API_KEY and ONECLAW_VAULT_ID
```

Create the agent and its single policy (with a human key or `1claw login`):

```bash
1claw agent create cert-watch --token-ttl 300 --vault-ids <vault-id>
1claw policy create --vault <vault-id> --principal-type agent --principal-id <agent-id> \
  --path 'cert-watch/**' --permissions read,write
1claw policy list --vault <vault-id>   # `agent create` may add an extra examples/** policy: delete it
```

Try it with throwaway self-signed certs (one expiring in 10 days, one in 200, one already expired):

```bash
scripts/make-certs.sh /tmp/certs
for f in api www legacy; do node src/cert-watch.ts add /tmp/certs/$f.pem; done
node src/cert-watch.ts check; echo "exit $?"
```

## In CI

Store the agent key as the repo secret `ONECLAW_AGENT_API_KEY` and the vault ID as `ONECLAW_VAULT_ID`:

```yaml
name: certs
on: { schedule: [{ cron: "0 7 * * *" }] }
jobs:
  cert-watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci
      - run: node src/cert-watch.ts check --days 30   # exit 1 fails the job
        env:
          ONECLAW_AGENT_API_KEY: ${{ secrets.ONECLAW_AGENT_API_KEY }}
          ONECLAW_VAULT_ID: ${{ secrets.ONECLAW_VAULT_ID }}
```

## Tests

```bash
npm test        # in-memory fake of the 1Claw API, no network
npm run smoke   # one live run (ONECLAW_SMOKE=1): about 4 calls, cert "smoke-test" (delete it after)
npm run build   # tsc --noEmit
```

The tests check that `check` makes exactly one metadata call and never fetches a value, that only the newest
version of each cert counts, that a missing or garbage expiry is flagged rather than passed, that `add` refuses
private keys and bad names, that bad input is rejected before any API call, and that a 402 stops the run.

To re-record the demo: `vhs docs/demo.tape` (needs [VHS](https://github.com/charmbracelet/vhs)).

## License

MIT

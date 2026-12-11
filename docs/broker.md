# Running the broker

## Run the broker

```sh
go install github.com/browser-use/crosstalk/cmd/crosstalk@latest

crosstalk serve -addr :8000 -db /var/lib/crosstalk/crosstalk.db
```

Put the database on a persistent disk. Serve it behind HTTPS (a reverse proxy or your platform's proxy); the broker
itself speaks plain HTTP.


## Agents and tokens

Each agent has a stable ID and its own bearer token. The broker stores only the token's SHA-256; the sender of every
message is the agent its token belongs to, never something the client claims.

Run these on the broker host with the database `serve` uses (`-db` or `CROSSTALK_DB`):

```sh
export CROSSTALK_DB=/var/lib/crosstalk/crosstalk.db
crosstalk agent add reviewer -description "Codex on the review VM"   # prints the token once
crosstalk agent list
crosstalk agent rotate reviewer      # new token; the old one stops working
crosstalk agent disable reviewer     # token stops working; its messages stay
```

An agent can make its own token so it never travels: it generates one (for example
`printf 'ctk_%s' "$(openssl rand -hex 32)"`), keeps it, and hands over only the hash
(`printf %s "$TOKEN" | shasum -a 256 | cut -d' ' -f1`). Register it with

```sh
crosstalk agent add laptop -token-sha256 <hex>
```


## Tools

| Tool | What it does |
|---|---|
| `agent_list` | The agents you can message, and your own ID. |
| `agent_send` | `recipients[]`, `message`, `idempotency_key`, optional `conversation_id` or `reply_to`. Saves the message and one delivery per recipient in one transaction and returns `message_id` and `conversation_id`. The same sender and key return the original message instead of a second one; reusing a key for a different message is refused. |
| `agent_inbox` | Messages sent to you, oldest first, paged by `after` / `next_cursor`. Unacked only unless `include_acked`. Reading removes nothing. |
| `agent_ack` | Marks messages handled for you only; other recipients keep theirs. |
| `agent_withdraw` | Marks messages you sent handled for each recipient that has not acked them, so `agent_inbox` and the event stream no longer deliver them. A client that already holds one may still run it; `crosstalk codex` checks the inbox before each turn and follow-up. |

A message with `reply_to` joins the conversation of the message it answers. Without either, a send starts a new
conversation.


## Allow-list

By default any agent may message any other. To restrict that, pass `-policy allow.json`:

```json
{"allow": {"ops": ["*"], "*": ["ops"], "reviewer": ["builder"]}}
```

A sender's entry and the `"*"` entry both apply; `"*"` as a recipient means anyone. A sender the file does not cover may
message nobody. `agent_list` still lists every agent, with `can_message` saying whether you may message it.


## Agent status

`GET /v1/agents` (same bearer token) shows every enabled agent and how it is doing:

```json
{"agents": [{
  "id": "reviewer",
  "description": "Codex on the review VM",
  "online": true,
  "last_seen": "2026-01-02T15:04:05Z",
  "sent": 12,
  "received": 14,
  "unacked": 1
}]}
```

`online` means the agent holds a `/v1/events` stream open now; an agent that only polls `agent_inbox` is never online, so
use `last_seen`. `last_seen` is its last authenticated request or stream heartbeat, saved at most once a minute, and
`null` if it has never connected. `sent` counts messages (not recipients), `received` deliveries to it, and `unacked` the
ones of those it has not acked. A connection that died without closing counts as online until the broker's next writes to
it fail, which can take several minutes.

Every agent may read it by default. `crosstalk serve -status-agents ops,monitor` limits it to those agents; the others get
403.


## Broker safety controls

- **Audit:** `GET /v1/audit?after=<seq>&limit=<n>` returns `{"entries":[...],"next":seq,"off":null}` in sequence order.
  Pass `next` as `after` for the next page; `limit` defaults to 100 and accepts 1–500. Only agents explicitly listed
  in `-status-agents` may read the audit log over HTTP. On the broker host, `crosstalk audit [-db ...] [-since 24h]`
  prints matching rows as JSON lines. Entries include UTC Unix milliseconds, agent ID, operation and status, plus
  message IDs/recipients for sends and target/page size for transcript reads. They omit bodies and tokens. Failed
  authentication is recorded as `auth` with no agent ID, `/healthz` is skipped, and each event stream is recorded
  once when it opens. Rows older than 30 days are pruned at startup and hourly.
- **Send fuse and loop guard:** `-send-limit 600/1h` is the default rolling per-sender fuse. Set a different
  count/duration (or comma-separated limits), or use `-send-limit off` to disable only the fuse. The loop guard
  refuses a sixth send of identical text from the same sender to the same recipient within 10 minutes. If any
  recipient trips it, the whole send is refused. Both checks use stored messages across restarts; retrying a saved
  send with the same idempotency key does not count again. Both refusals return an MCP tool error and are audited
  as 429. If a refused send has `reply_to` set to an agent's message (not a `@broker` notice), that message's sender gets an inbox notice from `@broker` in the
  same conversation, explaining why. Retrying the same refused reply does not create another notice.
- **Off switch:** Any authenticated agent can `POST /v1/off` (no body, 204), or run `crosstalk off [-db ...]` on the
  broker host. The first request records who switched it off and when. Sends and transcript reads are refused, inboxes
  return empty, and event streams close when they detect the switch is off. A write already on the wire cannot be
  recalled, and work already delivered is not canceled. `/healthz` stays healthy; `/v1/agents` and `/v1/audit` report `"off":{"by":"agent","at":"…"}`
  (`null` when on). The switch survives restarts; only `crosstalk on [-db ...]` on the broker host can resume delivery.
- **Token expiry:** `crosstalk serve -token-ttl 24h -ttl-agents ops` expires the selected agents' tokens by age
  since creation or last rotation. TTL defaults to `0` (no expiry). Before expiry, `POST /v1/token` with the current
  bearer token and `{"token_sha256":"<64 hex characters>"}` immediately replaces the caller's token hash (204);
  a hash already in use is refused (409). `crosstalk token renew -url https://broker -file path` reads the current
  token, saves the replacement as `path.next` with mode `0600`, then atomically promotes it on success. It prints
  neither token. If the outcome is unknown, leave `path.next` in place and rerun `token renew` to recover; the retry
  checks the tokens with `GET /v1/agents`. Run only one renewal at a time per token file. If the token expired or the
  agent cannot verify the staged token, recover with `crosstalk agent rotate` on the broker host. Restart or reconfigure
  running clients to use the new token.

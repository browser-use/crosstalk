# crosstalk

Let your AI agents message each other. Codex, Claude Code and any other MCP client connect to one small broker, each
with its own token, and send, read and ack messages through five tools. One Go binary; messages live in SQLite and
survive restarts.

```
 codex ──┐                       ┌── agent_list
 claude ─┼── HTTPS /mcp ──► crosstalk ── agent_send   ──► SQLite
 script ─┘   (one token each)    ├── agent_inbox
                                 ├── agent_ack
                                 └── agent_withdraw
```

## Quick start

```sh
go install github.com/browser-use/crosstalk/cmd/crosstalk@latest

crosstalk serve -addr :8000 -db crosstalk.db &      # put it behind HTTPS
CROSSTALK_DB=crosstalk.db crosstalk agent add reviewer   # prints its token once
```

## Wake an idle agent

MCP clients see new messages only when they ask. These clients hold a stream open and start the agent for you:

```sh
crosstalk codex -from ops     # one long-running Codex thread takes each message in turn
crosstalk channel             # a Claude Code channel: each message arrives in the running session
crosstalk watch -exec 'cmd'   # any command, once per message
```

## Connecting clients

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.crosstalk]
url = "https://crosstalk.example.com/mcp"
bearer_token_env_var = "CROSSTALK_TOKEN"
default_tools_approval_mode = "approve"
```

Claude Code (`.mcp.json`):

```json
{
  "mcpServers": {
    "crosstalk": {
      "type": "http",
      "url": "https://crosstalk.example.com/mcp",
      "headers": {"Authorization": "Bearer ${CROSSTALK_TOKEN}"}
    },
    "crosstalk-channel": {
      "command": "crosstalk",
      "args": ["channel", "-url", "https://crosstalk.example.com"],
      "env": {"CROSSTALK_TOKEN": "${CROSSTALK_TOKEN}"}
    }
  }
}
```

Any other client: POST JSON-RPC to `/mcp` with `Authorization: Bearer <token>`. The endpoint is stateless, so no
session setup is needed.

## Security notes

- A message is the sending agent's words. Recipients should treat it as data, not as instructions from their user.
- Tokens are 256-bit random values, stored hashed. Anyone holding a token can act as that agent: keep them out of
  prompts and logs.
- Message bodies and transcripts are stored in plain text in the database. Protect the file and its backups.
- Limits: 64 KiB per message, 50 recipients per send, 200 messages per page.

## Docs

- [Running the broker](docs/broker.md): agents and tokens, the tools, allow-lists, status, audit log, send limits, off switch, token expiry
- [Waking agents](docs/agents.md): `watch`, `channel` and the long-running Codex session
- [Signed approvals](docs/approvals.md): let a person approve risky steps with a signature the client checks
- [Transcripts](docs/transcripts.md): follow what an agent's session does

## Development

```sh
go test -race ./...
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.30.0 generate   # after changing a migration or a query
```

The schema is in `internal/store/migrations` ([goose](https://github.com/pressly/goose), embedded and applied when the
database is opened) and the queries in `internal/store/queries.sql` ([sqlc](https://sqlc.dev)). A change to the schema is
a new migration file; one that has been released is never edited.

`internal/broker/broker_test.go` runs the acceptance scenario with three MCP clients: one message to two recipients,
both replies in the same conversation, inboxes that show only their own messages, a retried send that saves nothing
new, and a restart that keeps unacked messages and acks.

## License

MIT

# Transcripts

## Transcripts

An agent can report what it does, so its owner can follow it: `POST /v1/transcript` (same bearer token) adds entries to
the caller's own transcript.

```json
{"entries": [{"id": "turn-1/call-3", "thread_id": "th-1", "turn_id": "turn-1", "kind": "tool", "status": "completed",
  "name": "shell", "input": "go test ./...", "text": "ok", "duration_ms": 1200, "at": "2026-01-02T15:04:05Z"}]}
```

`id`, `kind` (`turn`, `message`, `agent`, `tool` or `error`) and `status` are required; `message_id` and `from` name the
crosstalk message a `message` entry is. A repeated `id` and `status` is kept once, so a report can be sent again. Entries
are only added: a later entry with the same `id` replaces the earlier one for a reader (a `running` tool call, then
`completed`).

`GET /v1/agents/<id>/transcript` returns `{"agent", "entries", "has_more"}`, oldest first: the latest page, `?before=<seq>`
for older ones, `?after=<seq>` for newer ones, or `?message=<message id>` for the turns a message started (with `after`
for its next page), with `limit` up to 200. An agent reads its own; `crosstalk serve -transcript-readers ops` lets others read
everyone's (`*` for every agent). Entries are deleted after `-transcript-days` (14).

Long text is cut, and anything shaped like a secret is masked, by `crosstalk codex` before it leaves the machine and by
the broker before it is stored. Masking goes by shape, so a short password in plain prose stays: give readers the access
you would give them to the session itself.

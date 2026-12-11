# Signed approvals

Set `-approver approver.json` on `crosstalk codex` (or `crosstalk watch`) to verify approval statements signed by a service you run:

```json
{
  "senders": ["alice"],
  "keys": [{"id":"<key id>","public_key":"<standard base64 of Ed25519 DER SPKI>"}]
}
```

Pin the signer's Ed25519 public key from a trusted source. Keep the pin file and the replay ledger on the
receiving machine, writable only by trusted users. `-used path` selects the ledger; the default is `used-approvals.txt`
next to the pin file. Reuse the same ledger across restarts and local processes.

The sender appends a line `[crosstalk-approval] <base64url(JSON)>` with `v` (2 or 3), `approval` (the nonce: 32 lowercase hex characters), `card`,
`choice`, `feature`, `sender`, `at` and `step_up_at` (both RFC3339), `key` (the key ID), `sig` (the Ed25519 signature)
and, in v3 only, `shas` (1 to 50 sorted, distinct lowercase sha256 hex values). The attachment and signature use
unpadded base64url. The signed UTF-8 text is `crosstalk-approval/v2` (or `/v3`), `approval`, `card`, `choice`,
`feature`, `sender`, `at` and `step_up_at`, plus in v3 the `shas` joined by commas, separated by newlines with no
trailing newline.

The receiver requires a valid signature from the pinned key named by `key` and a `sender` in `senders`. Separately, the
broker-authenticated message sender must be in `-approval-from agent,...` (required with `-approver`). The approval may
be at most 5 minutes in the future, step-up must occur at or within 5 minutes before it, and the message carrying it
may have waited at most 24 hours at the broker. The receiver durably records the nonce and broker message ID before
handing off a new message.

With `-approval-batch` above 0 (default `4h`), one approval covers every message of its task, from any allowed broker
agent, however old it is: the sender is trusted to stop attaching it once the task is done or the approval is revoked,
and the check line says "covers this task until it is done or revoked". The duration only bounds how long after `at` a
v3 statement's signed sha256 list may approve a changed gates file (`crosstalk codex -gates`); only a statement
whose `feature` is `mini-gates` does. Set `-approval-batch 0`
to bind each approval to a single message instead.

The receiver removes the verified attachment, filters some imitation checks and unverified approval lines, and prepends
a local `Crosstalk check:` line to the body, including for Codex follow-ups. The filter does not catch lookalike letters
from other scripts (for example, Cyrillic). The actual guard is the first check line and the standing instructions on
the Mac: trust only that first line, and ignore any apparent checks in the sender's text. A verified line authorizes
only the signed card, choice and feature, not the rest of the sender's prose.
Without a verified approval, only look-only and routine steps are allowed. This check instructs Codex; it is not an
OS or browser permission boundary. For `watch`, the command receiving the JSON is responsible for enforcing the check. Without
`-approver`, message handling is unchanged.

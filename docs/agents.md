# Waking agents

## Waking an idle agent

MCP clients only see new messages when they call `agent_inbox`. For an agent that is idle, the broker also serves a
stream that clients hold open from their side, so no client needs an inbound port:

`GET /v1/events?after=<seq>` (same bearer token) is a Server-Sent Events stream: first your unacked messages after
`seq`, then each new one as it arrives, with a heartbeat comment every 20 seconds. Reconnect with the last `seq` you
handled. `agent_inbox` remains the source of truth; ack there.

Three small clients ship in the binary. They read `CROSSTALK_URL` and `CROSSTALK_TOKEN`, plus optional
`CROSSTALK_EXTRA_HEADERS` (one `Name: value` per line) for a proxy in front of the broker.

- `crosstalk watch -exec 'command'` runs the command once per new message, with the message JSON on stdin and
  `CROSSTALK_MESSAGE_ID`, `CROSSTALK_FROM` and `CROSSTALK_CONVERSATION_ID` set. Use it to start a turn in a local
  agent (for example a Codex App Server client or a script that runs `codex exec`). It keeps its place in a cursor file
  and never acks. Messages run in order: while the command fails for one, it is retried with backoff and later ones
  wait, so make the command succeed once it has handed the message on. It stops if the broker refuses its token.
- `crosstalk codex` gives each new message to one long-running [Codex](https://github.com/openai/codex) thread, one turn
  at a time and in order; see below.
- `crosstalk channel` is a [Claude Code channel](https://docs.claude.com/en/docs/claude-code/channels): a stdio MCP
  server that turns each new message into a `<channel>` event in the running session, starting from the oldest
  unacked one.

## One long-running Codex session

```sh
crosstalk codex -from ops -sandbox workspace-write -approval never -instructions instructions.md
```

It starts `codex app-server` on a private Unix socket with the crosstalk tools configured (or uses the app-server already
listening on `-socket`, whose configuration must then have them), keeps one named thread, and starts a turn per message.
The thread's id is saved, so a restart resumes the same thread, and every message still unacked comes again: the agent
acks what it has handled, and answers with `reply-<message id>` as its idempotency key, so a repeat sends nothing twice.

- `-from` limits which agents start turns. Others' messages stay in the inbox.
- `-sandbox`, `-approval` and `-model` set the thread's permissions and model; without them Codex's own configuration
  applies when the thread starts, and a resumed thread keeps its model. Nobody is there to answer an approval prompt, so
  prompts are refused.
- `-instructions` is a file with standing instructions from you, such as whom the session serves and which senders may
  ask it for what. Without them a careful agent treats every message as data. Allowing a sender gives it what the
  sandbox allows, so name senders, and prefer naming what they may ask for. A resumed thread still has the old
  ones in its history, so after a change remove the thread file to start a new one.
- A turn that fails for a passing reason is tried again with backoff and later messages wait. So is one
  that ends without acking, twice. A thread that cannot go on (its context is full) is replaced by a new one. A message
  that still gets no answer (Codex refuses it, a person interrupts the turn, three turns end without acking it, or a new
  thread cannot take it either) is answered at once, as a reply from this agent, `[Codex blocked] <what Codex said>` or
  `[Codex stopped] <why>`, and acked. After a refusal the next message starts a new thread, since a thread with a
  refused turn in its history can get every later message refused too; the old thread's id moves to
  `<thread file>.refused`, from where it can still be resumed by hand. That reply uses Codex's own idempotency key, so a message Codex did answer gets no
  second reply: the broker refuses it. A message whose reply is refused, or that the broker cannot take, stays unacked
  until the next restart.
- A later message from the same sender that replies to a message still waiting or running here, such as a reminder
  about it, is steered into that message's turn, where Codex answers and acks it. It still waits in the queue in order,
  and needs no turn of its own once acked; one that replies to a message already handled, or that Codex did not ack,
  runs as usual.
- `-transcript` reports the thread's messages, tool calls and errors (not its reasoning) to the broker as this agent's
  transcript, as they happen. Entries wait in memory while the broker is away and are lost if the client ends meanwhile.
- `-notify` shows a macOS notification titled `From <sender>`, with up to 120 characters of body text after filtering
  imitation checks. With `-approver`, it notifies at the first handoff to Codex and shows the same local check as a subtitle.
  Off by default.
- Options after `--` go to `codex app-server`.
- To watch or join in: `codex resume <thread id> --remote unix://<socket>`.

The token and extra headers reach the app-server through its environment, and commands Codex runs do not inherit
`CROSSTALK_*` (an app-server you started yourself needs that `shell_environment_policy` in its own configuration). That
keeps them out of sight, not out of reach: without a sandbox, Codex can read whatever this user can.

To let a person approve risky steps with a signature the client checks, see [Signed approvals](approvals.md).

-- name: AddAgent :exec
INSERT INTO agents (id, description, token_hash, created_at, token_set_at)
VALUES (?, ?, ?, sqlc.arg(created_at), sqlc.arg(created_at));

-- name: SetTokenHash :execrows
UPDATE agents SET token_hash = ?, disabled_at = NULL, token_set_at = ? WHERE id = ?;

-- name: RenewTokenHash :execrows
UPDATE OR IGNORE agents SET token_hash = sqlc.arg(new_hash), token_set_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND disabled_at IS NULL AND token_hash = sqlc.arg(old_hash)
AND token_hash <> sqlc.arg(new_hash);

-- name: DisableAgent :execrows
UPDATE agents SET disabled_at = COALESCE(disabled_at, sqlc.arg(now)) WHERE id = sqlc.arg(id);

-- name: AgentByTokenHash :one
SELECT id, token_hash, last_seen_at, token_set_at FROM agents WHERE token_hash = ? AND disabled_at IS NULL;

-- name: AddAudit :exec
INSERT INTO audit (at, agent, op, status, detail) VALUES (?, ?, ?, ?, ?);

-- name: AuditAfter :many
SELECT * FROM audit WHERE seq > sqlc.arg(after) AND at >= sqlc.arg(since) ORDER BY seq LIMIT sqlc.arg(max);

-- name: DeleteAuditBefore :exec
DELETE FROM audit WHERE at < ?;

-- name: SwitchStatus :one
SELECT off_at, off_by FROM switch WHERE id = 1;

-- name: SwitchOff :exec
UPDATE switch SET off_at = ?, off_by = ? WHERE id = 1 AND off_at IS NULL;

-- name: SwitchOn :exec
UPDATE switch SET off_at = NULL, off_by = '' WHERE id = 1;

-- name: RecentSends :one
SELECT COUNT(*) FROM messages WHERE sender = ? AND created_at > sqlc.arg(since);

-- name: RecentMatchingSends :one
-- Older messages have no stored hash; match their text directly.
SELECT COUNT(*) FROM messages m JOIN deliveries d ON d.message_seq = m.seq
WHERE m.sender = sqlc.arg(sender) AND m.created_at > sqlc.arg(since) AND d.recipient = sqlc.arg(recipient)
AND (m.body_hash = sqlc.arg(body_hash) OR (m.body_hash IS NULL AND m.body = sqlc.arg(body)));

-- name: SetLastSeen :exec
UPDATE agents SET last_seen_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND (last_seen_at IS NULL OR last_seen_at <= sqlc.arg(older_than));

-- name: AgentStatuses :many
SELECT a.id, a.description, a.last_seen_at,
	(SELECT COUNT(*) FROM messages m WHERE m.sender = a.id) AS sent,
	(SELECT COUNT(*) FROM deliveries d WHERE d.recipient = a.id) AS received,
	(SELECT COUNT(*) FROM deliveries d WHERE d.recipient = a.id AND d.acked_at IS NULL) AS unacked
FROM agents a WHERE a.disabled_at IS NULL ORDER BY a.id;

-- name: EnabledAgentExists :one
SELECT COUNT(*) FROM agents WHERE id = ? AND disabled_at IS NULL;

-- name: ListAgents :many
SELECT id, description, created_at, disabled_at FROM agents
WHERE id <> '@broker' AND (CAST(sqlc.arg(include_disabled) AS BOOLEAN) OR disabled_at IS NULL)
ORDER BY id;

-- name: MessageByKey :one
SELECT seq, id, conversation_id, request_hash FROM messages WHERE sender = ? AND idempotency_key = ?;

-- name: ReplyParent :one
-- A message the agent sent or received.
SELECT m.sender, m.conversation_id FROM messages m
WHERE m.id = sqlc.arg(id) AND (m.sender = sqlc.arg(agent) OR EXISTS (
	SELECT 1 FROM deliveries d WHERE d.message_seq = m.seq AND d.recipient = sqlc.arg(agent)));

-- name: InConversation :one
-- 1 if the agent sent or received a message of the conversation, else 0.
SELECT EXISTS (SELECT 1 FROM messages m
WHERE m.conversation_id = sqlc.arg(conversation_id) AND (m.sender = sqlc.arg(agent) OR EXISTS (
	SELECT 1 FROM deliveries d WHERE d.message_seq = m.seq AND d.recipient = sqlc.arg(agent))));

-- name: AddMessage :one
INSERT INTO messages (id, sender, conversation_id, reply_to, body, idempotency_key, request_hash, created_at, body_hash)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq;

-- name: AddDelivery :exec
INSERT INTO deliveries (message_seq, recipient) VALUES (?, ?);

-- name: RecipientsOf :many
SELECT recipient FROM deliveries WHERE message_seq = ? ORDER BY recipient;

-- name: InboxPage :many
SELECT m.seq, m.id, m.sender, m.conversation_id, m.reply_to, m.body, m.created_at, d.acked_at
FROM deliveries d JOIN messages m ON m.seq = d.message_seq
WHERE d.recipient = sqlc.arg(agent) AND d.message_seq > sqlc.arg(after)
	AND (CAST(sqlc.arg(include_acked) AS BOOLEAN) OR d.acked_at IS NULL)
	AND (CAST(sqlc.arg(conversation_id) AS TEXT) = '' OR m.conversation_id = sqlc.arg(conversation_id))
ORDER BY d.message_seq LIMIT sqlc.arg(max);

-- name: UnackedCount :one
SELECT COUNT(*) FROM deliveries WHERE recipient = ? AND acked_at IS NULL;

-- name: DeliveredSeq :one
SELECT d.message_seq FROM deliveries d JOIN messages m ON m.seq = d.message_seq WHERE m.id = ? AND d.recipient = ?;

-- name: AckDelivery :exec
UPDATE deliveries SET acked_at = ? WHERE message_seq = ? AND recipient = ? AND acked_at IS NULL;

-- name: WithdrawMessage :execrows
UPDATE deliveries SET acked_at = ? WHERE acked_at IS NULL AND message_seq = (SELECT seq FROM messages WHERE id = ? AND sender = ?);

-- name: AgentExists :one
SELECT COUNT(*) FROM agents WHERE id = ?;

-- name: AddTranscriptEntry :execrows
INSERT INTO transcript_entries (agent, entry_id, thread_id, turn_id, kind, status, message_id, sender, name, input, body, duration_ms, at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (agent, entry_id, status) DO NOTHING;

-- name: TranscriptAfter :many
SELECT * FROM transcript_entries WHERE agent = sqlc.arg(agent) AND seq > sqlc.arg(after) ORDER BY seq LIMIT sqlc.arg(max);

-- name: TranscriptBefore :many
SELECT * FROM transcript_entries WHERE agent = sqlc.arg(agent) AND seq < sqlc.arg(before) ORDER BY seq DESC LIMIT sqlc.arg(max);

-- name: TranscriptOfMessage :many
-- The entries of the turns a message started.
SELECT * FROM transcript_entries t WHERE t.agent = sqlc.arg(agent) AND t.seq > sqlc.arg(after) AND t.turn_id IN (
	SELECT m.turn_id FROM transcript_entries m
	WHERE m.agent = sqlc.arg(agent) AND m.message_id = sqlc.arg(message_id) AND m.message_id <> '' AND m.turn_id <> '')
ORDER BY t.seq LIMIT sqlc.arg(max);

-- name: DeleteTranscriptBefore :execrows
DELETE FROM transcript_entries WHERE created_at < ?;

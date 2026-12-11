-- +goose Up
-- IF NOT EXISTS: databases made before goose already have these tables, and adopt this version as it is.
CREATE TABLE IF NOT EXISTS agents (
	id          TEXT PRIMARY KEY,
	description TEXT NOT NULL DEFAULT '',
	token_hash  BLOB NOT NULL UNIQUE,
	created_at  INTEGER NOT NULL,
	disabled_at INTEGER
);
CREATE TABLE IF NOT EXISTS messages (
	seq             INTEGER PRIMARY KEY AUTOINCREMENT,
	id              TEXT NOT NULL UNIQUE,
	sender          TEXT NOT NULL REFERENCES agents(id),
	conversation_id TEXT NOT NULL,
	reply_to        TEXT,
	body            TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	request_hash    BLOB NOT NULL,
	created_at      INTEGER NOT NULL,
	UNIQUE (sender, idempotency_key)
);
CREATE INDEX IF NOT EXISTS messages_conversation ON messages (conversation_id, seq);
CREATE TABLE IF NOT EXISTS deliveries (
	message_seq INTEGER NOT NULL REFERENCES messages(seq),
	recipient   TEXT NOT NULL REFERENCES agents(id),
	acked_at    INTEGER,
	PRIMARY KEY (recipient, message_seq)
) WITHOUT ROWID;

-- +goose Up
CREATE TABLE transcript_entries (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	agent       TEXT NOT NULL REFERENCES agents(id),
	entry_id    TEXT NOT NULL,
	thread_id   TEXT NOT NULL,
	turn_id     TEXT NOT NULL,
	kind        TEXT NOT NULL,
	status      TEXT NOT NULL,
	message_id  TEXT NOT NULL,
	sender      TEXT NOT NULL,
	name        TEXT NOT NULL,
	input       TEXT NOT NULL,
	body        TEXT NOT NULL,
	duration_ms INTEGER NOT NULL,
	at          INTEGER NOT NULL,
	created_at  INTEGER NOT NULL,
	UNIQUE (agent, entry_id, status)
);
CREATE INDEX transcript_entries_page ON transcript_entries (agent, seq);
CREATE INDEX transcript_entries_turn ON transcript_entries (agent, turn_id, seq);
CREATE INDEX transcript_entries_message ON transcript_entries (agent, message_id) WHERE message_id <> '';
CREATE INDEX transcript_entries_created ON transcript_entries (created_at);

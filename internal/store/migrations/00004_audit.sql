-- +goose Up
CREATE TABLE audit (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	at INTEGER NOT NULL,
	agent TEXT NOT NULL DEFAULT '',
	op TEXT NOT NULL,
	status INTEGER NOT NULL,
	detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_at ON audit (at);

CREATE TABLE switch (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	off_at INTEGER,
	off_by TEXT NOT NULL DEFAULT ''
);
INSERT INTO switch (id) VALUES (1);

ALTER TABLE agents ADD COLUMN token_set_at INTEGER NOT NULL DEFAULT 0;
UPDATE agents SET token_set_at = created_at;
CREATE INDEX messages_sender_at ON messages (sender, created_at);

-- +goose Up
ALTER TABLE messages ADD COLUMN body_hash BLOB;
INSERT INTO agents (id, token_hash, created_at, disabled_at) VALUES ('@broker', X'', 0, 0);

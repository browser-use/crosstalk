package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for _, a := range []string{"a", "b", "c"} {
		if _, err := s.AddAgent(context.Background(), a, ""); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestSendValidation(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	m, err := s.Send(ctx, SendRequest{Sender: "a", Recipients: []string{"b"}, Body: "hi", IdempotencyKey: "1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]SendRequest{
		"no recipients":           {Sender: "a", Body: "x", IdempotencyKey: "2"},
		"unknown recipient":       {Sender: "a", Recipients: []string{"zz"}, Body: "x", IdempotencyKey: "2"},
		"empty body":              {Sender: "a", Recipients: []string{"b"}, Body: " ", IdempotencyKey: "2"},
		"no key":                  {Sender: "a", Recipients: []string{"b"}, Body: "x"},
		"reply to unseen message": {Sender: "c", Recipients: []string{"a"}, Body: "x", IdempotencyKey: "2", ReplyTo: m.MessageID},
		"foreign conversation":    {Sender: "c", Recipients: []string{"a"}, Body: "x", IdempotencyKey: "2", ConversationID: m.ConversationID},
		"bad conversation id":     {Sender: "a", Recipients: []string{"b"}, Body: "x", IdempotencyKey: "2", ConversationID: "nope"},
	} {
		if _, err := s.Send(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	// The recipient may continue the conversation by ID.
	if r, err := s.Send(ctx, SendRequest{Sender: "b", Recipients: []string{"a", "c"}, Body: "x", IdempotencyKey: "2", ConversationID: m.ConversationID}); err != nil || r.ConversationID != m.ConversationID {
		t.Fatalf("continue conversation: %+v %v", r, err)
	}
}

// Concurrent retries of one send save one message.
func TestConcurrentRetries(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	got := make(chan string, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := s.Send(context.Background(), SendRequest{Sender: "a", Recipients: []string{"b", "c"}, Body: "once", IdempotencyKey: "same"})
			if err != nil {
				t.Error(err)
				return
			}
			got <- r.MessageID
		}()
	}
	wg.Wait()
	close(got)
	first := ""
	for id := range got {
		if first == "" {
			first = id
		} else if id != first {
			t.Fatalf("two message IDs: %s %s", first, id)
		}
	}
	p, err := s.Inbox(context.Background(), InboxQuery{Agent: "b"})
	if err != nil || len(p.Messages) != 1 {
		t.Fatalf("inbox %+v %v", p, err)
	}
}

func TestInboxPaging(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	for i := range 5 {
		if _, err := s.Send(ctx, SendRequest{Sender: "a", Recipients: []string{"b"}, Body: "m", IdempotencyKey: string(rune('0' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	var seen int
	var cursor int64
	for {
		p, err := s.Inbox(ctx, InboxQuery{Agent: "b", After: cursor, Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		seen += len(p.Messages)
		cursor = p.NextCursor
		if !p.HasMore {
			break
		}
	}
	if seen != 5 {
		t.Fatalf("paged %d messages, want 5", seen)
	}
	if p, err := s.Inbox(ctx, InboxQuery{Agent: "a"}); err != nil || len(p.Messages) != 0 {
		t.Fatalf("sender's inbox has %d messages", len(p.Messages))
	}
}

func TestTokens(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	tok, err := s.RotateToken(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.Authenticate(ctx, tok); err != nil || id != "a" {
		t.Fatalf("auth = %q %v", id, err)
	}
	if _, err := s.Authenticate(ctx, tok+"x"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := s.AddAgent(ctx, "Bad ID", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
}

func TestTokenMadeElsewhere(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	token := "ctk_made-on-the-agents-own-machine"
	if err := s.AddAgentHash(ctx, "mac", "", HashToken(token)); err != nil {
		t.Fatal(err)
	}
	if id, err := s.Authenticate(ctx, token); err != nil || id != "mac" {
		t.Fatalf("auth = %q %v", id, err)
	}
	if err := s.SetTokenHash(ctx, "mac", HashToken("ctk_new")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old token after rotate: %v", err)
	}
	if err := s.AddAgentHash(ctx, "x", "", []byte("short")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short hash: %v", err)
	}
}

// A retry of a saved message returns it even if the policy has changed since; a new message is checked.
func TestPolicyKeepsSavedRetries(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	r := SendRequest{Sender: "a", Recipients: []string{"b"}, Body: "x", IdempotencyKey: "k"}
	first, err := s.Send(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Allowed = func(string, string) bool { return false }
	again, err := s.Send(ctx, r)
	if err != nil || again.MessageID != first.MessageID {
		t.Fatalf("retry under a stricter policy = %+v %v", again, err)
	}
	r.IdempotencyKey = "new"
	if _, err := s.Send(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("new message under a deny policy: %v", err)
	}
}

func TestKeyReuseRefused(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if _, err := s.Send(ctx, SendRequest{Sender: "a", Recipients: []string{"b"}, Body: "one", IdempotencyKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Send(ctx, SendRequest{Sender: "a", Recipients: []string{"b"}, Body: "two", IdempotencyKey: "k"}); !errors.Is(err, ErrKeyConflict) {
		t.Fatalf("reused key: %v", err)
	}
	many := make([]string, MaxRecipients+1)
	for i := range many {
		many[i] = "b"
	}
	if _, err := s.Send(ctx, SendRequest{Sender: "a", Recipients: many, Body: "x", IdempotencyKey: "m"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many recipients: %v", err)
	}
	if err := s.DisableAgent(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableAgent(ctx, "c"); err != nil {
		t.Fatalf("disable twice: %v", err)
	}
	if err := s.DisableAgent(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disable unknown: %v", err)
	}
}

// oldSchema is the database as it was before goose, when Open created the tables itself.
const oldSchema = `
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
`

// TestOpenAdoptsDatabaseFromBeforeGoose opens a database that has tables and rows but no migration history.
func TestOpenAdoptsDatabaseFromBeforeGoose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ct.db")
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(oldSchema + `
		INSERT INTO agents (id, token_hash, created_at) VALUES ('a', x'` + hex.EncodeToString(hashToken("tok-a")) + `', 1), ('b', x'` + hex.EncodeToString(hashToken("tok-b")) + `', 1);
		INSERT INTO messages (id, sender, conversation_id, body, idempotency_key, request_hash, created_at) VALUES ('m_1', 'a', 'c_1', 'hello', 'k', x'00', 1);
		INSERT INTO deliveries (message_seq, recipient) VALUES (1, 'b');`); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	for range 2 { // the second open has nothing to do
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if id, err := s.Authenticate(context.Background(), "tok-a"); err != nil || id != "a" {
			t.Errorf("authenticate: %q %v", id, err)
		}
		page, err := s.Inbox(context.Background(), InboxQuery{Agent: "b"})
		if err != nil || len(page.Messages) != 1 || page.Messages[0].Body != "hello" || page.Unacked != 1 {
			t.Errorf("inbox = %+v, %v", page, err)
		}
		_ = s.Close()
	}
}

// TestOpenConcurrently opens one new database from several stores at once, as `serve` and `agent add` may.
func TestOpenConcurrently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ct.db")
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Go(func() {
			<-start
			s, err := Open(path)
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			if _, err := s.Agents(context.Background(), true); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var applied, distinct int
	if err := s.db.QueryRow(`SELECT COUNT(*), COUNT(DISTINCT version_id) FROM goose_db_version`).Scan(&applied, &distinct); err != nil || applied != distinct || applied < 2 {
		t.Errorf("migrations recorded %d times for %d versions, %v", applied, distinct, err)
	}
}

func TestLastSeen(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	token, err := s.AddAgent(ctx, "a", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := func() *time.Time {
		t.Helper()
		if id, err := s.Authenticate(ctx, token); err != nil || id != "a" {
			t.Fatalf("authenticate: %q %v", id, err)
		}
		list, err := s.AgentStatuses(ctx)
		if err != nil || len(list) != 1 || list[0].LastSeen == nil {
			t.Fatalf("statuses = %+v, %v", list, err)
		}
		return list[0].LastSeen
	}
	set := func(at time.Time) {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE agents SET last_seen_at = ?`, at.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if age := time.Since(*seen()); age > time.Minute {
		t.Fatalf("first request saved %s ago", age)
	}
	fresh := time.Now().Add(-30 * time.Second)
	set(fresh)
	if got := seen(); got.UnixMilli() != fresh.UnixMilli() {
		t.Errorf("rewritten within a minute: %s", got)
	}
	set(time.Now().Add(-2 * time.Minute))
	if age := time.Since(*seen()); age > time.Minute {
		t.Errorf("not refreshed after a minute: %s old", age)
	}
}

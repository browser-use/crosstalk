package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/browser-use/crosstalk/internal/store"
)

// A long message is acknowledged first and answered later, both as replies to it. The broker refuses a key used
// again for a different message, so the prompt names one key for the acknowledgement and another for the answer.
func TestCodexPromptKeysAnAckApartFromTheAnswer(t *testing.T) {
	for _, key := range []string{"idempotency_key set to ack- plus its message id", "idempotency_key set to reply- plus its message id",
		"agent_ack it; hand the work to another Codex thread and end your turn", // so the next message can come
		`send exactly "ACK " plus the id in its last "(Request <id>" line`} {    // the same text each time, so a resend is a retry
		if !strings.Contains(strings.Join(strings.Fields(codexPrompt), " "), key) {
			t.Errorf("codexPrompt does not say %q", key)
		}
	}
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, id := range []string{"boss", "worker"} {
		if _, err := st.AddAgent(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	asked, err := st.Send(ctx, store.SendRequest{Sender: "boss", Recipients: []string{"worker"}, Body: "build it", IdempotencyKey: "a"})
	if err != nil {
		t.Fatal(err)
	}
	reply := func(key, body string) error {
		_, err := st.Send(ctx, store.SendRequest{Sender: "worker", Recipients: []string{"boss"}, Body: body, IdempotencyKey: key + asked.MessageID, ReplyTo: asked.MessageID})
		return err
	}
	for range 2 { // a message delivered again after its acknowledgement is acknowledged again
		if err := reply("ack-", "ACK r1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := reply("reply-", "built"); err != nil {
		t.Fatalf("the answer after an ACK: %v", err)
	}
	if err := reply("reply-", "built again"); !errors.Is(err, store.ErrKeyConflict) {
		t.Fatalf("a second answer under the same key: %v, want the key refused", err)
	}
}

// Codex reads the message JSON as text, so shell redirections in the body reach it byte for byte.
func TestCodexPromptKeepsShellCharacters(t *testing.T) {
	body := "secrets export 2>/dev/null; make >/dev/null 2>&1 < in.txt"
	err := (&codexSession{}).handoffMessage(t.Context(), codexPrompt, store.Message{Body: body}, func(text string) error {
		if !strings.Contains(text, body) {
			t.Errorf("prompt = %q, want the body %q in it unchanged", text, body)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

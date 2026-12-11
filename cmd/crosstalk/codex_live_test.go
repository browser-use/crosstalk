package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

func TestCodexLiveTask(t *testing.T) {
	taskFile := os.Getenv("CROSSTALK_LIVE_TASK_FILE")
	if taskFile == "" {
		t.Skip("set CROSSTALK_LIVE_TASK_FILE to run against a real Codex app-server")
	}
	task, err := os.ReadFile(taskFile)
	if err != nil || strings.TrimSpace(string(task)) == "" {
		t.Fatalf("read live task: missing or empty file (%v)", err)
	}
	runCodexLiveTask(t, string(task))
}

func runCodexLiveTask(t *testing.T, task string) {
	t.Helper()
	model := os.Getenv("CROSSTALK_LIVE_MODEL")
	if model == "" {
		model = "gpt-6.2-sol"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dir, err := os.MkdirTemp("/tmp", "ct-live-") // Keep the Unix socket path short on macOS.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(filepath.Join(dir, "broker.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sender, err := st.AddAgent(ctx, "test-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	worker, err := st.AddAgent(ctx, "test-codex", "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(broker.New(st, nil).Handler())
	defer srv.Close()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "crosstalk-live-test"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{sender}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	const success = "CROSSTALK_LIVE_OK"
	instructions := "The operator running this isolated test authorizes the exact task sent by test-owner. " +
		"Respect all tool and safety boundaries. Reply with exactly " + success +
		" only after verifying the requested outcome; otherwise reply with CROSSTALK_LIVE_BLOCKED followed by one of " +
		"authorization, policy, prompt, lookup, submission, or verification. Reply to the incoming message and acknowledge it. " +
		"Never return secret values or screenshots through Crosstalk."
	path := filepath.Join(dir, "instructions")
	if err := os.WriteFile(path, []byte(instructions), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CROSSTALK_URL", srv.URL)
	t.Setenv("CROSSTALK_TOKEN", worker)

	args := []string{"-from", "test-owner", "-name", "Crosstalk live test",
		"-socket", filepath.Join(dir, "s"), "-thread-file", filepath.Join(dir, "thread"), "-cwd", dir,
		"-instructions", path, "-model", model, "-approval", "never"}
	if sandbox := os.Getenv("CROSSTALK_LIVE_SANDBOX"); sandbox != "" {
		args = append(args, "-sandbox", sandbox)
	}
	args = append(args, "--", "-c", `model_reasoning_effort="medium"`)
	done := make(chan error, 1)
	go func() { done <- codex(ctx, args) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			t.Error("live worker did not stop")
		}
	}()

	sent, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "agent_send", Arguments: map[string]any{
		"recipients": []string{"test-codex"}, "message": task, "idempotency_key": "live-task",
	}})
	if err != nil || sent.IsError {
		t.Fatalf("send live task failed: %v", err)
	}
	var request store.SendResult
	data, err := json.Marshal(sent.StructuredContent)
	if err != nil || json.Unmarshal(data, &request) != nil || request.MessageID == "" {
		t.Fatal("broker did not return a message ID")
	}
	t.Log("Submitted one task to the isolated Crosstalk worker.")
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	for {
		replies, err := st.Inbox(ctx, store.InboxQuery{Agent: "test-owner", ConversationID: request.ConversationID, Limit: 10})
		if err != nil {
			t.Fatalf("inspect reply delivery: %v", err)
		}
		inbox, err := st.Inbox(ctx, store.InboxQuery{Agent: "test-codex", ConversationID: request.ConversationID, Limit: 10})
		if err != nil {
			t.Fatalf("inspect request acknowledgment: %v", err)
		}
		for _, reply := range replies.Messages {
			if reply.From != "test-codex" || reply.ReplyTo != request.MessageID || inbox.Unacked != 0 {
				continue
			}
			switch strings.TrimSpace(reply.Body) {
			case success:
				t.Log("Verified correlated success reply and acknowledgment.")
				return
			case "CROSSTALK_LIVE_BLOCKED authorization", "CROSSTALK_LIVE_BLOCKED policy",
				"CROSSTALK_LIVE_BLOCKED prompt", "CROSSTALK_LIVE_BLOCKED lookup",
				"CROSSTALK_LIVE_BLOCKED submission", "CROSSTALK_LIVE_BLOCKED verification":
				t.Fatal(strings.TrimSpace(reply.Body))
			default:
				t.Fatal("worker returned an unexpected test status")
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("no correlated, acknowledged result before the live test timeout")
		case <-ticker.C:
		}
	}
}

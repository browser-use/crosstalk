package broker_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

type env struct {
	t      *testing.T
	db     string
	st     *store.Store
	srv    *httptest.Server
	tokens map[string]string
}

func newEnv(t *testing.T, agents ...string) *env {
	e := &env{t: t, db: filepath.Join(t.TempDir(), "ct.db"), tokens: map[string]string{}}
	e.start()
	for _, a := range agents {
		tok, err := e.st.AddAgent(context.Background(), a, "test agent "+a)
		if err != nil {
			t.Fatal(err)
		}
		e.tokens[a] = tok
	}
	return e
}

func (e *env) start() {
	st, err := store.Open(e.db)
	if err != nil {
		e.t.Fatal(err)
	}
	e.st, e.srv = st, httptest.NewServer(broker.New(st, nil).Handler())
}

// restart stops the broker and opens the same database again, as a process restart would.
func (e *env) restart() {
	e.srv.Close()
	if err := e.st.Close(); err != nil {
		e.t.Fatal(err)
	}
	e.start()
}

func (e *env) close() { e.srv.Close(); _ = e.st.Close() }

func (e *env) client(agent string) *mcp.ClientSession {
	e.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: agent, Version: "test"}, nil)
	s, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   e.srv.URL + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{e.tokens[agent], http.DefaultTransport}},
	}, nil)
	if err != nil {
		e.t.Fatalf("connect %s: %v", agent, err)
	}
	e.t.Cleanup(func() { _ = s.Close() })
	return s
}

func call[T any](t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) (T, string) {
	t.Helper()
	var out T
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if res.IsError {
		return out, res.Content[0].(*mcp.TextContent).Text
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: decode %s: %v", tool, raw, err)
	}
	return out, ""
}

func mustCall[T any](t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) T {
	t.Helper()
	out, errText := call[T](t, s, tool, args)
	if errText != "" {
		t.Fatalf("%s: tool error: %s", tool, errText)
	}
	return out
}

func ids(page store.InboxPage) []string {
	var out []string
	for _, m := range page.Messages {
		out = append(out, m.ID)
	}
	return out
}

// TestAcceptance is the brief's scenario with three MCP clients over Streamable HTTP.
func TestAcceptance(t *testing.T) {
	e := newEnv(t, "alice", "bob", "carol")
	defer e.close()
	alice, bob, carol := e.client("alice"), e.client("bob"), e.client("carol")

	list := mustCall[struct {
		You    string        `json:"you"`
		Agents []store.Agent `json:"agents"`
	}](t, bob, "agent_list", nil)
	if list.You != "bob" || len(list.Agents) != 3 {
		t.Fatalf("agent_list = %+v", list)
	}

	// One message to two recipients.
	sent := mustCall[store.SendResult](t, alice, "agent_send", map[string]any{
		"recipients": []string{"bob", "carol"}, "message": "status?", "idempotency_key": "k1"})
	if sent.MessageID == "" || sent.ConversationID == "" || !slices.Equal(sent.Recipients, []string{"bob", "carol"}) {
		t.Fatalf("send = %+v", sent)
	}

	// A retried send makes no duplicate.
	again := mustCall[store.SendResult](t, alice, "agent_send", map[string]any{
		"recipients": []string{"carol", "bob"}, "message": "status?", "idempotency_key": "k1"})
	if again.MessageID != sent.MessageID || !again.Duplicate {
		t.Fatalf("retry = %+v, want the original %s", again, sent.MessageID)
	}
	if _, errText := call[store.SendResult](t, alice, "agent_send", map[string]any{
		"recipients": []string{"bob"}, "message": "different", "idempotency_key": "k1"}); !strings.Contains(errText, "idempotency key") {
		t.Fatalf("reused key with other content: %q", errText)
	}

	// Both reply; the replies join the same conversation.
	for _, s := range []*mcp.ClientSession{bob, carol} {
		in := mustCall[store.InboxPage](t, s, "agent_inbox", nil)
		if len(in.Messages) != 1 || in.Messages[0].ID != sent.MessageID || in.Messages[0].From != "alice" {
			t.Fatalf("inbox = %+v", in)
		}
		r := mustCall[store.SendResult](t, s, "agent_send", map[string]any{
			"recipients": []string{"alice"}, "message": "fine", "idempotency_key": "reply-1", "reply_to": sent.MessageID})
		if r.ConversationID != sent.ConversationID {
			t.Fatalf("reply conversation %s, want %s", r.ConversationID, sent.ConversationID)
		}
	}

	// Each inbox shows only its own messages.
	aliceIn := mustCall[store.InboxPage](t, alice, "agent_inbox", map[string]any{"conversation_id": sent.ConversationID})
	if len(aliceIn.Messages) != 2 || aliceIn.Messages[0].From != "bob" || aliceIn.Messages[1].From != "carol" {
		t.Fatalf("alice inbox = %+v", aliceIn)
	}
	for _, m := range aliceIn.Messages {
		if m.ReplyTo != sent.MessageID {
			t.Fatalf("reply_to = %q", m.ReplyTo)
		}
	}
	if bobIn := mustCall[store.InboxPage](t, bob, "agent_inbox", nil); len(bobIn.Messages) != 1 {
		t.Fatalf("bob sees %d messages, want only alice's", len(bobIn.Messages))
	}

	// Acks are per recipient: bob acks, carol keeps hers.
	ack := mustCall[store.AckResult](t, bob, "agent_ack", map[string]any{"message_ids": []string{sent.MessageID, aliceIn.Messages[0].ID}})
	if len(ack.Acked) != 1 || len(ack.Unknown) != 1 {
		t.Fatalf("ack = %+v (bob may only ack his own copy)", ack)
	}

	// After a restart, unacked messages remain and acks persist.
	e.restart()
	bob, carol = e.client("bob"), e.client("carol")
	if in := mustCall[store.InboxPage](t, bob, "agent_inbox", nil); len(in.Messages) != 0 || in.Unacked != 0 {
		t.Fatalf("bob after restart = %+v, want his ack kept", in)
	}
	if in := mustCall[store.InboxPage](t, bob, "agent_inbox", map[string]any{"include_acked": true}); len(in.Messages) != 1 || !in.Messages[0].Acked {
		t.Fatalf("bob include_acked after restart = %+v", in)
	}
	if in := mustCall[store.InboxPage](t, carol, "agent_inbox", nil); !slices.Equal(ids(in), []string{sent.MessageID}) || in.Unacked != 1 {
		t.Fatalf("carol after restart = %+v, want her unacked message", in)
	}
	// The retry key still holds after a restart.
	alice = e.client("alice")
	if r := mustCall[store.SendResult](t, alice, "agent_send", map[string]any{
		"recipients": []string{"bob", "carol"}, "message": "status?", "idempotency_key": "k1"}); r.MessageID != sent.MessageID {
		t.Fatalf("retry after restart = %+v", r)
	}

	// Only the sender withdraws a message, and then no recipient that has not acked it gets it again.
	if w := mustCall[store.WithdrawResult](t, carol, "agent_withdraw", map[string]any{"message_ids": []string{sent.MessageID}}); len(w.Withdrawn) != 0 {
		t.Fatalf("carol withdrew alice's message: %+v", w)
	}
	if w := mustCall[store.WithdrawResult](t, alice, "agent_withdraw", map[string]any{"message_ids": []string{sent.MessageID}}); !slices.Equal(w.Withdrawn, []string{sent.MessageID}) {
		t.Fatalf("withdraw = %+v, want %s", w, sent.MessageID)
	}
	if in := mustCall[store.InboxPage](t, carol, "agent_inbox", nil); len(in.Messages) != 0 || in.Unacked != 0 {
		t.Fatalf("carol after the withdraw = %+v, want nothing left", in)
	}
}

func TestAuth(t *testing.T) {
	e := newEnv(t, "alice")
	defer e.close()
	for _, h := range []string{"", "Bearer nope"} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/mcp", strings.NewReader(`{}`))
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth %q: status %d", h, resp.StatusCode)
		}
	}
	if err := e.st.DisableAgent(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+e.tokens["alice"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled agent: status %d", resp.StatusCode)
	}
}

// readEvents returns the messages on an events stream until want have arrived.
func readEvents(t *testing.T, sc *bufio.Scanner, want int) []store.Message {
	t.Helper()
	var out []store.Message
	for len(out) < want && sc.Scan() {
		if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			var m store.Message
			if err := json.Unmarshal([]byte(data), &m); err != nil {
				t.Error(err) // may run off the test goroutine
				return out
			}
			out = append(out, m)
		}
	}
	return out
}

func TestEventsStream(t *testing.T) {
	e := newEnv(t, "alice", "bob")
	defer e.close()
	alice := e.client("alice")
	first := mustCall[store.SendResult](t, alice, "agent_send", map[string]any{
		"recipients": []string{"bob"}, "message": "before", "idempotency_key": "e1"})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.srv.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "bearer  "+e.tokens["bob"]) // any case and spacing, as the middleware accepts
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	// The backlog first, then a live message pushed as it is sent.
	sc := bufio.NewScanner(resp.Body)
	if got := readEvents(t, sc, 1); len(got) != 1 || got[0].ID != first.MessageID {
		t.Fatalf("backlog = %+v", got)
	}
	done := make(chan []store.Message, 1)
	go func() { done <- readEvents(t, sc, 1) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	mustCall[store.SendResult](t, alice, "agent_send", map[string]any{
		"recipients": []string{"bob"}, "message": "live", "idempotency_key": "e2"})
	select {
	case got := <-done:
		if len(got) != 1 || got[0].Body != "live" || time.Since(start) > 2*time.Second {
			t.Fatalf("live = %+v after %v", got, time.Since(start))
		}
	case <-ctx.Done():
		t.Fatal("no live event")
	}
}

func TestPolicy(t *testing.T) {
	e := newEnv(t)
	defer e.close()
	e.srv.Close()
	e.srv = httptest.NewServer(broker.New(e.st, &broker.Policy{Allow: map[string][]string{"alice": {"bob"}, "*": {"alice"}}}).Handler())
	for _, a := range []string{"alice", "bob", "carol"} {
		tok, err := e.st.AddAgent(context.Background(), a, "")
		if err != nil {
			t.Fatal(err)
		}
		e.tokens[a] = tok
	}
	alice, bob := e.client("alice"), e.client("bob")
	if _, errText := call[store.SendResult](t, alice, "agent_send", map[string]any{"recipients": []string{"bob", "carol"}, "message": "x", "idempotency_key": "p1"}); !strings.Contains(errText, `may not message "carol"`) {
		t.Fatalf("alice to carol: %q", errText)
	}
	mustCall[store.SendResult](t, alice, "agent_send", map[string]any{"recipients": []string{"bob"}, "message": "x", "idempotency_key": "p2"})
	mustCall[store.SendResult](t, bob, "agent_send", map[string]any{"recipients": []string{"alice"}, "message": "x", "idempotency_key": "p3"})
	if _, errText := call[store.SendResult](t, bob, "agent_send", map[string]any{"recipients": []string{"carol"}, "message": "x", "idempotency_key": "p4"}); errText == "" {
		t.Fatal("bob may not message carol")
	}
	list := mustCall[struct {
		Agents []struct {
			ID         string `json:"id"`
			CanMessage bool   `json:"can_message"`
		} `json:"agents"`
	}](t, alice, "agent_list", nil)
	for _, a := range list.Agents {
		if a.CanMessage != (a.ID == "bob" || a.ID == "alice") {
			t.Fatalf("alice can_message %s = %v", a.ID, a.CanMessage)
		}
	}
}

func TestLoadPolicy(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	_ = os.WriteFile(good, []byte(`{"allow": {"a": ["b"], "*": ["ops"]}}`), 0o600)
	p, err := broker.LoadPolicy(good)
	if err != nil || !p.Allows("a", "b") || !p.Allows("x", "ops") || p.Allows("a", "c") {
		t.Fatalf("policy %+v %v", p, err)
	}
	two := filepath.Join(dir, "two.json")
	_ = os.WriteFile(two, []byte(`{"allow": {"a": ["*"]}} {"allow": {}}`), 0o600)
	if _, err := broker.LoadPolicy(two); err == nil {
		t.Fatal("a second JSON value was ignored")
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"allow": {"Bad ID": ["b"]}}`), 0o600)
	if _, err := broker.LoadPolicy(bad); err == nil {
		t.Fatal("bad agent id accepted")
	}
}

// Behind a reverse proxy on the same host, requests arrive from localhost with the public Host name.
func TestProxiedHost(t *testing.T) {
	e := newEnv(t, "alice")
	defer e.close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	req.Host = "crosstalk.example.com"
	req.Header.Set("Authorization", "Bearer "+e.tokens["alice"])
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "agent_send") {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

// Rotating or disabling a token ends a stream opened with it, before anything more is sent.
func TestStreamEndsOnRotation(t *testing.T) {
	e := newEnv(t, "alice", "bob")
	defer e.close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.srv.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+e.tokens["bob"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := e.st.RotateToken(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	mustCall[store.SendResult](t, e.client("alice"), "agent_send", map[string]any{
		"recipients": []string{"bob"}, "message": "secret after rotation", "idempotency_key": "r1"})
	body, err := io.ReadAll(resp.Body) // ends when the broker closes the stream
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "secret after rotation") {
		t.Fatalf("revoked stream received: %s", body)
	}
}

func TestEventsBadCursor(t *testing.T) {
	e := newEnv(t, "bob")
	defer e.close()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/events?after=abc", nil)
	req.Header.Set("Authorization", "Bearer "+e.tokens["bob"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("after=abc: status %d", resp.StatusCode)
	}
}

// TestAgentStatus checks GET /v1/agents: what it reports, and who may read it.
func TestAgentStatus(t *testing.T) {
	e := newEnv(t, "alice", "bob", "gone")
	defer e.close()
	if err := e.st.DisableAgent(context.Background(), "gone"); err != nil {
		t.Fatal(err)
	}
	get := func(url, token string) (int, map[string]store.AgentStatus) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, url+"/v1/agents", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Agents []store.AgentStatus `json:"agents"`
		}
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Fatal(err)
			}
		}
		by := map[string]store.AgentStatus{}
		for _, a := range out.Agents {
			by[a.ID] = a
		}
		return resp.StatusCode, by
	}

	if code, _ := get(e.srv.URL, "ctk_wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d, want 401", code)
	}
	if code, _ := get(e.srv.URL, e.tokens["gone"]); code != http.StatusUnauthorized {
		t.Fatalf("disabled agent: %d, want 401", code)
	}
	code, by := get(e.srv.URL, e.tokens["alice"])
	if code != http.StatusOK || len(by) != 2 {
		t.Fatalf("status = %d %+v, want alice and bob", code, by)
	}
	if a, b := by["alice"], by["bob"]; a.LastSeen == nil || time.Since(*a.LastSeen) > time.Minute || a.Online || b.LastSeen != nil || b.Description != "test agent bob" {
		t.Fatalf("before any traffic: alice %+v bob %+v", a, b)
	}

	// Two messages to bob, one acked, one answered.
	alice, bob := e.client("alice"), e.client("bob")
	var sent []string
	for _, k := range []string{"1", "2"} {
		sent = append(sent, mustCall[store.SendResult](t, alice, "agent_send", map[string]any{
			"recipients": []string{"bob"}, "message": "hi", "idempotency_key": k}).MessageID)
	}
	mustCall[store.AckResult](t, bob, "agent_ack", map[string]any{"message_ids": sent[:1]})
	mustCall[store.SendResult](t, bob, "agent_send", map[string]any{
		"recipients": []string{"alice"}, "message": "yo", "idempotency_key": "1", "reply_to": sent[0]})

	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.srv.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+e.tokens["bob"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, by = get(e.srv.URL, e.tokens["alice"])
	if a := by["alice"]; a.Sent != 2 || a.Received != 1 || a.Unacked != 1 || a.Online {
		t.Errorf("alice = %+v", a)
	}
	if b := by["bob"]; b.Sent != 1 || b.Received != 2 || b.Unacked != 1 || !b.Online || b.LastSeen == nil {
		t.Errorf("bob = %+v", b)
	}
	hangUp()
	for deadline := time.Now().Add(5 * time.Second); by["bob"].Online; _, by = get(e.srv.URL, e.tokens["alice"]) {
		if time.Now().After(deadline) {
			t.Fatal("bob still online after hanging up")
		}
		time.Sleep(10 * time.Millisecond)
	}

	limited := broker.New(e.st, nil)
	limited.StatusAgents = []string{"alice"}
	srv := httptest.NewServer(limited.Handler())
	defer srv.Close()
	if code, _ := get(srv.URL, e.tokens["alice"]); code != http.StatusOK {
		t.Errorf("named agent: %d, want 200", code)
	}
	if code, _ := get(srv.URL, e.tokens["bob"]); code != http.StatusForbidden {
		t.Errorf("other agent: %d, want 403", code)
	}
}

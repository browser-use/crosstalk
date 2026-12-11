package broker_test

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

func safetyRequest(handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	return safetyRequestBody(handler, method, path, token, strings.NewReader(body))
}

func safetyRequestBody(handler http.Handler, method, path, token string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if path == "/mcp" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	}
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	return resp
}

func safetyTool(handler http.Handler, token, name, args string) *httptest.ResponseRecorder {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	return safetyRequest(handler, "POST", "/mcp", token, body)
}

func requireStatus(t *testing.T, response *httptest.ResponseRecorder, status int) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("got status %d, want %d: %s", response.Code, status, response.Body)
	}
}

func TestAuditRecordsHandlerPanic(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	token, err := st.AddAgent(ctx, "desk", "")
	if err != nil {
		t.Fatal(err)
	}
	body := &hookedBody{Reader: strings.NewReader("{}"), onRead: func() { panic(http.ErrAbortHandler) }}
	func() {
		defer func() {
			if got := recover(); got != http.ErrAbortHandler {
				t.Errorf("recovered %v, want %v", got, http.ErrAbortHandler)
			}
		}()
		safetyRequestBody(broker.New(st, nil).Handler(), http.MethodPost, "/v1/token", token, body)
	}()
	rows, err := st.Audit(ctx, 0, time.Time{}, 10)
	if err != nil || len(rows) != 1 || rows[0].Agent != "desk" || rows[0].Status != http.StatusInternalServerError {
		t.Fatalf("audit rows = %+v, err = %v; want one 500 for desk", rows, err)
	}
}

type closingStream struct {
	*httptest.ResponseRecorder
	cancel  context.CancelFunc
	flushes int
}

func (stream *closingStream) Flush() {
	stream.ResponseRecorder.Flush()
	stream.flushes++
	if stream.flushes == 2 {
		stream.cancel()
	}
}

func TestBrokerSafetyAuditLimitsAndSwitch(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ct.db")
	open := func() (*store.Store, http.Handler) {
		t.Helper()
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		b := broker.New(st, nil)
		b.StatusAgents = []string{"ops"}
		b.SendLimits = []store.SendLimit{{Count: 1, Window: time.Hour}}
		return st, b.Handler()
	}
	st, handler := open()
	add := func(id string) string {
		t.Helper()
		token, err := st.AddAgent(ctx, id, "")
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	desk, mac, ops := add("desk"), add("mac"), add("ops")
	first := `{"recipients":["mac"],"message":"secret-body","idempotency_key":"one"}`
	if resp := safetyTool(handler, desk, "agent_send", first); resp.Code != 200 || !strings.Contains(resp.Body.String(), `"message_id"`) {
		t.Fatalf("send: %d %s", resp.Code, resp.Body)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, handler = open()
	defer st.Close()
	if resp := safetyTool(handler, desk, "agent_send", first); !strings.Contains(resp.Body.String(), `"duplicate":true`) {
		t.Fatalf("retry: %d %s", resp.Code, resp.Body)
	}
	second := `{"recipients":["mac"],"message":"another-secret","idempotency_key":"two"}`
	if resp := safetyTool(handler, desk, "agent_send", second); !strings.Contains(resp.Body.String(), "rate limited: 1 sends in the last 1h") {
		t.Fatalf("rate limit: %d %s", resp.Code, resp.Body)
	}
	requireStatus(t, safetyRequest(handler, "GET", "/v1/audit", desk, ""), 403)
	requireStatus(t, safetyRequest(handler, "GET", "/v1/agents", "bad-token", ""), 401)
	requireStatus(t, safetyRequest(handler, "GET", "/healthz", "", ""), 200)
	requireStatus(t, safetyRequest(handler, "GET", "/v1/agents/mac/transcript?limit=3", mac, ""), 200)
	requireStatus(t, safetyRequest(handler, "POST", "/v1/off", desk, ""), 204)
	requireStatus(t, safetyRequest(handler, "POST", "/v1/off", mac, ""), 204)
	if resp := safetyTool(handler, mac, "agent_inbox", `{}`); !strings.Contains(resp.Body.String(), `"messages":[]`) {
		t.Fatalf("off inbox: %d %s", resp.Code, resp.Body)
	}
	if resp := safetyTool(handler, desk, "agent_send", second); !strings.Contains(resp.Body.String(), "crosstalk is switched off by desk at ") {
		t.Fatalf("off send: %d %s", resp.Code, resp.Body)
	}
	requireStatus(t, safetyRequest(handler, "GET", "/v1/agents/mac/transcript", mac, ""), 503)
	requireStatus(t, safetyRequest(handler, "POST", "/v1/on", desk, ""), 404)
	if resp := safetyRequest(handler, "GET", "/v1/agents", ops, ""); resp.Code != 200 || !strings.Contains(resp.Body.String(), `"by":"desk"`) {
		t.Fatalf("off status: %d %s", resp.Code, resp.Body)
	}
	streamCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	stream := &closingStream{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
	req := httptest.NewRequest("GET", "/v1/events", nil).WithContext(streamCtx)
	req.Header.Set("Authorization", "Bearer "+mac)
	handler.ServeHTTP(stream, req)
	if stream.Code != 200 || strings.Contains(stream.Body.String(), "event: message") {
		t.Fatalf("off events: %d %s", stream.Code, stream.Body)
	}
	response := safetyRequest(handler, "GET", "/v1/audit?limit=500", ops, "")
	requireStatus(t, response, 200)
	var page struct {
		Entries []store.AuditEntry `json:"entries"`
		Next    int64              `json:"next"`
		Off     *store.OffState    `json:"off"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Entries) != 14 || page.Off == nil || page.Off.By != "desk" {
		t.Fatalf("audit: %s (%v)", response.Body, err)
	}
	checks := []struct {
		index     int
		op, agent string
		status    int64
		detail    string
	}{
		{0, "agent_send", "desk", 200, "recipients=mac message_id=m_"},
		{2, "agent_send", "desk", 429, "recipients=mac"},
		{3, "GET /v1/audit", "desk", 403, ""},
		{4, "auth", "", 401, ""},
		{5, "GET /v1/agents/{id}/transcript", "mac", 200, "agent=mac limit=3"},
		{13, "GET /v1/events", "mac", 200, ""},
	}
	for _, check := range checks {
		entry := page.Entries[check.index]
		if entry.Op != check.op || entry.Agent != check.agent || entry.Status != check.status || !strings.Contains(entry.Detail, check.detail) {
			t.Errorf("audit row %d: %+v, want %+v", check.index, entry, check)
		}
	}
	if page.Next != page.Entries[len(page.Entries)-1].Seq || strings.Contains(response.Body.String(), "secret-") || strings.Contains(response.Body.String(), desk) {
		t.Fatalf("bad cursor or leaked detail: %s", response.Body)
	}
	if err := st.SwitchOn(ctx); err != nil {
		t.Fatal(err)
	}
	if resp := safetyTool(handler, mac, "agent_inbox", `{}`); !strings.Contains(resp.Body.String(), "secret-body") {
		t.Fatalf("resumed inbox: %d %s", resp.Code, resp.Body)
	}
}

func TestRefusedReplyNotice(t *testing.T) {
	for _, test := range []struct {
		name, reason string
		allowed      int
		limits       []store.SendLimit
	}{
		{name: "loop", reason: "loop guard", allowed: 5},
		{name: "fuse", reason: "rate limited", allowed: 1, limits: []store.SendLimit{{Count: 1, Window: time.Hour}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), "ct.db")
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			var token string
			for _, id := range []string{"desk", "mac", "other"} {
				agentToken, err := st.AddAgent(ctx, id, "")
				if err != nil {
					t.Fatal(err)
				}
				if id == "mac" {
					token = agentToken
				}
			}
			parent, err := st.Send(ctx, store.SendRequest{Sender: "desk", Recipients: []string{"mac"}, Body: "request", IdempotencyKey: "request"})
			if err != nil {
				t.Fatal(err)
			}
			handler := func() http.Handler {
				b := broker.New(st, nil)
				b.SendLimits = test.limits
				return b.Handler()
			}
			active := handler()
			for index := range test.allowed {
				args := fmt.Sprintf(`{"recipients":["other"],"message":"repeated reply","idempotency_key":"reply-%d"}`, index)
				if resp := safetyTool(active, token, "agent_send", args); !strings.Contains(resp.Body.String(), `"message_id"`) {
					t.Fatalf("send %d: %s", index, resp.Body)
				}
			}
			refused := fmt.Sprintf(`{"recipients":["other"],"message":"repeated reply","idempotency_key":"refused","reply_to":%q}`, parent.MessageID)
			checkRefusal := func() {
				t.Helper()
				resp := safetyTool(active, token, "agent_send", refused)
				if body := resp.Body.String(); !strings.Contains(body, `"isError":true`) || !strings.Contains(body, test.reason) {
					t.Errorf("refusal: %s", body)
				}
			}
			checkRefusal()
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st, err = store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			active = handler()
			checkRefusal()
			page, err := st.Inbox(ctx, store.InboxQuery{Agent: "desk"})
			if err != nil || len(page.Messages) != 1 {
				t.Fatalf("requester inbox: %+v, %v", page, err)
			}
			notice := page.Messages[0]
			if notice.From != "@broker" || notice.ReplyTo != parent.MessageID || notice.ConversationID != parent.ConversationID ||
				!strings.Contains(notice.Body, "reply was refused") || !strings.Contains(notice.Body, test.reason) || strings.Contains(notice.Body, "repeated reply") {
				t.Errorf("notice: %+v", notice)
			}
			page, err = st.Inbox(ctx, store.InboxQuery{Agent: "other"})
			if err != nil || len(page.Messages) != test.allowed {
				t.Errorf("refused reply reached recipient: %+v, %v", page, err)
			}
			audit, err := st.Audit(ctx, 0, time.Time{}, 20)
			if err != nil || len(audit) != test.allowed+2 {
				t.Fatalf("refusal audit: %+v, %v", audit, err)
			}
			for _, entry := range audit[test.allowed:] {
				if entry.Status != 429 || !strings.Contains(entry.Detail, test.reason) {
					t.Errorf("refusal audit entry: %+v", entry)
				}
			}
		})
	}
}

func TestBrokerTokenRotationAndTTL(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	desk, err := st.AddAgent(ctx, "desk", "")
	if err != nil {
		t.Fatal(err)
	}
	ops, err := st.AddAgent(ctx, "ops", "")
	if err != nil {
		t.Fatal(err)
	}
	b := broker.New(st, nil)
	b.TTLAgents, b.TokenTTL = []string{"desk"}, time.Hour
	handler := b.Handler()
	request := func(old, replacement string) *httptest.ResponseRecorder {
		return safetyRequest(handler, "POST", "/v1/token", old, `{"token_sha256":"`+hex.EncodeToString(store.HashToken(replacement))+`"}`)
	}
	fresh := store.NewToken()
	requireStatus(t, request(desk, ops), 409)
	requireStatus(t, request(desk, fresh), 204)
	requireStatus(t, request(desk, store.NewToken()), 401)
	requireStatus(t, safetyRequest(handler, "GET", "/v1/agents", fresh, ""), 200)
	b.TokenTTL = time.Nanosecond
	time.Sleep(time.Millisecond)
	requireStatus(t, safetyRequest(handler, "GET", "/v1/agents", fresh, ""), 401)
	requireStatus(t, safetyRequest(handler, "GET", "/v1/agents", ops, ""), 200)
}

type hookedBody struct {
	io.Reader
	onRead func()
}

func (body *hookedBody) Read(buffer []byte) (int, error) {
	if body.onRead != nil {
		body.onRead()
		body.onRead = nil
	}
	return body.Reader.Read(buffer)
}

func TestTokenExpiresWhileReadingRenewal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ct.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old, err := st.AddAgent(t.Context(), "desk", "")
	if err != nil {
		t.Fatal(err)
	}
	sqlite, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlite.Close()
	b := broker.New(st, nil)
	b.TokenTTL, b.TTLAgents = time.Hour, []string{"desk"}
	var read bool
	newHash := hex.EncodeToString(store.HashToken(store.NewToken()))
	body := &hookedBody{Reader: strings.NewReader(`{"token_sha256":"` + newHash + `"}`), onRead: func() {
		read = true
		if _, err := sqlite.ExecContext(t.Context(), `UPDATE agents SET token_set_at = 0 WHERE id = 'desk'`); err != nil {
			t.Fatal(err)
		}
	}}
	requireStatus(t, safetyRequestBody(b.Handler(), "POST", "/v1/token", old, body), http.StatusUnauthorized)
	if !read {
		t.Fatal("token was not accepted before reading the body")
	}
	if agent, err := st.Authenticate(t.Context(), old); err != nil || agent != "desk" {
		t.Fatalf("original token changed: %q, %v", agent, err)
	}
}

func TestTokenRotatesWhileReadingAgentWrite(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	desk, err := st.AddAgent(ctx, "desk", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAgent(ctx, "mac", ""); err != nil {
		t.Fatal(err)
	}
	sent, err := st.Send(ctx, store.SendRequest{Sender: "mac", Recipients: []string{"desk"}, Body: "ack target", IdempotencyKey: "target"})
	if err != nil {
		t.Fatal(err)
	}
	handler := broker.New(st, nil).Handler()
	for _, test := range []struct{ name, path, args string }{
		{"agent_send", "/mcp", `{"recipients":["mac"],"message":"stale","idempotency_key":"stale"}`},
		{"agent_ack", "/mcp", `{"message_ids":["` + sent.MessageID + `"]}`},
		{"transcript", "/v1/transcript", `{"entries":[{"id":"stale","kind":"turn","status":"running"}]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := test.args
			if test.path == "/mcp" {
				payload = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + test.name + `","arguments":` + test.args + `}}`
			}
			var fresh string
			body := &hookedBody{Reader: strings.NewReader(payload), onRead: func() {
				var err error
				fresh, err = st.RotateToken(ctx, "desk")
				if err != nil {
					t.Fatal(err)
				}
			}}
			resp := safetyRequestBody(handler, "POST", test.path, desk, body)
			if fresh == "" {
				t.Fatal("request body was not read")
			}
			desk = fresh
			if test.path == "/mcp" {
				if !strings.Contains(resp.Body.String(), `"isError":true`) || !strings.Contains(resp.Body.String(), store.ErrUnauthorized.Error()) {
					t.Fatalf("stale tool call: %d %s", resp.Code, resp.Body)
				}
			} else {
				requireStatus(t, resp, http.StatusUnauthorized)
			}
		})
	}
	if page, err := st.Inbox(ctx, store.InboxQuery{Agent: "mac"}); err != nil || len(page.Messages) != 0 {
		t.Fatalf("stale send delivered: %+v, %v", page, err)
	}
	if page, err := st.Inbox(ctx, store.InboxQuery{Agent: "desk"}); err != nil || len(page.Messages) != 1 {
		t.Fatalf("stale ack changed inbox: %+v, %v", page, err)
	}
	if page, err := st.Transcript(ctx, store.TranscriptQuery{Agent: "desk"}); err != nil || len(page.Entries) != 0 {
		t.Fatalf("stale transcript stored: %+v, %v", page, err)
	}
	if result, err := st.Send(ctx, store.SendRequest{Sender: "desk", Recipients: []string{"mac"}, Body: "stale", IdempotencyKey: "stale"}); err != nil || result.Duplicate {
		t.Fatalf("stale send reserved the key: %+v, %v", result, err)
	}
}

type switchStream struct {
	*httptest.ResponseRecorder
	onMessage func()
}

func (stream *switchStream) Write(raw []byte) (int, error) {
	count, err := stream.ResponseRecorder.Write(raw)
	if stream.onMessage != nil && strings.Contains(string(raw), "event: message") {
		stream.onMessage()
		stream.onMessage = nil
	}
	return count, err
}

func TestEventsCloseWhenSwitchedOffDuringDelivery(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	token, err := st.AddAgent(ctx, "desk", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"first", "second"} {
		if _, err := st.Send(ctx, store.SendRequest{Sender: "desk", Recipients: []string{"desk"}, Body: body, IdempotencyKey: body}); err != nil {
			t.Fatal(err)
		}
	}
	stream := &switchStream{ResponseRecorder: httptest.NewRecorder(), onMessage: func() {
		if err := st.SwitchOff(ctx, "local CLI"); err != nil {
			t.Fatal(err)
		}
	}}
	streamCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(streamCtx, "GET", "/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	broker.New(st, nil).Handler().ServeHTTP(stream, req)
	if streamCtx.Err() != nil || strings.Count(stream.Body.String(), "event: message") != 1 || !strings.Contains(stream.Body.String(), `"body":"first"`) {
		t.Fatalf("stream did not close after the first message: %v, %s", streamCtx.Err(), stream.Body)
	}
}

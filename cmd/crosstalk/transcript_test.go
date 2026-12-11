package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
	"github.com/browser-use/crosstalk/internal/transcript"
)

var separator = regexp.MustCompile(` *\| *`)

func TestCodexItemEntries(t *testing.T) {
	prompt, _ := json.Marshal(codexPrompt + `{"id":"m_1","from":"ops","body":"Please look"}`)
	for _, c := range []struct {
		item    string
		started bool
		want    string // kind status name | from message_id | input | text; empty: not shown
	}{
		{`{"type":"userMessage","content":[{"type":"text","text":` + string(prompt) + `}]}`, false, "message completed | ops m_1 || Please look"},
		{`{"type":"userMessage","content":[{"type":"text","text":"typed here"},{"type":"localImage","path":"/x"}]}`, false, "message completed | || typed here\n[localImage]"},
		{`{"type":"userMessage","content":[]}`, true, ""},
		{`{"type":"agentMessage","text":"Done."}`, false, "agent completed | || Done."},
		{`{"type":"agentMessage","text":""}`, true, ""},
		{`{"type":"reasoning","content":["x"],"summary":["y"]}`, false, ""},
		{`{"type":"commandExecution","command":"false","status":"failed","aggregatedOutput":"no\n","exitCode":1,"durationMs":5}`, false, "tool failed shell | | false | no\n[exit 1]"},
		{`{"type":"commandExecution","command":"sleep 9","status":"inProgress","aggregatedOutput":null}`, true, "tool running shell | | sleep 9 | "},
		{`{"type":"fileChange","status":"completed","changes":[{"path":"a.go","kind":{"type":"update"},"diff":"@@"}]}`, false, "tool completed edit | | update a.go | "},
		{`{"type":"mcpToolCall","server":"crosstalk","tool":"agent_send","status":"completed","arguments":{"message":"hi"},"result":{"content":[{"type":"text","text":"ok"},{"type":"image"}]}}`, false, `tool completed crosstalk.agent_send | | {"message":"hi"} | ok` + "\n[image]"},
		{`{"type":"mcpToolCall","server":"s","tool":"type_text","status":"completed","arguments":{"text":"hunter2"},"result":{"content":[{"type":"text","text":"typed hunter2"}]}}`, false, `tool completed s.type_text | | {"text":"[typed text]"} | `},
		{`{"type":"mcpToolCall","server":"s","tool":"t","status":"failed","arguments":{},"error":{"message":"boom"}}`, false, "tool failed s.t | | {} | boom"},
		{`{"type":"dynamicToolCall","namespace":null,"tool":"t","status":"completed","arguments":"x","contentItems":[{"type":"inputText","text":"y"}]}`, false, "tool completed t | | x | y"},
		{`{"type":"functionCallOutput","name":"f","output":"o"}`, false, "tool completed f | || o"},
		{`{"type":"collabAgentToolCall","tool":"spawnAgent","prompt":"go","status":"completed"}`, false, "tool completed agent.spawnAgent | | go | "},
		{`{"type":"webSearch","query":"q","action":{"type":"search"}}`, false, "tool completed web_search | | q | "},
		{`{"type":"somethingNew","payload":"not shown"}`, false, "tool completed somethingNew | || "},
	} {
		var i codexItem
		if err := json.Unmarshal([]byte(c.item), &i); err != nil {
			t.Errorf("%s: %v", c.item, err)
			continue
		}
		var e transcript.Entry
		got := ""
		if i.entry(&e, c.started) {
			got = strings.TrimSpace(e.Kind+" "+e.Status+" "+e.Name) + " | " + strings.TrimLeft(e.From+" "+e.MessageID, " ") + " | " + e.Input + " | " + e.Text
		}
		norm := func(s string) string { return separator.ReplaceAllString(s, "|") }
		if norm(got) != norm(c.want) {
			t.Errorf("%s\n got %q\nwant %q", c.item, got, c.want)
		}
	}
}

// The recorder keeps entries in order while the broker is away, masks its own token, closes a turn the app-server left
// open, and reports the rest when it stops.
func TestRecorder(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/ct.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	token, err := st.AddAgent(t.Context(), "worker", "")
	if err != nil {
		t.Fatal(err)
	}
	var away atomic.Bool
	away.Store(true)
	var refused atomic.Int32
	h := broker.New(st, nil).Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if away.Load() {
			refused.Add(1)
			http.Error(w, "away", http.StatusBadGateway)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	w := &waiter{base: srv.URL, token: token, headers: http.Header{"X-Proxy": {"Bearer plainwordsecret"}}, client: newHTTPClient()}
	r := newRecorder(w)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.run(ctx) }()
	note := func(method, params string) { r.notification(method, json.RawMessage(params)) }
	note("turn/started", `{"threadId":"th","turn":{"id":"t1","status":"inProgress"}}`)
	note("item/agentMessage/delta", `{"threadId":"th"}`)
	note("item/started", `{"threadId":"th","turnId":"t1","item":{"id":"c","type":"commandExecution","command":"env","status":"inProgress"}}`)
	note("item/completed", `{"threadId":"th","turnId":"t1","completedAtMs":1700000000000,"item":{"id":"c","type":"commandExecution","command":"env","status":"completed","aggregatedOutput":"A=`+token+` plainwordsecret"}}`)
	note("error", `{"threadId":"th","turnId":"t1","willRetry":true,"error":{"message":"overloaded"}}`)
	note("turn/completed", `{"threadId":"th","turn":{"id":"t1","status":"failed","error":{"message":"gave up"}}}`)
	r.lost() // no turn is open
	for refused.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	away.Store(false)
	page := func() (p store.TranscriptPage) {
		p, err := st.Transcript(t.Context(), store.TranscriptQuery{Agent: "worker"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for deadline := time.Now().Add(10 * time.Second); len(page().Entries) < 5; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not reported after the broker came back")
		}
	}
	note("turn/started", `{"threadId":"th","turn":{"id":"t2"}}`)
	r.lost()
	stop()
	<-done
	var got []string
	for _, e := range page().Entries {
		got = append(got, e.Kind+" "+e.Status+" "+e.TurnID+" "+e.Text)
	}
	want := []string{"turn running t1 ", "tool running t1 ", "tool completed t1 A=[secret] [secret]", "error retrying t1 overloaded",
		"turn failed t1 gave up", "turn running t2 ", "turn interrupted t2 the connection to Codex closed"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

// Too many waiting notifications, or too many bytes, drop the oldest; nothing is read or masked until it is sent.
func TestRecorderBound(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var in struct{ Entries []transcript.Entry }
		_ = json.NewDecoder(r.Body).Decode(&in)
		for _, e := range in.Entries {
			got = append(got, e.ID)
		}
	}))
	defer srv.Close()
	r := newRecorder(&waiter{base: srv.URL, client: newHTTPClient()})
	turn := func(id string) { r.notification("turn/started", json.RawMessage(`{"turn":{"id":"`+id+`"}}`)) }
	for i := range maxPending + 10 {
		turn(fmt.Sprint(i))
	}
	if err := r.flush(t.Context()); err != nil || len(got) != maxPending || got[0] != "10" || got[maxPending-1] != fmt.Sprint(maxPending+9) || r.size != 0 {
		t.Fatalf("%v, sent %d, %d bytes left", err, len(got), r.size)
	}
	for range 100 {
		r.notification("turn/started", json.RawMessage(strings.Repeat("x", 1<<20)))
	}
	if r.size > maxSize || len(r.pending) != maxSize>>20 {
		t.Errorf("%d bytes in %d wait", r.size, len(r.pending))
	}
}

// What the broker refuses is sent again in halves, so only the bad entry is lost.
func TestRecorderBadEntry(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Entries []transcript.Entry }
		_ = json.NewDecoder(r.Body).Decode(&in)
		for _, e := range in.Entries {
			if e.ID == "bad" {
				http.Error(w, "no", http.StatusBadRequest)
				return
			}
		}
		for _, e := range in.Entries {
			got = append(got, e.ID)
		}
	}))
	defer srv.Close()
	r := newRecorder(&waiter{base: srv.URL, client: newHTTPClient()})
	for _, id := range []string{"a", "b", "bad", "c", "d"} {
		r.notification("turn/started", json.RawMessage(`{"turn":{"id":"`+id+`"}}`))
	}
	if err := r.flush(t.Context()); err != nil || strings.Join(got, "") != "abcd" {
		t.Errorf("%v %v", got, err)
	}
}

// Stopping with much to mask still sends what it can in time.
func TestRecorderStopsInTime(t *testing.T) {
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent.Add(1) }))
	defer srv.Close()
	r := newRecorder(&waiter{base: srv.URL, client: newHTTPClient()})
	item, _ := json.Marshal(map[string]any{"item": map[string]any{"id": "x", "type": "agentMessage", "text": strings.Repeat("x.fill(", 20<<10)}})
	for range 300 {
		r.notification("item/completed", item)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	start := time.Now()
	r.run(ctx)
	if took := time.Since(start); took > 30*time.Second || sent.Load() == 0 {
		t.Errorf("%d reports after %s", sent.Load(), took)
	}
}

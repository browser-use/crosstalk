package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

// The client gets the backlog and live messages in order, and a message whose handling fails comes again after the
// reconnect.
func TestWaiterLoop(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	aTok, err := st.AddAgent(ctx, "a", "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.AddAgent(ctx, "b", "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(broker.New(st, nil).Handler())
	defer srv.Close()
	// Send through the broker, as agents do, so its notifier wakes the stream.
	session, err := mcp.NewClient(&mcp.Implementation{Name: "a"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{aTok}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	send := func(key string) {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "agent_send", Arguments: map[string]any{
			"recipients": []string{"b"}, "message": key, "idempotency_key": key}})
		if err != nil || res.IsError {
			t.Fatalf("send %s: %v %+v", key, err, res)
		}
	}
	send("one")
	w := &waiter{base: srv.URL, token: tok, headers: http.Header{"X-Extra": {"1"}}, client: newHTTPClient()}
	if who, err := w.whoami(ctx); err != nil || who != "b" {
		t.Fatalf("whoami = %q %v", who, err)
	}
	var got []string
	var saved int64
	failed := false
	done := errors.New("done")
	loopCtx, stop := context.WithCancel(ctx)
	errc := make(chan error, 1)
	go func() {
		errc <- w.loop(loopCtx, 0, func(m store.Message) error {
			if m.Body == "two" && !failed {
				failed = true
				return errors.New("handler failed once")
			}
			got = append(got, m.Body)
			if m.Body == "three" {
				stop()
				return done
			}
			return nil
		}, func(s int64) { saved = s })
	}()
	time.Sleep(200 * time.Millisecond)
	send("two")
	send("three")
	select {
	case <-errc:
	case <-ctx.Done():
		t.Fatalf("loop did not finish; got %v", got)
	}
	if want := []string{"one", "two", "three"}; len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("got %v, want %v", got, want)
	}
	if saved != 2 {
		t.Fatalf("saved cursor %d, want 2 (three was not handled)", saved)
	}
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// The client never follows a redirect, so its token and extra headers reach only the configured broker.
func TestNoRedirects(t *testing.T) {
	leaked := make(chan string, 1)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked <- r.Header.Get("Authorization") + r.Header.Get("X-Secret")
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()
	w := &waiter{base: redirect.URL, token: "secret", headers: http.Header{"X-Secret": {"s"}}, client: newHTTPClient()}
	if _, err := w.stream(context.Background(), 0, func(store.Message) error { return nil }); err == nil {
		t.Fatal("a redirect was not an error")
	}
	select {
	case got := <-leaked:
		t.Fatalf("redirect target got credentials %q", got)
	default:
	}
}

// A connection that never sends response headers ends, so the client reconnects.
func TestStalledHeaders(t *testing.T) {
	headerTimeout = 200 * time.Millisecond
	defer func() { headerTimeout = 30 * time.Second }()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := w.stream(ctx, 0, func(store.Message) error { return nil }); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("stalled stream: err %v after %v", err, time.Since(start))
	}
}

func TestCursorPerAgent(t *testing.T) {
	w := &waiter{base: "https://b"}
	if w.cursorName("a") == w.cursorName("b") {
		t.Fatal("two agents share a default cursor file")
	}
}

// A broker that is briefly down when watch starts delays it instead of stopping it.
func TestWhoamiRetries(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"you":"b"}}}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
	if who, err := w.whoamiRetry(ctx); err != nil || who != "b" || calls != 2 {
		t.Fatalf("whoamiRetry = %q %v after %d calls", who, err, calls)
	}
}

// A refused token ends the loop instead of reconnecting forever.
func TestRefusedTokenStops(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid token", http.StatusUnauthorized)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
	err := w.loop(ctx, 0, func(store.Message) error { return nil }, func(int64) {})
	if !errors.Is(err, errRefused) {
		t.Fatalf("loop = %v, want errRefused", err)
	}
}

// Broker error text never carries the token or an extra header's value back to a log.
func TestWaiterRedacts(t *testing.T) {
	w := &waiter{token: "tok-secret", headers: http.Header{"X-Auth": {`hdr"secret"`}}}
	if got := w.redact(`agent_send: unknown recipient "tok-secret" or "hdr\"secret\"" or "hdr"secret""`); got != `agent_send: unknown recipient "[redacted]" or "[redacted]" or "[redacted]"` {
		t.Fatalf("redact gave %q", got)
	}
}

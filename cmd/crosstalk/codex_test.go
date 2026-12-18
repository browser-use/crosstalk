package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

// fakeAppServer speaks enough of Codex's app-server protocol for codexSession: each turn runs onTurn in place of a
// model and ends with the status it returns.
type fakeAppServer struct {
	t      *testing.T
	onTurn func(prompt string) (status, kind string)

	mu      sync.Mutex
	calls   []string
	threads map[string]bool
	prompts []string
	drop    bool // close the connection at the next turn/start
	refused int  // prompts the client answered with an error
	async   bool // run onTurn after answering turn/start, so the turn can be steered meanwhile
	noSteer bool // refuse turn/steer, as for a turn that is ending
	onSteer func(prompt string)
	running string
	steers  []string
	spawn   bool              // each turn spawns a worker thread, worker-<turn id>
	names   map[string]string // thread/name/set: each thread's name
}

func (f *fakeAppServer) serve(socket string) {
	l, err := net.Listen("unix", socket)
	if err != nil {
		f.t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(l) }()
	f.t.Cleanup(func() { _ = srv.Close() })
}

func (f *fakeAppServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ctx := r.Context()
	send := func(v any) {
		b, _ := json.Marshal(v)
		_ = ws.Write(ctx, websocket.MessageText, b)
	}
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var m rpcMessage
		_ = json.Unmarshal(data, &m)
		var p struct {
			Name           string `json:"name"`
			ThreadID       string `json:"threadId"`
			ExpectedTurnID string `json:"expectedTurnId"`
			Input          []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"input"`
		}
		_ = json.Unmarshal(m.Params, &p)
		f.mu.Lock()
		if m.Method != "" {
			f.calls = append(f.calls, m.Method)
		} else if m.Error != nil {
			f.refused++
		}
		f.mu.Unlock()
		reply := func(result any) { send(map[string]any{"id": m.ID, "result": result}) }
		thread := func(id string) {
			reply(map[string]any{"thread": map[string]any{"id": id, "status": map[string]string{"type": "idle"}}})
		}
		switch m.Method {
		case "initialize":
			reply(map[string]any{})
		case "thread/name/set":
			f.mu.Lock()
			if f.names == nil {
				f.names = map[string]string{}
			}
			f.names[p.ThreadID] = p.Name
			f.mu.Unlock()
			reply(map[string]any{})
		case "thread/start":
			f.mu.Lock()
			id := fmt.Sprintf("thread-%d", len(f.threads)+1)
			f.threads[id] = true
			f.mu.Unlock()
			thread(id)
		case "thread/resume":
			f.mu.Lock()
			known := f.threads[p.ThreadID]
			f.mu.Unlock()
			if !known {
				send(map[string]any{"id": m.ID, "error": map[string]any{"code": -32600, "message": "no rollout found for thread id " + p.ThreadID}})
				continue
			}
			thread(p.ThreadID)
		case "turn/start":
			f.mu.Lock()
			f.prompts = append(f.prompts, p.Input[0].Text)
			id, drop := fmt.Sprintf("turn-%d", len(f.prompts)), f.drop
			f.drop = false
			f.mu.Unlock()
			if drop {
				return
			}
			send(map[string]any{"id": 77, "method": "item/commandExecution/requestApproval", "params": map[string]any{}})
			note := func(thread, method, key string, v any) {
				send(map[string]any{"method": method, "params": map[string]any{"threadId": thread, "turnId": id, key: v}})
			}
			note(p.ThreadID, "turn/started", "turn", map[string]any{"id": id, "status": "inProgress"})
			note(p.ThreadID, "item/completed", "item", map[string]any{"id": "u", "type": "userMessage", "content": p.Input})
			note("another-thread", "item/completed", "item", map[string]any{"id": "a", "type": "agentMessage", "text": "elsewhere"})
			end := func() {
				if f.spawn { // after the answer to turn/start, as Codex spawns only once the model has run
					spawn := func(thread, status string) map[string]any {
						return map[string]any{"id": "s", "type": "collabAgentToolCall", "tool": "spawnAgent", "status": status,
							"senderThreadId": p.ThreadID, "receiverThreadIds": []string{thread}, "prompt": "Do the task\nin full"}
					}
					note(p.ThreadID, "item/started", "item", spawn("", "inProgress"))
					note(p.ThreadID, "item/completed", "item", spawn("worker-"+id, "completed"))
					note("another-thread", "item/completed", "item", spawn("not-ours-"+id, "completed"))
					// a person's turn on the same thread, which crosstalk did not start
					send(map[string]any{"method": "item/completed", "params": map[string]any{"threadId": p.ThreadID,
						"turnId": "person-" + id, "item": spawn("person-worker-"+id, "completed")}})
				}
				status, kind := f.onTurn(p.Input[0].Text)
				turn := map[string]any{"id": id, "status": status}
				if kind != "" {
					var info any = kind
					if strings.HasPrefix(kind, "{") { // an object, as Codex gives for a failed HTTP request
						info = json.RawMessage(kind)
					}
					turn["error"] = map[string]any{"message": blockedText, "codexErrorInfo": info}
				}
				f.mu.Lock()
				f.running = ""
				f.mu.Unlock()
				send(map[string]any{"method": "turn/completed", "params": map[string]any{"threadId": p.ThreadID, "turn": turn}})
			}
			if f.async {
				f.mu.Lock()
				f.running = id
				f.mu.Unlock()
				reply(map[string]any{"turn": map[string]any{"id": id, "status": "inProgress"}})
				go end()
				continue
			}
			end() // the end may arrive before the answer to turn/start
			reply(map[string]any{"turn": map[string]any{"id": id, "status": "inProgress"}})
		case "turn/steer":
			f.mu.Lock()
			ok := p.ExpectedTurnID != "" && p.ExpectedTurnID == f.running && !f.noSteer
			if ok {
				f.steers = append(f.steers, p.Input[0].Text)
			}
			f.mu.Unlock()
			if !ok {
				send(map[string]any{"id": m.ID, "error": map[string]any{"code": -32600, "message": "no active turn " + p.ExpectedTurnID}})
				continue
			}
			f.onSteer(p.Input[0].Text)
			reply(map[string]any{"turnId": p.ExpectedTurnID})
		}
	}
}

func (f *fakeAppServer) count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == method {
			n++
		}
	}
	return n
}

// blockedText is what Codex says when it refuses a request.
const blockedText = "This request was blocked by our safety systems. Reason: Potentially unintended activity."

// The codex client gives each message from the chosen senders to one thread, in order, tries a failed turn again, and
// after a restart resumes the thread and catches up on what is unacked.
func TestCodex(t *testing.T) {
	dir, err := os.MkdirTemp("", "ct") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tokens := map[string]string{}
	for _, id := range []string{"boss", "other", "worker"} {
		if tokens[id], err = st.AddAgent(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(broker.New(st, nil).Handler())
	defer srv.Close()
	send := func(from, body string) {
		t.Helper()
		session, err := mcp.NewClient(&mcp.Implementation{Name: from}, nil).Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{tokens[from]}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "agent_send", Arguments: map[string]any{
			"recipients": []string{"worker"}, "message": body, "idempotency_key": body}})
		if err != nil || res.IsError {
			t.Fatalf("send: %v %+v", err, res)
		}
	}
	var mu sync.Mutex
	var handled []string
	failures := map[string][]string{"two": {"serverOverloaded"}, "big": {"contextWindowExceeded"},
		"huge": {`{"httpConnectionFailed":{"httpStatusCode":413}}`}, "bad": {"misalignmentPolicyViolation"},
		"three": {"noack"}, "silent": {"noack", "noack", "noack"}, "answered": {"reply", "noack", "noack"},
		"done": {"ackstop"}}
	app := &fakeAppServer{t: t, threads: map[string]bool{}}
	app.onTurn = func(prompt string) (string, string) {
		var m store.Message
		if err := json.Unmarshal([]byte(strings.TrimPrefix(prompt, codexPrompt)), &m); err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if f := failures[m.Body]; len(f) > 0 {
			failures[m.Body] = f[1:]
			switch f[0] {
			case "reply": // Codex answers as it is told to, but never acks
				if _, err := st.Send(ctx, store.SendRequest{Sender: "worker", Recipients: []string{m.From}, Body: "the answer",
					IdempotencyKey: "reply-" + m.ID, ReplyTo: m.ID}); err != nil {
					t.Error(err)
				}
				return "completed", ""
			case "noack":
				return "completed", ""
			case "ackstop": // handled, then a person stops the turn
				if _, err := st.Ack(ctx, "worker", []string{m.ID}); err != nil {
					t.Error(err)
				}
				return "interrupted", ""
			}
			return "failed", f[0]
		}
		if _, err := st.Ack(ctx, "worker", []string{m.ID}); err != nil {
			t.Error(err)
		}
		handled = append(handled, m.Body)
		return "completed", ""
	}
	socket, threadFile := filepath.Join(dir, "s"), filepath.Join(dir, "thread")
	app.serve(socket)
	t.Setenv("CROSSTALK_URL", srv.URL)
	t.Setenv("CROSSTALK_TOKEN", tokens["worker"])
	run := func() (stop func()) {
		runCtx, stopRun := context.WithCancel(ctx)
		ended := make(chan error, 1)
		go func() {
			ended <- codex(runCtx, []string{"-socket", socket, "-thread-file", threadFile, "-from", "boss", "-transcript"})
		}()
		return func() {
			stopRun()
			select {
			case <-ended:
			case <-ctx.Done():
				t.Error("codex did not stop")
			}
		}
	}
	wait := func(want ...string) {
		t.Helper()
		for ctx.Err() == nil {
			mu.Lock()
			got := slices.Clone(handled)
			mu.Unlock()
			if len(got) >= len(want) {
				if !slices.Equal(got, want) {
					t.Fatalf("handled %v, want %v", got, want)
				}
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("handled %v, want %v", handled, want)
	}

	send("boss", "one")
	send("other", "not for a turn")
	stop := run()
	wait("one")
	send("boss", "two") // fails once, and three waits for it
	send("boss", "three")
	wait("one", "two", "three")
	app.mu.Lock()
	app.drop = true // the app-server goes away during the turn
	app.mu.Unlock()
	send("boss", "four")
	wait("one", "two", "three", "four")
	stop()
	if n := app.count("thread/start"); n != 1 {
		t.Fatalf("%d threads started, want 1", n)
	}

	send("boss", "five") // while nothing runs
	stop = run()
	wait("one", "two", "three", "four", "five")
	send("boss", "bad")      // refused: its sender is told at once, the next message does not wait for it and starts a new thread
	send("boss", "silent")   // never acked: given up after three turns
	send("boss", "answered") // answered but never acked: no second answer, and it stays for the next restart
	send("boss", "done")     // acked before the turn stopped: nothing more to say
	send("boss", "big")      // the thread is full: a new one takes over
	send("boss", "huge")     // the thread is over the request size limit: a new one takes over
	wait("one", "two", "three", "four", "five", "big", "huge")
	stop()
	if n := app.count("thread/start"); n != 4 { // bad was refused, big filled the thread, and huge outgrew it
		t.Fatalf("%d threads started, want 4", n)
	}
	if b, _ := os.ReadFile(threadFile); string(b) != "thread-4\n" {
		t.Fatalf("thread file holds %q", b)
	}
	if b, _ := os.ReadFile(threadFile + ".refused"); string(b) != "thread-1\n" { // so a restart cannot resume it
		t.Fatalf("refused thread file holds %q", b)
	}
	app.mu.Lock()
	refused := app.refused
	app.mu.Unlock()
	if refused == 0 {
		t.Fatal("the approval prompt got no answer")
	}
	all, err := st.Inbox(ctx, store.InboxQuery{Agent: "worker", IncludeAcked: true})
	if err != nil {
		t.Fatal(err)
	}
	page, err := st.Inbox(ctx, store.InboxQuery{Agent: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, m := range page.Messages {
		left = append(left, m.Body)
	}
	if want := []string{"not for a turn", "answered"}; !slices.Equal(left, want) {
		t.Fatalf("unacked %v, want %v", left, want)
	}
	// Each message given up has one reply, to it: what Codex said, why the turns stopped, or Codex's own answer.
	sent := map[string]string{}
	for _, m := range all.Messages {
		sent[m.ID] = m.Body
	}
	replies, err := st.Inbox(ctx, store.InboxQuery{Agent: "boss"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range replies.Messages {
		if m.From != "worker" || got[sent[m.ReplyTo]] != "" {
			t.Errorf("reply %+v", m)
		}
		got[sent[m.ReplyTo]] = m.Body
	}
	want := map[string]string{"bad": "[Codex blocked] " + blockedText,
		"silent": "[Codex stopped] turn unacked: it ended without acking the message", "answered": "the answer"}
	if !maps.Equal(got, want) {
		t.Fatalf("replies %q, want %q", got, want)
	}

	// The transcript has every turn of the thread, with the message that started it, and nothing of other threads.
	transcript, err := st.Transcript(ctx, store.TranscriptQuery{Agent: "worker", Limit: store.MaxPage})
	if err != nil {
		t.Fatal(err)
	}
	open, received := map[string]bool{}, map[string]string{}
	for _, e := range transcript.Entries {
		switch e.Kind {
		case "turn":
			open[e.TurnID] = e.Status == "running"
		case "message":
			received[e.TurnID] = e.From + " " + e.Text
		case "agent":
			t.Errorf("another thread's %q", e.Text)
		}
	}
	app.mu.Lock()
	turns := len(app.prompts) - 1 // one was dropped with its connection before it started
	app.mu.Unlock()
	if received["turn-1"] != "boss one" || len(received) != turns || len(open) != turns || transcript.HasMore {
		t.Errorf("transcript: received %v in turns %v, want %d", received, open, turns)
	}
	for id, still := range open {
		if still {
			t.Errorf("transcript: %s never ended", id)
		}
	}
}

// A later message from the same sender that replies to a message still waiting or running is steered into that
// message's turn, where Codex answers and acks it, so it needs no turn of its own. One that replies to a message already
// delivered, or that a turn would not take, runs as usual, in broker order.
func TestCodexFollowUps(t *testing.T) {
	dir, err := os.MkdirTemp("", "ct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tokens := map[string]string{}
	for _, id := range []string{"boss", "worker"} {
		if tokens[id], err = st.AddAgent(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(broker.New(st, nil).Handler())
	defer srv.Close()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "boss"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{tokens["boss"]}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	send := func(body, replyTo string) string {
		t.Helper()
		args := map[string]any{"recipients": []string{"worker"}, "message": body, "idempotency_key": body}
		if replyTo != "" {
			args["reply_to"] = replyTo
		}
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "agent_send", Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("send: %v %+v", err, res)
		}
		raw, _ := json.Marshal(res.StructuredContent)
		var sent store.SendResult
		if err := json.Unmarshal(raw, &sent); err != nil || sent.MessageID == "" {
			t.Fatalf("send: %s %v", raw, err)
		}
		return sent.MessageID
	}
	ack := func(prompt, prefix string) {
		var m store.Message
		if err := json.NewDecoder(strings.NewReader(strings.TrimPrefix(prompt, prefix))).Decode(&m); err != nil {
			t.Error(err)
		}
		if _, err := st.Ack(ctx, "worker", []string{m.ID}); err != nil {
			t.Error(err)
		}
	}
	release := map[string]chan struct{}{"slow": make(chan struct{}), "next": make(chan struct{}), "slow2": make(chan struct{})}
	app := &fakeAppServer{t: t, threads: map[string]bool{}, async: true}
	app.onSteer = func(prompt string) { ack(prompt, steerPrompt) } // Codex answers and acks it in the turn
	app.onTurn = func(prompt string) (string, string) {
		var m store.Message
		if err := json.Unmarshal([]byte(strings.TrimPrefix(prompt, codexPrompt)), &m); err != nil {
			t.Error(err)
		}
		if ch := release[m.Body]; ch != nil {
			<-ch
		}
		ack(prompt, codexPrompt)
		return "completed", ""
	}
	socket := filepath.Join(dir, "s")
	app.serve(socket)
	t.Setenv("CROSSTALK_URL", srv.URL)
	t.Setenv("CROSSTALK_TOKEN", tokens["worker"])
	runCtx, stopRun := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() {
		ended <- codex(runCtx, []string{"-socket", socket, "-thread-file", filepath.Join(dir, "thread")})
	}()
	defer func() {
		stopRun()
		<-ended
	}()
	until := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			if ctx.Err() != nil {
				t.Fatalf("never: %s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	state := func() (prompts, steers []string) {
		app.mu.Lock()
		defer app.mu.Unlock()
		return slices.Clone(app.prompts), slices.Clone(app.steers)
	}
	bodies := func(texts []string) []string {
		var out []string
		for _, text := range texts {
			var m store.Message
			_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimPrefix(text, codexPrompt), steerPrompt)), &m)
			out = append(out, m.Body)
		}
		return out
	}
	unacked := func() int {
		page, err := st.Inbox(ctx, store.InboxQuery{Agent: "worker"})
		if err != nil {
			t.Fatal(err)
		}
		return len(page.Messages)
	}

	slow := send("slow", "")
	until("slow's turn", func() bool { p, _ := state(); return len(p) == 1 })
	next := send("next", "")
	withdrawn := send("withdrawn", next) // neither steered into next's turn nor a turn of its own
	send("about next", next)             // waits with next, and is steered into its turn
	send("about slow", slow)             // steered into the running turn
	until("a steer", func() bool { _, s := state(); return len(s) == 1 })
	if w, err := st.Withdraw(ctx, "boss", []string{withdrawn}); err != nil || len(w.Withdrawn) != 1 {
		t.Fatalf("withdraw = %+v, %v", w, err)
	}
	close(release["slow"])
	until("next's steer", func() bool { _, s := state(); return len(s) == 2 })
	close(release["next"])
	until("all handled", func() bool { return unacked() == 0 })
	send("after slow", slow) // slow is done: a turn of its own
	until("its turn", func() bool { p, _ := state(); return len(p) == 3 && unacked() == 0 })

	// A follow-up the turn will not take runs on its own, in broker order.
	app.mu.Lock()
	app.noSteer = true
	app.mu.Unlock()
	slow2 := send("slow2", "")
	until("slow2's turn", func() bool { p, _ := state(); return len(p) == 4 })
	send("plain", "")
	send("late", slow2)
	until("a refused steer", func() bool { return app.count("turn/steer") == 3 })
	close(release["slow2"])
	until("the rest", func() bool { p, _ := state(); return len(p) == 6 && unacked() == 0 })
	p, s := state()
	if got, want := bodies(p), []string{"slow", "next", "after slow", "slow2", "plain", "late"}; !slices.Equal(got, want) {
		t.Errorf("turns %q, want %q", got, want)
	}
	if got, want := bodies(s), []string{"about slow", "about next"}; !slices.Equal(got, want) {
		t.Errorf("steers %q, want %q", got, want)
	}
}

// A turn that ends while a steer is answered is seen then: the next follow-up is not steered into it, and an RPC that
// is never written leaves nothing pending.
func TestCodexSteerSeesTheEnd(t *testing.T) {
	endTurn, firstSteer, releaseFirst := make(chan struct{}), make(chan struct{}), make(chan struct{})
	app := &fakeAppServer{t: t, threads: map[string]bool{}, async: true}
	app.onTurn = func(string) (string, string) { <-endTurn; return "completed", "" }
	app.onSteer = func(string) {
		close(firstSteer)
		<-releaseFirst
	}
	socket := filepath.Join(t.TempDir(), "s")
	app.serve(socket)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := dialRPC(ctx, socket, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.close()
	conn.follow("thread")
	var started struct {
		Turn codexTurn `json:"turn"`
	}
	if err := conn.call(ctx, "turn/start", map[string]any{"threadId": "thread", "input": []any{map[string]string{"type": "text", "text": "x"}}}, &started); err != nil {
		t.Fatal(err)
	}
	f := newFollowUps()
	for _, m := range []store.Message{{ID: "parent", From: "boss"}, {ID: "f1", Seq: 1, From: "boss", ReplyTo: "parent"}, {ID: "f2", Seq: 2, From: "boss", ReplyTo: "parent"}} {
		f.queued(m)
	}
	inbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			Params struct {
				Arguments struct {
					After int64 `json:"after"`
				} `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&call)
		_, _ = fmt.Fprintf(w, `{"result":{"structuredContent":{"messages":[{"id":"f%d"}]}}}`, call.Params.Arguments.After+1) // still unacked
	}))
	defer inbox.Close()
	s := &codexSession{w: &waiter{base: inbox.URL, client: newHTTPClient()}, conn: conn, thread: "thread", follow: f}
	done := make(chan error, 1)
	go func() {
		_, err := s.waitTurn(ctx, "parent", started.Turn.ID)
		done <- err
	}()
	wait := func(what string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("never: %s", what)
		}
	}
	wait("the first steer", firstSteer)
	close(endTurn)
	if err := conn.until(ctx, func() bool { _, ok := conn.turns[started.Turn.ID]; return ok }); err != nil {
		t.Fatal(err)
	}
	close(releaseFirst)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("never: the turn's end")
	}
	if n := app.count("turn/steer"); n != 1 {
		t.Fatalf("%d steers, want 1", n)
	}

	cancelled, stop := context.WithCancel(ctx)
	stop()
	if err := conn.call(cancelled, "turn/steer", nil, nil); err == nil {
		t.Fatal("a cancelled call succeeded")
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.pending) != 0 {
		t.Fatalf("%d calls still pending", len(conn.pending))
	}
}

func TestStartsTurn(t *testing.T) {
	for _, c := range []struct {
		senders []string
		from    string
		want    bool
	}{
		{nil, "anyone", true},
		{[]string{"boss"}, "boss", true},
		{[]string{"boss"}, "other", false},
		{[]string{"boss"}, store.BrokerSender, true},
	} {
		if got := startsTurn(c.senders, c.from); got != c.want {
			t.Errorf("startsTurn(%v, %q) = %t, want %t", c.senders, c.from, got, c.want)
		}
	}
}

// Each worker thread Codex spawns for a message is named after the request it runs, so the workers can be told apart.
func TestCodexNamesWorkers(t *testing.T) {
	dir, err := os.MkdirTemp("", "ct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tokens := map[string]string{}
	for _, id := range []string{"boss", "worker"} {
		if tokens[id], err = st.AddAgent(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{"Fix the keychain.\n\n(Request keychain-fix from Front desk. Answer with agent_send to front-desk, reply_to this message.)",
		"Look again\nat the latency"} {
		if _, err := st.Send(ctx, store.SendRequest{Sender: "boss", Recipients: []string{"worker"}, Body: body, IdempotencyKey: body}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(broker.New(st, nil).Handler())
	defer srv.Close()
	app := &fakeAppServer{t: t, threads: map[string]bool{}, spawn: true, async: true}
	app.onTurn = func(prompt string) (string, string) {
		var m store.Message
		if err := json.Unmarshal([]byte(strings.TrimPrefix(prompt, codexPrompt)), &m); err != nil {
			t.Error(err)
		}
		if _, err := st.Ack(ctx, "worker", []string{m.ID}); err != nil {
			t.Error(err)
		}
		return "completed", ""
	}
	socket := filepath.Join(dir, "s")
	app.serve(socket)
	t.Setenv("CROSSTALK_URL", srv.URL)
	t.Setenv("CROSSTALK_TOKEN", tokens["worker"])
	runCtx, stop := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() {
		ended <- codex(runCtx, []string{"-socket", socket, "-thread-file", filepath.Join(dir, "thread")})
	}()
	defer func() {
		stop()
		<-ended
	}()
	want := map[string]string{"thread-1": "crosstalk", "worker-turn-1": "keychain-fix", "worker-turn-2": "boss: Look again",
		"person-worker-turn-1": "Do the task", "person-worker-turn-2": "Do the task"}
	for {
		app.mu.Lock()
		got := maps.Clone(app.names)
		app.mu.Unlock()
		if maps.Equal(got, want) {
			return
		}
		if ctx.Err() != nil || len(got) > len(want) {
			t.Fatalf("thread names %v, want %v", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestWorkerName(t *testing.T) {
	long := strings.Repeat("a", 70)
	for body, want := range map[string]string{
		"Do it\n\n(Request dtui-latency-recheck from Front desk. Answer ...)":              "dtui-latency-recheck",
		"Quoting (Request old-one from Front desk.)\n\n(Request new-one from Front desk.)": "new-one",
		"  \n  First line  \nsecond": "boss: First line",
		long:                         "boss: " + strings.Repeat("a", 53) + "…",
	} {
		if got := workerName(store.Message{From: "boss", Body: body}); got != want {
			t.Errorf("workerName(%q) = %q, want %q", body, got, want)
		}
	}
}

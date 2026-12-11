package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/browser-use/crosstalk/internal/store"
	"github.com/browser-use/crosstalk/internal/transcript"
)

// recorder reports what happens on the Codex thread to the broker, as this agent's transcript. Reporting never holds up
// the thread: masking and sending happen apart from it, entries wait in memory while the broker is away, and the oldest
// are dropped when too many do.
type recorder struct {
	w    *waiter
	mask transcript.Masker

	mu      sync.Mutex
	pending []note
	size    int // the bytes they hold
	added   chan struct{}

	// Only run's:
	turn   transcript.Entry   // the open turn, if its ID is set
	errors int                // errors seen, for their IDs
	ready  []transcript.Entry // masked, to be sent
}

// note is one notification of the thread, as it came. One with no method is the end of the connection.
type note struct {
	method string
	params json.RawMessage
	at     time.Time
}

const (
	maxPending  = 5000
	maxSize     = 64 << 20
	reportBatch = 100
	reportSize  = 128 << 10 // little enough to mask and send in a moment
)

func newRecorder(w *waiter) *recorder {
	t := &recorder{w: w, added: make(chan struct{}, 1), mask: transcript.Masker{Literals: []string{w.token}}}
	for _, values := range w.headers {
		for _, v := range values {
			t.mask.Literals = append(t.mask.Literals, v)
			if _, credential, ok := strings.Cut(v, " "); ok { // "Bearer …"
				t.mask.Literals = append(t.mask.Literals, credential)
			}
		}
	}
	return t
}

// recorded are the notifications a transcript is made of.
var recorded = map[string]bool{"turn/started": true, "turn/completed": true, "item/started": true, "item/completed": true, "error": true}

// codexItem is what a transcript shows of Codex's thread items.
type codexItem struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Status    string          `json:"status"`
	Text      string          `json:"text"`
	Content   json.RawMessage `json:"content"` // userMessage: parts; other types differ
	Command   string          `json:"command"`
	Output    *string         `json:"aggregatedOutput"`
	ExitCode  *int            `json:"exitCode"`
	Duration  *int64          `json:"durationMs"`
	Server    string          `json:"server"`
	Namespace string          `json:"namespace"`
	Tool      string          `json:"tool"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	Result    *struct {
		Content []contentPart `json:"content"`
	} `json:"result"`
	ContentItems []contentPart   `json:"contentItems"`
	FunctionOut  json.RawMessage `json:"output"`
	Error        *struct {
		Message string `json:"message"`
	} `json:"error"`
	Changes []struct {
		Path string `json:"path"`
		Kind struct {
			Type string `json:"type"`
		} `json:"kind"`
	} `json:"changes"`
	Prompt string `json:"prompt"`
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Agent  string `json:"agentPath"`
	Query  string `json:"query"`
}

type contentPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// text joins the parts' text; a part with none shows its type.
func text(parts []contentPart) string {
	var out []string
	for _, p := range parts {
		if p.Text == "" {
			p.Text = "[" + p.Type + "]"
		}
		out = append(out, p.Text)
	}
	return strings.Join(out, "\n")
}

// partsText is the text of raw, which is a string or a list of parts.
func partsText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []contentPart
	_ = json.Unmarshal(raw, &parts)
	return text(parts)
}

// notification records one of the thread's notifications.
func (t *recorder) notification(method string, params json.RawMessage) {
	if recorded[method] {
		t.add(note{method, params, time.Now().UTC()})
	}
}

// lost closes the open turn when the app-server goes away: its end will not be reported, unless Codex goes on with it.
func (t *recorder) lost() { t.add(note{at: time.Now().UTC()}) }

func (t *recorder) add(n note) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.size += len(n.params)
	t.pending = append(t.pending, n)
	for len(t.pending) > maxPending || t.size > maxSize {
		t.size -= len(t.pending[0].params)
		t.pending = t.pending[1:]
	}
	select {
	case t.added <- struct{}{}:
	default:
	}
}

// entry is what the transcript shows of n, masked and cut, if it does.
func (t *recorder) entry(n note) (transcript.Entry, bool) {
	e, ok := t.read(n)
	if !ok {
		return e, false
	}
	t.mask.Entry(&e)
	if e.Kind == "turn" {
		t.turn = transcript.Entry{}
		if e.Status == "running" {
			t.turn = e
		}
	}
	return e, true
}

func (t *recorder) read(n note) (e transcript.Entry, ok bool) {
	if n.method == "" {
		e = t.turn
		e.Status, e.Text, e.At = "interrupted", "the connection to Codex closed", n.at
		return e, e.ID != ""
	}
	var p struct {
		ThreadID    string    `json:"threadId"`
		TurnID      string    `json:"turnId"`
		Turn        codexTurn `json:"turn"`
		Item        codexItem `json:"item"`
		CompletedAt int64     `json:"completedAtMs"`
		WillRetry   bool      `json:"willRetry"`
		Error       struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	method := n.method
	if err := json.Unmarshal(n.params, &p); err != nil {
		slog.Warn("codex: transcript: unreadable notification", "method", method, "err", err)
		return e, false
	}
	e = transcript.Entry{ThreadID: p.ThreadID, TurnID: p.TurnID, At: n.at}
	switch method {
	case "turn/started", "turn/completed":
		e.Kind, e.TurnID, e.ID, e.Status = "turn", p.Turn.ID, p.Turn.ID, "running"
		if method == "turn/completed" {
			e.Status = p.Turn.Status
			if p.Turn.Error != nil {
				e.Text = p.Turn.Error.Message
			}
		}
	case "error":
		t.errors++
		e.Kind, e.ID, e.Text, e.Status = "error", fmt.Sprintf("%s/error-%d-%d", p.TurnID, e.At.UnixMilli(), t.errors), p.Error.Message, "failed"
		if p.WillRetry {
			e.Status = "retrying"
		}
	default:
		started := method == "item/started"
		if !p.Item.entry(&e, started) {
			return e, false
		}
		e.ID = p.TurnID + "/" + p.Item.ID
		if !started && p.CompletedAt > 0 {
			e.At = time.UnixMilli(p.CompletedAt).UTC()
		}
	}
	return e, true
}

// entry fills e from the item, and reports whether the transcript shows it. Reasoning is not shown.
func (i codexItem) entry(e *transcript.Entry, started bool) bool {
	e.Kind, e.Status = "tool", "completed"
	switch i.Type {
	case "userMessage":
		var parts []contentPart
		_ = json.Unmarshal(i.Content, &parts)
		e.Kind, e.Text = "message", text(parts)
		var m store.Message
		if raw, ok := strings.CutPrefix(e.Text, codexPrompt); ok && json.Unmarshal([]byte(raw), &m) == nil {
			e.From, e.MessageID, e.Text = m.From, m.ID, m.Body
		}
		return !started
	case "agentMessage", "plan":
		e.Kind, e.Text = "agent", i.Text
		return !started && i.Text != ""
	case "reasoning", "hookPrompt", "enteredReviewMode", "exitedReviewMode":
		return false
	}
	var typing bool
	switch i.Type {
	case "commandExecution":
		e.Name, e.Input = "shell", i.Command
		if i.Output != nil {
			e.Text = *i.Output
			if e.Text != "" && transcript.PrintsSecret(i.Command) {
				e.Text = "[secret]"
			}
		}
		if i.ExitCode != nil && *i.ExitCode != 0 {
			e.Text = strings.TrimRight(e.Text, "\n") + fmt.Sprintf("\n[exit %d]", *i.ExitCode)
		}
	case "fileChange":
		e.Name = "edit"
		var lines []string
		for _, c := range i.Changes {
			lines = append(lines, strings.TrimSpace(c.Kind.Type+" "+c.Path))
		}
		e.Input = strings.Join(lines, "\n")
	case "mcpToolCall", "dynamicToolCall":
		e.Name = i.Tool
		if scope := i.Server + i.Namespace; scope != "" {
			e.Name = scope + "." + i.Tool
		}
		e.Input, typing = transcript.Arguments(i.Tool, i.Arguments)
		if i.Result != nil {
			e.Text = text(i.Result.Content)
		} else {
			e.Text = text(i.ContentItems)
		}
	case "functionCallOutput":
		e.Name, e.Text = i.Name, partsText(i.FunctionOut)
		if i.Namespace != "" {
			e.Name = i.Namespace + "." + i.Name
		}
	case "collabAgentToolCall":
		e.Name, e.Input = "agent."+i.Tool, i.Prompt
	case "subAgentActivity":
		e.Name, e.Input = "agent."+i.Kind, i.Agent
	case "webSearch":
		e.Name, e.Input = "web_search", i.Query
	case "imageView":
		e.Name, e.Input = "view_image", i.Path
	default: // one this version does not know: only that it happened
		e.Name = i.Type
	}
	if i.Error != nil {
		e.Text = i.Error.Message
	}
	if typing { // a result or an error may repeat what was typed
		e.Text = ""
	}
	if i.Duration != nil {
		e.DurationMS = *i.Duration
	}
	switch i.Status {
	case "failed", "declined", "interrupted":
		e.Status = i.Status
	}
	if started {
		e.Status, e.Text = "running", ""
	}
	return true
}

// run reports entries until ctx ends, then what is left, for a moment.
func (t *recorder) run(ctx context.Context) {
	backoff := time.Second
	for {
		select {
		case <-t.added:
			select {
			case <-time.After(200 * time.Millisecond): // a batch, not one request per entry
			case <-ctx.Done():
			}
		case <-ctx.Done():
			last, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := t.flush(last); err != nil {
				slog.Warn("codex: transcript: the last entries were not reported", "err", err)
			}
			return
		}
		for ctx.Err() == nil {
			err := t.flush(ctx)
			if err == nil {
				backoff = time.Second
				break
			}
			slog.Warn("codex: transcript: reporting again", "err", err, "in", backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			backoff = min(2*backoff, time.Minute)
		}
	}
}

// flush reports everything pending, some at a time. An entry the broker refuses is dropped: sending it again cannot help.
func (t *recorder) flush(ctx context.Context) error {
	for ctx.Err() == nil {
		for size := 0; len(t.ready) < reportBatch && size < reportSize; {
			n, ok := t.next()
			if !ok {
				break
			}
			if e, ok := t.entry(n); ok {
				t.ready = append(t.ready, e)
			}
			size += len(n.params)
		}
		if len(t.ready) == 0 {
			return nil
		}
		if err := t.post(ctx, t.ready); err != nil {
			return err
		}
		t.ready = nil
	}
	return ctx.Err()
}

func (t *recorder) next() (note, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pending) == 0 {
		return note{}, false
	}
	n := t.pending[0]
	t.pending = t.pending[1:]
	t.size -= len(n.params)
	return n, true
}

func (t *recorder) post(ctx context.Context, batch []transcript.Entry) error {
	ctx, cancel := context.WithTimeout(ctx, idleTimeout)
	defer cancel()
	raw, err := json.Marshal(map[string]any{"entries": batch})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.w.base+"/v1/transcript", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	for name, values := range t.w.headers {
		req.Header[name] = values
	}
	req.Header.Set("Authorization", "Bearer "+t.w.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusBadRequest, resp.StatusCode == http.StatusRequestEntityTooLarge:
		if half := len(batch) / 2; half > 0 { // too much at once, or one bad entry
			if err := t.post(ctx, batch[:half]); err != nil {
				return err
			}
			return t.post(ctx, batch[half:])
		}
		slog.Error("codex: transcript: the broker refused an entry", "id", batch[0].ID, "status", resp.Status)
		return nil
	}
	return fmt.Errorf("report transcript: %s", resp.Status)
}

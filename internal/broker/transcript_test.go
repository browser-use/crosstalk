package broker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/browser-use/crosstalk/internal/store"
)

// An agent adds to its own transcript; it and the readers read it, page by page, and nobody else does.
func TestTranscript(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tokens := map[string]string{}
	for _, id := range []string{"worker", "reader", "other"} {
		if tokens[id], err = st.AddAgent(t.Context(), id, ""); err != nil {
			t.Fatal(err)
		}
	}
	b := New(st, nil)
	b.TranscriptReaders = []string{"reader"}
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	do := func(as, method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tokens[as])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(raw))
	}
	var entries []string
	for turn := range 3 {
		id := fmt.Sprintf("t%d", turn)
		entries = append(entries,
			fmt.Sprintf(`{"id":"%s","turn_id":"%s","kind":"turn","status":"running"}`, id, id),
			fmt.Sprintf(`{"id":"%s/u","turn_id":"%s","kind":"message","status":"completed","message_id":"m%d","from":"reader","text":"do"}`, id, id, turn%2),
			fmt.Sprintf(`{"id":"%s/c","turn_id":"%s","kind":"tool","status":"running","name":"shell","input":"deploy --token hunter2hunter2"}`, id, id),
			fmt.Sprintf(`{"id":"%s","turn_id":"%s","kind":"turn","status":"completed","at":"2026-01-02T03:04:05Z"}`, id, id))
	}
	report := `{"entries":[` + strings.Join(entries, ",") + `]}`
	if code, body := do("worker", "POST", "/v1/transcript", report); code != 200 || body != `{"saved":12}` {
		t.Fatalf("report: %d %s", code, body)
	}
	if code, body := do("worker", "POST", "/v1/transcript", report); code != 200 || body != `{"saved":0}` {
		t.Fatalf("repeated report: %d %s", code, body)
	}
	for _, bad := range []string{`no`, `{"entries":[]}`, `{"entries":[{"id":"","kind":"turn","status":"running"}]}`,
		`{"entries":[{"id":"x","kind":"joke","status":"running"}]}`, `{"entries":[{"id":"x","kind":"turn","status":"Not One"}]}`} {
		if code, _ := do("worker", "POST", "/v1/transcript", bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, _ := do("worker", "POST", "/v1/transcript", string(bytes.Repeat([]byte(" "), maxReport+1))); code != 413 {
		t.Errorf("huge report: %d", code)
	}
	if code, _ := do("worker", "POST", "/v1/transcript", `{"entries":[{"id":"z","kind":"turn","status":"running"}]} more`); code != 400 {
		t.Errorf("report with more after it: %d", code)
	}

	read := func(as, query string) (store.TranscriptPage, string) {
		t.Helper()
		code, body := do(as, "GET", "/v1/agents/worker/transcript"+query, "")
		if code != 200 {
			t.Fatalf("%s as %s: %d %s", query, as, code, body)
		}
		var p store.TranscriptPage
		if err := json.Unmarshal([]byte(body), &p); err != nil {
			t.Fatal(err)
		}
		var seqs []string
		for _, e := range p.Entries {
			seqs = append(seqs, fmt.Sprint(e.Seq))
		}
		return p, strings.Join(seqs, " ")
	}
	for _, c := range []struct {
		query, seqs string
		more        bool
	}{
		{"", "1 2 3 4 5 6 7 8 9 10 11 12", false},
		{"?limit=2", "11 12", true},
		{"?limit=2&before=11", "9 10", true},
		{"?limit=2&before=3", "1 2", false},
		{"?limit=2&after=0", "1 2", true},
		{"?after=11", "12", false},
		{"?after=12", "", false},
		{"?message=m0", "1 2 3 4 9 10 11 12", false},
		{"?message=m0&after=4&limit=3", "9 10 11", true},
		{"?message=none", "", false},
	} {
		for _, as := range []string{"reader", "worker"} {
			if p, seqs := read(as, c.query); seqs != c.seqs || p.HasMore != c.more || p.Agent != "worker" {
				t.Errorf("%s: %q more %v, want %q more %v", c.query, seqs, p.HasMore, c.seqs, c.more)
			}
		}
	}
	p, _ := read("reader", "")
	if e := p.Entries[2]; e.Input != "deploy --token [secret]" || e.At.IsZero() {
		t.Errorf("stored %+v", e)
	}
	if e := p.Entries[3]; !e.At.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("stored %+v", e)
	}
	for path, want := range map[string]int{"worker/transcript?limit=0": 400, "worker/transcript?after=x": 400, "worker/transcript?before=-1": 400,
		"worker/transcript?after=1&before=2": 400, "nobody/transcript": 404} {
		if code, _ := do("reader", "GET", "/v1/agents/"+path, ""); code != want {
			t.Errorf("%s: %d, want %d", path, code, want)
		}
	}
	for as, want := range map[string]int{"other": 403, "": 401} {
		if code, _ := do(as, "GET", "/v1/agents/worker/transcript", ""); code != want {
			t.Errorf("as %q: %d, want %d", as, code, want)
		}
	}
	b.TranscriptReaders = []string{"*"}
	if code, _ := do("other", "GET", "/v1/agents/worker/transcript", ""); code != 200 {
		t.Errorf("with *: %d", code)
	}

	if n, err := st.PurgeTranscripts(t.Context(), time.Now().Add(-time.Hour)); n != 0 || err != nil {
		t.Errorf("purged %d fresh entries, %v", n, err)
	}
	if n, err := st.PurgeTranscripts(t.Context(), time.Now().Add(time.Hour)); n != 12 || err != nil {
		t.Errorf("purged %d, %v", n, err)
	}
	// A cursor from before the purge still works: seqs are never used again.
	if code, _ := do("worker", "POST", "/v1/transcript", `{"entries":[{"id":"new","kind":"agent","status":"completed"}]}`); code != 200 {
		t.Fatal(code)
	}
	if p, seqs := read("reader", "?after=12"); len(p.Entries) != 1 {
		t.Errorf("after the purge: %s", seqs)
	}
}

func TestTranscriptAuditTarget(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tokens := map[string]string{}
	for _, id := range []string{"worker", "reader", "other"} {
		if tokens[id], err = st.AddAgent(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	b := New(st, nil)
	b.TranscriptReaders = []string{"reader"}
	handler := b.Handler()
	for _, test := range []struct {
		caller, target, query, detail string
		status                        int
	}{
		{"other", "worker", "", "agent=worker", 403},
		{"reader", "missing", "?limit=3", "agent=missing limit=3", 404},
		{"reader", "worker", "?limit=0&message=secret", "agent=worker", 400},
		{"reader", "worker", "?limit=3&after=1&before=2", "agent=worker limit=3", 400},
		{"reader", "worker", "?limit=3&message=secret", "agent=worker limit=3", 200},
		{"", "worker", "", "agent=worker", 401},
	} {
		req := httptest.NewRequest("GET", "/v1/agents/"+test.target+"/transcript"+test.query, nil)
		req.Header.Set("Authorization", "Bearer "+tokens[test.caller])
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != test.status {
			t.Fatalf("%s as %q: got %d, want %d", req.URL, test.caller, response.Code, test.status)
		}
		entries, err := st.Audit(ctx, 0, time.Time{}, store.MaxAuditPage)
		if err != nil || len(entries) == 0 {
			t.Fatalf("read audit: %+v, %v", entries, err)
		}
		entry := entries[len(entries)-1]
		if entry.Agent != test.caller || entry.Status != int64(test.status) || entry.Detail != test.detail {
			t.Errorf("%s as %q: audit %+v, want status %d, detail %q", req.URL, test.caller, entry, test.status, test.detail)
		}
	}
}

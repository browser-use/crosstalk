package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"

	"github.com/browser-use/crosstalk/internal/store"
	"github.com/browser-use/crosstalk/internal/transcript"
)

const maxReport = 8 << 20

// addTranscript is POST /v1/transcript: the caller adds entries to its own transcript. They are masked and cut here too,
// so no client can forget to.
func (b *Broker) addTranscript(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Entries []transcript.Entry `json:"entries"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReport))
	if err == nil {
		err = json.Unmarshal(raw, &in)
	}
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "want JSON with entries", http.StatusBadRequest)
		return
	}
	for i := range in.Entries {
		transcript.Masker{}.Entry(&in.Entries[i])
	}
	saved, err := b.store.AddTranscript(r.Context(), agentOf(r.Context()), in.Entries)
	if err != nil {
		httpError(w, r, "add transcript", err)
		return
	}
	respondJSON(w, map[string]int{"saved": saved})
}

func transcriptAuditTarget(agent string) string {
	if !store.ValidAgentID(agent) {
		agent = strconv.Quote(agent)
	}
	return "agent=" + agent
}

// readTranscript is GET /v1/agents/{id}/transcript.
func (b *Broker) readTranscript(w http.ResponseWriter, r *http.Request) {
	caller, agent := agentOf(r.Context()), r.PathValue("id")
	if caller != agent && !slices.Contains(b.TranscriptReaders, caller) && !slices.Contains(b.TranscriptReaders, "*") {
		http.Error(w, "this agent may not read others' transcripts", http.StatusForbidden)
		return
	}
	q := store.TranscriptQuery{Agent: agent, Message: r.URL.Query().Get("message"), Limit: store.DefaultTranscriptPage}
	for name, into := range map[string]**int64{"after": &q.After, "before": &q.Before} {
		if s := r.URL.Query().Get(name); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 0 {
				http.Error(w, name+" must be an entry's seq", http.StatusBadRequest)
				return
			}
			*into = &n
		}
	}
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > store.MaxPage {
			http.Error(w, "limit must be 1 to "+strconv.Itoa(store.MaxPage), http.StatusBadRequest)
			return
		}
		q.Limit = n
	}
	auditOf(r.Context()).setDetail(fmt.Sprintf("%s limit=%d", transcriptAuditTarget(agent), q.Limit))
	if off, err := b.store.SwitchStatus(r.Context()); err != nil {
		httpError(w, r, "switch status", err)
		return
	} else if off != nil {
		http.Error(w, off.Error(), http.StatusServiceUnavailable)
		return
	}
	page, err := b.store.Transcript(r.Context(), q)
	if err != nil {
		httpError(w, r, "read transcript", err)
		return
	}
	respondJSON(w, page)
}

func httpError(w http.ResponseWriter, r *http.Request, op string, err error) {
	switch {
	case errors.Is(err, store.ErrUnauthorized):
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case errors.Is(err, store.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, "unknown agent", http.StatusNotFound)
	default:
		if r.Context().Err() == nil {
			slog.Error(op, "err", err)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func respondJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

package store

import (
	"context"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/browser-use/crosstalk/internal/store/db"
	"github.com/browser-use/crosstalk/internal/transcript"
)

// Limits on what one report of transcript entries may carry.
const (
	MaxEntries = 200
	maxEntryID = 512
)

var statusPattern = regexp.MustCompile(`^[a-z]{1,32}$`)

// AddTranscript adds entries to an agent's transcript, in order, and returns how many were new: a repeated ID and status
// is kept once.
func (s *Store) AddTranscript(ctx context.Context, agent string, entries []transcript.Entry) (int, error) {
	if len(entries) == 0 || len(entries) > MaxEntries {
		return 0, invalid("entries must hold 1 to %d entries", MaxEntries)
	}
	for _, e := range entries {
		switch {
		case e.ID == "" || max(len(e.ID), len(e.ThreadID), len(e.TurnID), len(e.MessageID), len(e.From)) > maxEntryID:
			return 0, invalid("an entry needs an id, and its ids may have at most %d bytes", maxEntryID)
		case !transcript.Kinds[e.Kind]:
			return 0, invalid("%q is not a kind of entry", e.Kind)
		case !statusPattern.MatchString(e.Status):
			return 0, invalid("status must match %s", statusPattern)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	if err := checkAgentToken(ctx, q, agent); err != nil {
		return 0, err
	}
	now, saved := time.Now(), 0
	for _, e := range entries {
		if e.At.IsZero() {
			e.At = now
		}
		n, err := q.AddTranscriptEntry(ctx, db.AddTranscriptEntryParams{Agent: agent, EntryID: e.ID, ThreadID: e.ThreadID, TurnID: e.TurnID,
			Kind: e.Kind, Status: e.Status, MessageID: e.MessageID, Sender: e.From, Name: e.Name, Input: e.Input, Body: e.Text,
			DurationMs: e.DurationMS, At: e.At.UnixMilli(), CreatedAt: now.UnixMilli()})
		if err != nil {
			return 0, err
		}
		saved += int(n)
	}
	return saved, tx.Commit()
}

// TranscriptQuery selects a page of one agent's transcript: after a seq, before one, or the turns one message started
// (after a seq); by default the latest page.
type TranscriptQuery struct {
	Agent         string
	After, Before *int64
	Message       string
	Limit         int
}

// TranscriptPage is one page, oldest first.
type TranscriptPage struct {
	Agent   string             `json:"agent"`
	Entries []transcript.Entry `json:"entries"`
	HasMore bool               `json:"has_more"` // more of them after the page, or before it when reading backwards
}

const DefaultTranscriptPage = 100

// Transcript returns a page of an agent's transcript.
func (s *Store) Transcript(ctx context.Context, q TranscriptQuery) (TranscriptPage, error) {
	if q.After != nil && q.Before != nil || q.Before != nil && q.Message != "" {
		return TranscriptPage{}, invalid("before goes with neither after nor message")
	}
	if q.Limit <= 0 || q.Limit > MaxPage {
		q.Limit = DefaultTranscriptPage
	}
	if n, err := s.q.AgentExists(ctx, q.Agent); err != nil {
		return TranscriptPage{}, err
	} else if n == 0 {
		return TranscriptPage{}, ErrNotFound
	}
	var after int64
	if q.After != nil {
		after = *q.After
	}
	var rows []db.TranscriptEntry
	var err error
	backwards := false
	switch {
	case q.Message != "":
		rows, err = s.q.TranscriptOfMessage(ctx, db.TranscriptOfMessageParams{Agent: q.Agent, After: after, MessageID: q.Message, Max: int64(q.Limit) + 1})
	case q.After != nil:
		rows, err = s.q.TranscriptAfter(ctx, db.TranscriptAfterParams{Agent: q.Agent, After: after, Max: int64(q.Limit) + 1})
	default:
		before := int64(math.MaxInt64)
		if q.Before != nil {
			before = *q.Before
		}
		backwards = true
		rows, err = s.q.TranscriptBefore(ctx, db.TranscriptBeforeParams{Agent: q.Agent, Before: before, Max: int64(q.Limit) + 1})
	}
	if err != nil {
		return TranscriptPage{}, err
	}
	page := TranscriptPage{Agent: q.Agent, Entries: []transcript.Entry{}}
	if len(rows) > q.Limit {
		rows, page.HasMore = rows[:q.Limit], true
	}
	if backwards {
		slices.Reverse(rows)
	}
	for _, r := range rows {
		page.Entries = append(page.Entries, transcript.Entry{Seq: r.Seq, ID: r.EntryID, ThreadID: r.ThreadID, TurnID: r.TurnID, Kind: r.Kind,
			Status: r.Status, MessageID: r.MessageID, From: r.Sender, Name: r.Name, Input: r.Input, Text: r.Body,
			DurationMS: r.DurationMs, At: time.UnixMilli(r.At).UTC()})
	}
	return page, nil
}

// PurgeTranscripts deletes entries saved before t.
func (s *Store) PurgeTranscripts(ctx context.Context, t time.Time) (int64, error) {
	return s.q.DeleteTranscriptBefore(ctx, t.UnixMilli())
}

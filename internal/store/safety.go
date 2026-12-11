package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/browser-use/crosstalk/internal/store/db"
)

const (
	AuditRetention    = 30 * 24 * time.Hour
	MaxAuditPage      = 500
	DefaultSendLimits = "600/1h"
	loopWindow        = 10 * time.Minute
	loopMax           = 5
	BrokerSender      = "@broker"
)

type AuditEntry struct {
	Seq    int64  `json:"seq"`
	At     int64  `json:"at"`
	Agent  string `json:"agent"`
	Op     string `json:"op"`
	Status int64  `json:"status"`
	Detail string `json:"detail"`
}

func (s *Store) AddAudit(ctx context.Context, entry AuditEntry) error {
	return s.q.AddAudit(ctx, db.AddAuditParams{At: entry.At, Agent: entry.Agent, Op: entry.Op, Status: entry.Status, Detail: entry.Detail})
}

func (s *Store) Audit(ctx context.Context, after int64, since time.Time, limit int) ([]AuditEntry, error) {
	rows, err := s.q.AuditAfter(ctx, db.AuditAfterParams{After: after, Since: since.UnixMilli(), Max: int64(limit)})
	entries := make([]AuditEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, AuditEntry(row))
	}
	return entries, err
}

func (s *Store) PurgeAudit(ctx context.Context, before time.Time) error {
	return s.q.DeleteAuditBefore(ctx, before.UnixMilli())
}

type OffState struct {
	At time.Time `json:"at"`
	By string    `json:"by"`
}

func (off *OffState) Error() string {
	return fmt.Sprintf("crosstalk is switched off by %s at %s", off.By, off.At.Format(time.RFC3339Nano))
}

func switchStatus(ctx context.Context, q *db.Queries) (*OffState, error) {
	row, err := q.SwitchStatus(ctx)
	if err != nil || !row.OffAt.Valid {
		return nil, err
	}
	return &OffState{At: time.UnixMilli(row.OffAt.Int64).UTC(), By: row.OffBy}, nil
}

func (s *Store) SwitchStatus(ctx context.Context) (*OffState, error) { return switchStatus(ctx, s.q) }

func (s *Store) SwitchOff(ctx context.Context, by string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	if err := checkAgentToken(ctx, q, by); err != nil {
		return err
	}
	if err := q.SwitchOff(ctx, db.SwitchOffParams{OffAt: milli(time.Now()), OffBy: by}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SwitchOn(ctx context.Context) error { return s.q.SwitchOn(ctx) }

type SendLimit struct {
	Count  int64
	Window time.Duration
}

func (limit SendLimit) Error() string {
	window := limit.Window.String()
	if limit.Window >= time.Minute && limit.Window%time.Minute == 0 {
		window = strings.TrimSuffix(window, "0s")
		if limit.Window%time.Hour == 0 {
			window = strings.TrimSuffix(window, "0m")
		}
	}
	return fmt.Sprintf("rate limited: %d sends in the last %s", limit.Count, window)
}

var ErrSendLoop = fmt.Errorf("loop guard: same text sent to a recipient %d times in the last %dm", loopMax, loopWindow/time.Minute)

func checkSendLimits(ctx context.Context, q *db.Queries, r SendRequest, bodyHash []byte, now time.Time) error {
	for _, to := range r.Recipients {
		count, err := q.RecentMatchingSends(ctx, db.RecentMatchingSendsParams{
			Sender: r.Sender, Since: now.Add(-loopWindow).UnixMilli(), Recipient: to, BodyHash: bodyHash, Body: r.Body,
		})
		if err != nil {
			return err
		}
		if count >= loopMax {
			return ErrSendLoop
		}
	}
	for _, limit := range r.Limits {
		count, err := q.RecentSends(ctx, db.RecentSendsParams{Sender: r.Sender, Since: now.Add(-limit.Window).UnixMilli()})
		if err != nil {
			return err
		}
		if count >= limit.Count {
			return limit
		}
	}
	return nil
}

func saveRefusalNotice(ctx context.Context, q *db.Queries, r SendRequest, parent db.ReplyParentRow, hash []byte, now time.Time, reason error) (string, error) {
	if parent.Sender == "" || parent.Sender == BrokerSender {
		return "", nil
	}
	key := sha256.Sum256(fmt.Appendf(nil, "%s:%s:%x", r.Sender, r.IdempotencyKey, hash))
	notice := SendRequest{
		Sender: BrokerSender, Recipients: []string{parent.Sender}, ReplyTo: r.ReplyTo,
		ConversationID: parent.ConversationID, IdempotencyKey: fmt.Sprintf("%x", key),
		Body: fmt.Sprintf("%s's reply was refused: %s.", r.Sender, reason),
	}
	_, err := q.MessageByKey(ctx, db.MessageByKeyParams{Sender: notice.Sender, IdempotencyKey: notice.IdempotencyKey})
	if err == nil {
		return "", nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	bodyHash := sha256.Sum256([]byte(notice.Body))
	if _, err := saveMessage(ctx, q, notice, requestHash(notice), bodyHash[:], now); err != nil {
		return "", err
	}
	return parent.Sender, nil
}

func ParseSendLimits(value string) ([]SendLimit, error) {
	if value == "off" {
		return nil, nil
	}
	var limits []SendLimit
	for _, part := range strings.Split(value, ",") {
		count, window, _ := strings.Cut(part, "/")
		n, countErr := strconv.ParseInt(count, 10, 64)
		d, windowErr := time.ParseDuration(window)
		if countErr != nil || windowErr != nil || n <= 0 || d < time.Millisecond {
			return nil, fmt.Errorf("invalid send limit %q: want positive count/duration (at least 1ms), or off", part)
		}
		limits = append(limits, SendLimit{Count: n, Window: d})
	}
	return limits, nil
}

var ErrTokenConflict = errors.New("token hash already in use")

type agentTokenKey struct{}

type agentToken struct {
	hash []byte
	ttl  time.Duration
}

// WithAgentToken requires subsequent agent writes to recheck the authenticated token inside their write transaction.
func WithAgentToken(ctx context.Context, hash []byte, ttl time.Duration) context.Context {
	return context.WithValue(ctx, agentTokenKey{}, agentToken{hash: hash, ttl: ttl})
}

func tokenExpired(now time.Time, setAt int64, ttl time.Duration) bool {
	return ttl > 0 && now.Sub(time.UnixMilli(setAt)) > ttl
}

func checkAgentToken(ctx context.Context, q *db.Queries, id string) error {
	token, ok := ctx.Value(agentTokenKey{}).(agentToken)
	if !ok {
		return nil
	}
	agent, err := q.AgentByTokenHash(ctx, token.hash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if agent.ID != id || tokenExpired(time.Now(), agent.TokenSetAt, token.ttl) {
		return ErrUnauthorized
	}
	return nil
}

// RenewTokenHash replaces only the still-current, unexpired token that authenticated this request.
func (s *Store) RenewTokenHash(ctx context.Context, id string, hash []byte) error {
	if len(hash) != sha256.Size {
		return invalid("token hash must be %d bytes", sha256.Size)
	}
	token, ok := ctx.Value(agentTokenKey{}).(agentToken)
	if !ok {
		return ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	if err := checkAgentToken(ctx, q, id); err != nil {
		return err
	}
	n, err := q.RenewTokenHash(ctx, db.RenewTokenHashParams{ID: id, OldHash: token.hash, NewHash: hash, Now: time.Now().UnixMilli()})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrTokenConflict
	}
	return tx.Commit()
}

// Package store keeps agents, messages and deliveries in one SQLite file.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // SQLite driver, pure Go.

	"github.com/browser-use/crosstalk/internal/store/db"
)

// Limits on what one send may carry.
const (
	MaxBody       = 64 << 10
	MaxRecipients = 50
	MaxKey        = 128
	MaxPage       = 200
)

var (
	agentIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	refPattern     = regexp.MustCompile(`^[a-z]_[0-9a-f]{24}$`)

	ErrNotFound     = errors.New("not found")
	ErrInvalid      = errors.New("invalid request")
	ErrKeyConflict  = errors.New("idempotency key already used for a different message")
	ErrUnauthorized = errors.New("unknown or disabled token")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

//go:embed migrations/*.sql
var migrations embed.FS

// Store is the broker's database. Its methods are safe for concurrent use.
type Store struct {
	db *sql.DB
	q  *db.Queries
}

// Open opens (and creates if needed) the database at path, and brings its schema up to date.
func Open(path string) (*Store, error) {
	if strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("database path %q must not contain ? or #", path)
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_txlock=immediate"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1) // one writer; the broker's load is small
	if err := migrate(conn, path); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return &Store{db: conn, q: db.New(conn)}, nil
}

// migrate applies the embedded migrations, one process at a time: goose has no lock for SQLite, and `serve` and
// `agent add` may open a database at once. The lock is a write transaction on an empty database beside it.
func migrate(conn *sql.DB, path string) error {
	lock, err := sql.Open("sqlite", "file:"+path+".migrate-lock?_pragma=busy_timeout(30000)&_txlock=immediate")
	if err != nil {
		return err
	}
	defer lock.Close()
	held, err := lock.Begin()
	if err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer func() { _ = held.Rollback() }()
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, conn, dir)
	if err != nil {
		return err
	}
	_, err = p.Up(context.Background())
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func milli(t time.Time) sql.NullInt64 { return sql.NullInt64{Int64: t.UnixMilli(), Valid: true} }

func newRef(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

// NewToken is 256 random bits; only its hash is stored.
func NewToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return "ctk_" + hex.EncodeToString(b)
}

// HashToken is how a token is stored: its SHA-256.
func HashToken(token string) []byte { return hashToken(token) }

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// Agent is a registered agent.
type Agent struct {
	ID          string    `json:"id"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Disabled    bool      `json:"disabled,omitempty"`
}

// ValidAgentID reports whether id is a valid agent ID.
func ValidAgentID(id string) bool { return agentIDPattern.MatchString(id) }

// AddAgent registers an agent and returns its new token, which is stored only as a hash.
func (s *Store) AddAgent(ctx context.Context, id, description string) (string, error) {
	token := NewToken()
	return token, s.AddAgentHash(ctx, id, description, hashToken(token))
}

// AddAgentHash registers an agent whose token was made elsewhere, given only the token's SHA-256, so the token itself
// never travels.
func (s *Store) AddAgentHash(ctx context.Context, id, description string, tokenHash []byte) error {
	if !ValidAgentID(id) {
		return invalid("agent id must match %s", agentIDPattern)
	}
	if len(tokenHash) != sha256.Size {
		return invalid("token hash must be %d bytes", sha256.Size)
	}
	err := s.q.AddAgent(ctx, db.AddAgentParams{ID: id, Description: description, TokenHash: tokenHash, CreatedAt: time.Now().UnixMilli()})
	if err != nil {
		return fmt.Errorf("add agent %s: %w", id, err)
	}
	return nil
}

// RotateToken gives an agent a new token (and re-enables it); the old token stops working.
func (s *Store) RotateToken(ctx context.Context, id string) (string, error) {
	token := NewToken()
	return token, s.SetTokenHash(ctx, id, hashToken(token))
}

// SetTokenHash replaces an agent's token by one made elsewhere (and re-enables it), given its SHA-256.
func (s *Store) SetTokenHash(ctx context.Context, id string, tokenHash []byte) error {
	if id == BrokerSender {
		return ErrNotFound
	}
	if len(tokenHash) != sha256.Size {
		return invalid("token hash must be %d bytes", sha256.Size)
	}
	n, err := s.q.SetTokenHash(ctx, db.SetTokenHashParams{TokenHash: tokenHash, TokenSetAt: time.Now().UnixMilli(), ID: id})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DisableAgent stops an agent's token working. Its messages stay.
func (s *Store) DisableAgent(ctx context.Context, id string) error {
	n, err := s.q.DisableAgent(ctx, db.DisableAgentParams{Now: milli(time.Now()), ID: id})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// seenEvery is how old an agent's last_seen_at gets before an authenticated request writes it again.
const seenEvery = time.Minute

// Authenticate returns the agent ID a token belongs to, and records that the agent was seen.
func (s *Store) Authenticate(ctx context.Context, token string) (string, error) {
	return s.AuthenticateWithTTL(ctx, token, 0, nil)
}

// AuthenticateWithTTL also enforces a maximum token age for the selected agents.
func (s *Store) AuthenticateWithTTL(ctx context.Context, token string, ttl time.Duration, agents []string) (string, error) {
	want := hashToken(token)
	a, err := s.q.AgentByTokenHash(ctx, want)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && subtle.ConstantTimeCompare(a.TokenHash, want) != 1) {
		return "", ErrUnauthorized
	} else if err != nil {
		return "", err
	}
	now := time.Now()
	if slices.Contains(agents, a.ID) && tokenExpired(now, a.TokenSetAt, ttl) {
		return "", ErrUnauthorized
	}
	if now.Sub(time.UnixMilli(a.LastSeenAt.Int64)) >= seenEvery {
		// Best effort: an agent whose last_seen_at cannot be written may still use the broker.
		err := s.q.SetLastSeen(ctx, db.SetLastSeenParams{Now: milli(now), ID: a.ID, OlderThan: milli(now.Add(-seenEvery))})
		if err != nil && ctx.Err() == nil {
			slog.Warn("last seen not saved", "agent", a.ID, "err", err)
		}
	}
	return a.ID, nil
}

// Agents lists agents, enabled ones only unless all is set.
func (s *Store) Agents(ctx context.Context, all bool) ([]Agent, error) {
	rows, err := s.q.ListAgents(ctx, all)
	if err != nil {
		return nil, err
	}
	out := []Agent{}
	for _, a := range rows {
		out = append(out, Agent{ID: a.ID, Description: a.Description, CreatedAt: time.UnixMilli(a.CreatedAt).UTC(), Disabled: a.DisabledAt.Valid})
	}
	return out, nil
}

// AgentStatus is how one enabled agent is doing.
type AgentStatus struct {
	ID          string     `json:"id"`
	Description string     `json:"description"`
	Online      bool       `json:"online"`    // holds an event stream open now; the broker fills it in
	LastSeen    *time.Time `json:"last_seen"` // its last authenticated activity, to the minute; null if never
	Sent        int64      `json:"sent"`      // messages it sent
	Received    int64      `json:"received"`  // messages delivered to it
	Unacked     int64      `json:"unacked"`   // of those, the ones it has not acked
}

// AgentStatuses lists every enabled agent by ID. Online is left false.
func (s *Store) AgentStatuses(ctx context.Context) ([]AgentStatus, error) {
	rows, err := s.q.AgentStatuses(ctx)
	if err != nil {
		return nil, err
	}
	out := []AgentStatus{}
	for _, r := range rows {
		a := AgentStatus{ID: r.ID, Description: r.Description, Sent: r.Sent, Received: r.Received, Unacked: r.Unacked}
		if r.LastSeenAt.Valid {
			t := time.UnixMilli(r.LastSeenAt.Int64).UTC()
			a.LastSeen = &t
		}
		out = append(out, a)
	}
	return out, nil
}

// SendRequest is one message from an authenticated sender.
type SendRequest struct {
	Sender         string
	Recipients     []string
	Body           string
	IdempotencyKey string
	ConversationID string // optional; continues a conversation the sender is part of
	ReplyTo        string // optional; a message the sender sent or received
	// Allowed, if set, says whether the sender may message a recipient. It is checked only for a new message, so a
	// retry of one already saved still returns it after the policy changes.
	Allowed func(from, to string) bool
	Limits  []SendLimit
}

// SendResult says where a message was saved.
type SendResult struct {
	MessageID       string   `json:"message_id"`
	ConversationID  string   `json:"conversation_id"`
	Recipients      []string `json:"recipients"`
	Duplicate       bool     `json:"duplicate"` // true when the key had already been used: nothing new was saved
	NoticeRecipient string   `json:"-"`         // wake this agent if a refused reply created a notice
}

func requestHash(r SendRequest) []byte {
	h := sha256.New()
	for _, part := range append([]string{r.Body, r.ConversationID, r.ReplyTo}, r.Recipients...) {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return h.Sum(nil)
}

// Send saves a message and one delivery per recipient in one transaction. The same sender and idempotency key return
// the original message instead of saving a second one.
func (s *Store) Send(ctx context.Context, r SendRequest) (SendResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SendResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	if off, err := switchStatus(ctx, q); err != nil {
		return SendResult{}, err
	} else if off != nil {
		return SendResult{}, off
	}

	if len(r.Recipients) > MaxRecipients {
		return SendResult{}, invalid("recipients must name 1 to %d agents", MaxRecipients)
	}
	r.Recipients = slices.Compact(slices.Sorted(slices.Values(r.Recipients)))
	switch {
	case len(r.Recipients) == 0 || len(r.Recipients) > MaxRecipients:
		return SendResult{}, invalid("recipients must name 1 to %d agents", MaxRecipients)
	case strings.TrimSpace(r.Body) == "" || len(r.Body) > MaxBody || strings.ContainsRune(r.Body, 0):
		return SendResult{}, invalid("message must be non-empty text of at most %d bytes", MaxBody)
	case r.IdempotencyKey == "" || len(r.IdempotencyKey) > MaxKey:
		return SendResult{}, invalid("idempotency_key must be 1 to %d bytes", MaxKey)
	case r.ConversationID != "" && !refPattern.MatchString(r.ConversationID):
		return SendResult{}, invalid("conversation_id %q is not a conversation ID", r.ConversationID)
	case r.ReplyTo != "" && !refPattern.MatchString(r.ReplyTo):
		return SendResult{}, invalid("reply_to %q is not a message ID", r.ReplyTo)
	}
	want := requestHash(r)

	// A retry returns the original.
	switch old, err := q.MessageByKey(ctx, db.MessageByKeyParams{Sender: r.Sender, IdempotencyKey: r.IdempotencyKey}); {
	case err == nil:
		if err := checkAgentToken(ctx, q, r.Sender); err != nil {
			return SendResult{}, err
		}
		if subtle.ConstantTimeCompare(old.RequestHash, want) != 1 {
			return SendResult{}, ErrKeyConflict
		}
		to, err := q.RecipientsOf(ctx, old.Seq)
		return SendResult{MessageID: old.ID, ConversationID: old.ConversationID, Recipients: to, Duplicate: true}, err
	case !errors.Is(err, sql.ErrNoRows):
		return SendResult{}, err
	}
	for _, to := range r.Recipients {
		if r.Allowed != nil && !r.Allowed(r.Sender, to) {
			return SendResult{}, invalid("you may not message %q", to)
		}
		n, err := q.EnabledAgentExists(ctx, to)
		if err != nil {
			return SendResult{}, err
		}
		if n == 0 {
			return SendResult{}, invalid("unknown recipient %q", to)
		}
	}
	var parent db.ReplyParentRow
	if r.ReplyTo != "" {
		parent, err = q.ReplyParent(ctx, db.ReplyParentParams{ID: r.ReplyTo, Agent: r.Sender})
		if errors.Is(err, sql.ErrNoRows) {
			return SendResult{}, invalid("reply_to %q is not a message you sent or received", r.ReplyTo)
		} else if err != nil {
			return SendResult{}, err
		}
		if r.ConversationID != "" && r.ConversationID != parent.ConversationID {
			return SendResult{}, invalid("reply_to %q belongs to conversation %s, not %s", r.ReplyTo, parent.ConversationID, r.ConversationID)
		}
		r.ConversationID = parent.ConversationID
	} else if r.ConversationID != "" {
		in, err := q.InConversation(ctx, db.InConversationParams{ConversationID: r.ConversationID, Agent: r.Sender})
		if err != nil {
			return SendResult{}, err
		}
		if in == 0 {
			return SendResult{}, invalid("conversation_id %q is not a conversation you are part of", r.ConversationID)
		}
	} else {
		r.ConversationID = newRef("c")
	}

	if err := checkAgentToken(ctx, q, r.Sender); err != nil {
		return SendResult{}, err
	}
	now := time.Now()
	bodyHash := sha256.Sum256([]byte(r.Body))
	if reason := checkSendLimits(ctx, q, r, bodyHash[:], now); reason != nil {
		var limit SendLimit
		if !errors.Is(reason, ErrSendLoop) && !errors.As(reason, &limit) {
			return SendResult{}, reason
		}
		to, err := saveRefusalNotice(ctx, q, r, parent, want, now, reason)
		if err != nil {
			return SendResult{}, err
		}
		if to != "" {
			if err := tx.Commit(); err != nil {
				return SendResult{}, err
			}
		}
		return SendResult{Recipients: r.Recipients, NoticeRecipient: to}, reason
	}
	res, err := saveMessage(ctx, q, r, want, bodyHash[:], now)
	if err != nil {
		return SendResult{}, err
	}
	return res, tx.Commit()
}

func saveMessage(ctx context.Context, q *db.Queries, r SendRequest, hash, bodyHash []byte, now time.Time) (SendResult, error) {
	res := SendResult{MessageID: newRef("m"), ConversationID: r.ConversationID, Recipients: r.Recipients}
	seq, err := q.AddMessage(ctx, db.AddMessageParams{
		ID: res.MessageID, Sender: r.Sender, ConversationID: r.ConversationID,
		ReplyTo: sql.NullString{String: r.ReplyTo, Valid: r.ReplyTo != ""}, Body: r.Body,
		IdempotencyKey: r.IdempotencyKey, RequestHash: hash, CreatedAt: now.UnixMilli(), BodyHash: bodyHash,
	})
	if err != nil {
		return SendResult{}, err
	}
	for _, to := range r.Recipients {
		if err := q.AddDelivery(ctx, db.AddDeliveryParams{MessageSeq: seq, Recipient: to}); err != nil {
			return SendResult{}, err
		}
	}
	return res, nil
}

// Message is one message as a recipient sees it.
type Message struct {
	Seq            int64     `json:"seq"`
	ID             string    `json:"id"`
	From           string    `json:"from"`
	To             []string  `json:"to"`
	ConversationID string    `json:"conversation_id"`
	ReplyTo        string    `json:"reply_to,omitempty"`
	Body           string    `json:"body"`
	CreatedAt      time.Time `json:"created_at"`
	Acked          bool      `json:"acked"`
}

// InboxQuery selects a page of one agent's received messages, oldest first.
type InboxQuery struct {
	Agent          string
	After          int64 // only messages with seq > After
	Limit          int
	IncludeAcked   bool
	ConversationID string
}

// InboxPage is one page of an inbox.
type InboxPage struct {
	Messages   []Message `json:"messages"`
	NextCursor int64     `json:"next_cursor"` // pass as after for the next page
	HasMore    bool      `json:"has_more"`
	Unacked    int       `json:"unacked"` // unacked messages in the whole inbox
	Off        *OffState `json:"off,omitempty"`
}

// Inbox returns a page of messages delivered to q.Agent. Reading changes nothing.
func (s *Store) Inbox(ctx context.Context, q InboxQuery) (InboxPage, error) {
	page := InboxPage{Messages: []Message{}, NextCursor: q.After}
	if off, err := s.SwitchStatus(ctx); err != nil || off != nil {
		page.Off = off
		return page, err
	}
	if q.Limit <= 0 || q.Limit > MaxPage {
		q.Limit = 50
	}
	rows, err := s.q.InboxPage(ctx, db.InboxPageParams{Agent: q.Agent, After: q.After, IncludeAcked: q.IncludeAcked,
		ConversationID: q.ConversationID, Max: int64(q.Limit) + 1})
	if err != nil {
		return InboxPage{}, err
	}
	if len(rows) > q.Limit {
		rows, page.HasMore = rows[:q.Limit], true
	}
	for _, r := range rows {
		to, err := s.q.RecipientsOf(ctx, r.Seq)
		if err != nil {
			return InboxPage{}, err
		}
		page.Messages = append(page.Messages, Message{Seq: r.Seq, ID: r.ID, From: r.Sender, To: to, ConversationID: r.ConversationID,
			ReplyTo: r.ReplyTo.String, Body: r.Body, CreatedAt: time.UnixMilli(r.CreatedAt).UTC(), Acked: r.AckedAt.Valid})
		page.NextCursor = r.Seq
	}
	unacked, err := s.q.UnackedCount(ctx, q.Agent)
	page.Unacked = int(unacked)
	return page, err
}

// AckResult says which messages an ack covered.
type AckResult struct {
	Acked   []string `json:"acked"`   // now acked, including ones acked before
	Unknown []string `json:"unknown"` // not delivered to this agent
}

// Ack marks messages read for one recipient only. Acking twice is harmless.
func (s *Store) Ack(ctx context.Context, agent string, ids []string) (AckResult, error) {
	if len(ids) == 0 || len(ids) > MaxPage {
		return AckResult{}, invalid("message_ids must name 1 to %d messages", MaxPage)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AckResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	res := AckResult{Acked: []string{}, Unknown: []string{}}
	if err := checkAgentToken(ctx, q, agent); err != nil {
		return AckResult{}, err
	}
	now := milli(time.Now())
	for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
		seq, err := q.DeliveredSeq(ctx, db.DeliveredSeqParams{ID: id, Recipient: agent})
		if errors.Is(err, sql.ErrNoRows) {
			res.Unknown = append(res.Unknown, id)
			continue
		} else if err != nil {
			return AckResult{}, err
		}
		if err := q.AckDelivery(ctx, db.AckDeliveryParams{AckedAt: now, MessageSeq: seq, Recipient: agent}); err != nil {
			return AckResult{}, err
		}
		res.Acked = append(res.Acked, id)
	}
	return res, tx.Commit()
}

type WithdrawResult struct {
	Withdrawn []string `json:"withdrawn"` // some recipient had not acked it yet
}

// Withdraw marks the sender's own messages handled for each recipient that has not acked them, so they are not
// delivered again; a canceled request then never runs after its cancel. Other agents' messages are left alone.
func (s *Store) Withdraw(ctx context.Context, sender string, ids []string) (WithdrawResult, error) {
	if len(ids) == 0 || len(ids) > MaxPage {
		return WithdrawResult{}, invalid("message_ids must name 1 to %d messages", MaxPage)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WithdrawResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q.WithTx(tx)
	if err := checkAgentToken(ctx, q, sender); err != nil {
		return WithdrawResult{}, err
	}
	res, now := WithdrawResult{Withdrawn: []string{}}, milli(time.Now())
	for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
		n, err := q.WithdrawMessage(ctx, db.WithdrawMessageParams{AckedAt: now, ID: id, Sender: sender})
		if err != nil {
			return WithdrawResult{}, err
		}
		if n > 0 {
			res.Withdrawn = append(res.Withdrawn, id)
		}
	}
	return res, tx.Commit()
}

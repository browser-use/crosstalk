// Package broker serves the store over MCP (Streamable HTTP) and a long-poll wait endpoint.
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/crosstalk/internal/store"
)

// AuthenticatedHeader is set on every response to a request whose token the broker accepted.
const AuthenticatedHeader = "X-Crosstalk-Agent"

// Version is set at build time.
var Version = "dev"

// Broker is the HTTP side of crosstalk.
type Broker struct {
	store     *store.Store
	policy    *Policy
	notify    *notifier
	heartbeat time.Duration

	// StatusAgents may read GET /v1/audit and GET /v1/agents; an empty list allows only the latter, for every agent.
	StatusAgents []string
	// TranscriptReaders are the agents that may read other agents' transcripts; "*" means every agent.
	TranscriptReaders []string
	SendLimits        []store.SendLimit
	TokenTTL          time.Duration
	TTLAgents         []string
}

// New returns a broker over st. A nil policy lets every agent message every other.
func New(st *store.Store, policy *Policy) *Broker {
	limits, _ := store.ParseSendLimits(store.DefaultSendLimits)
	return &Broker{store: st, policy: policy, notify: &notifier{waiters: map[string]map[chan struct{}]struct{}{}}, heartbeat: 20 * time.Second, SendLimits: limits}
}

// Handler serves the broker's MCP and HTTP endpoints.
func (b *Broker) Handler() http.Handler {
	requireToken := auth.RequireBearerToken(b.verify, nil)
	protect := func(next http.Handler) http.Handler {
		return requireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ti := auth.TokenInfoFromContext(r.Context())
			auditOf(r.Context()).agent = ti.UserID
			// tells a client that the broker itself authenticated this token, so a proxy's 403 can't pass for one
			w.Header().Set(AuthenticatedHeader, ti.UserID)
			var ttl time.Duration
			if slices.Contains(b.TTLAgents, ti.UserID) {
				ttl = b.TokenTTL
			}
			ctx := store.WithAgentToken(r.Context(), ti.Extra["token_hash"].([]byte), ttl)
			next.ServeHTTP(w, r.WithContext(ctx))
		}))
	}
	server := b.mcpServer()
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true,
			// Every request needs an agent token, which a DNS-rebinding page cannot have; and behind a reverse proxy on the
			// same host the guard would refuse every request.
			DisableLocalhostProtection: true})

	mux := http.NewServeMux()
	mux.Handle("/mcp", protect(mcpHandler))
	mux.Handle("GET /v1/events", protect(http.HandlerFunc(b.events)))
	mux.Handle("GET /v1/agents", protect(http.HandlerFunc(b.agents)))
	mux.Handle("POST /v1/transcript", protect(http.HandlerFunc(b.addTranscript)))
	readTranscript := protect(http.HandlerFunc(b.readTranscript))
	mux.HandleFunc("GET /v1/agents/{id}/transcript", func(w http.ResponseWriter, r *http.Request) {
		auditOf(r.Context()).setDetail(transcriptAuditTarget(r.PathValue("id")))
		readTranscript.ServeHTTP(w, r)
	})
	mux.Handle("GET /v1/audit", protect(http.HandlerFunc(b.audit)))
	mux.Handle("POST /v1/off", protect(http.HandlerFunc(b.off)))
	mux.Handle("POST /v1/token", protect(http.HandlerFunc(b.token)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	return b.auditRequests(mux)
}

func (b *Broker) verify(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	id, err := b.store.AuthenticateWithTTL(ctx, token, b.TokenTTL, b.TTLAgents)
	if errors.Is(err, store.ErrUnauthorized) {
		return nil, auth.ErrInvalidToken
	} else if err != nil {
		return nil, err
	}
	return &auth.TokenInfo{UserID: id, Expiration: time.Now().Add(time.Hour), Extra: map[string]any{"token_hash": store.HashToken(token)}}, nil
}

func agentOf(ctx context.Context) string {
	if ti := auth.TokenInfoFromContext(ctx); ti != nil {
		return ti.UserID
	}
	return ""
}

type listIn struct{}

type listOut struct {
	You    string        `json:"you"`
	Agents []listedAgent `json:"agents"`
}

type listedAgent struct {
	store.Agent
	CanMessage bool `json:"can_message"`
}

type sendIn struct {
	Recipients     []string `json:"recipients" jsonschema:"agent IDs to deliver to; see agent_list"`
	Message        string   `json:"message" jsonschema:"the message text"`
	IdempotencyKey string   `json:"idempotency_key" jsonschema:"unique per logical message; a retry with the same key returns the original message ID and sends nothing new; reusing the key for a different message is refused"`
	ConversationID string   `json:"conversation_id,omitempty" jsonschema:"continue this conversation; leave out (with reply_to) to start a new one"`
	ReplyTo        string   `json:"reply_to,omitempty" jsonschema:"ID of a message you received or sent; the reply joins its conversation"`
}

type inboxIn struct {
	After          int64  `json:"after,omitempty" jsonschema:"cursor: only messages after this; pass the previous page's next_cursor"`
	Limit          int    `json:"limit,omitempty" jsonschema:"page size, 1 to 200 (default 50)"`
	IncludeAcked   bool   `json:"include_acked,omitempty" jsonschema:"also list messages you have already acked"`
	ConversationID string `json:"conversation_id,omitempty" jsonschema:"only this conversation"`
}

type ackIn struct {
	MessageIDs []string `json:"message_ids" jsonschema:"IDs of messages in your inbox to mark handled"`
}

type withdrawIn struct {
	MessageIDs []string `json:"message_ids" jsonschema:"IDs of messages you sent"`
}

var (
	no       = false
	readOnly = &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &no}
	write    = &mcp.ToolAnnotations{IdempotentHint: true, DestructiveHint: &no, OpenWorldHint: &no}
)

func (b *Broker) mcpServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "crosstalk", Version: Version}, &mcp.ServerOptions{
		Instructions: "crosstalk delivers messages between agents. agent_list shows who you can message. " +
			"agent_inbox shows messages sent to you (reading removes nothing); agent_ack marks them handled. " +
			"agent_send needs a fresh idempotency_key per message; reuse it only to retry the same send. " +
			"To answer a message, send with reply_to set to its id so the reply joins its conversation.",
	})
	s.AddReceivingMiddleware(auditTools)
	mcp.AddTool(s, &mcp.Tool{Name: "agent_list", Description: "List the agents you can message, and your own agent ID.", Annotations: readOnly},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ listIn) (*mcp.CallToolResult, listOut, error) {
			agents, err := b.store.Agents(ctx, false)
			if err != nil {
				return nil, listOut{}, toolErr(ctx, "agent_list", err)
			}
			out := listOut{You: agentOf(ctx), Agents: []listedAgent{}}
			for _, a := range agents {
				out.Agents = append(out.Agents, listedAgent{a, b.policy.Allows(out.You, a.ID)})
			}
			return nil, out, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "agent_send", Description: "Send one message to one or more agents. Returns its IDs once it is saved.", Annotations: write},
		func(ctx context.Context, _ *mcp.CallToolRequest, in sendIn) (*mcp.CallToolResult, store.SendResult, error) {
			res, err := b.store.Send(ctx, store.SendRequest{
				Sender: agentOf(ctx), Recipients: in.Recipients, Body: in.Message,
				IdempotencyKey: in.IdempotencyKey, ConversationID: in.ConversationID, ReplyTo: in.ReplyTo,
				Allowed: b.policy.Allows, Limits: b.SendLimits,
			})
			if len(res.Recipients) != 0 {
				detail := "recipients=" + strings.Join(res.Recipients, ",")
				if res.MessageID != "" {
					detail += " message_id=" + res.MessageID
				} else if err != nil {
					detail += " refusal=" + err.Error()
				}
				auditOf(ctx).setDetail(detail)
			}
			if err != nil {
				if res.NoticeRecipient != "" {
					b.notify.wake([]string{res.NoticeRecipient})
				}
				return nil, store.SendResult{}, toolErr(ctx, "agent_send", err)
			}
			if !res.Duplicate {
				b.notify.wake(res.Recipients)
			}
			return nil, res, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "agent_inbox", Description: "Read messages sent to you, oldest first, unacked only unless include_acked. Reading removes nothing; ack what you have handled.", Annotations: readOnly},
		func(ctx context.Context, _ *mcp.CallToolRequest, in inboxIn) (*mcp.CallToolResult, store.InboxPage, error) {
			page, err := b.store.Inbox(ctx, store.InboxQuery{Agent: agentOf(ctx), After: in.After, Limit: in.Limit,
				IncludeAcked: in.IncludeAcked, ConversationID: in.ConversationID})
			if err != nil {
				return nil, store.InboxPage{}, toolErr(ctx, "agent_inbox", err)
			}
			return nil, page, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "agent_ack", Description: "Mark messages in your inbox handled. Affects only your copy; other recipients keep theirs.", Annotations: write},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ackIn) (*mcp.CallToolResult, store.AckResult, error) {
			res, err := b.store.Ack(ctx, agentOf(ctx), in.MessageIDs)
			if err != nil {
				return nil, store.AckResult{}, toolErr(ctx, "agent_ack", err)
			}
			return nil, res, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "agent_withdraw", Description: "Withdraw messages you sent: recipients that have not acked them no longer get them from agent_inbox or the event stream. A recipient that already holds one may still run it.", Annotations: write},
		func(ctx context.Context, _ *mcp.CallToolRequest, in withdrawIn) (*mcp.CallToolResult, store.WithdrawResult, error) {
			res, err := b.store.Withdraw(ctx, agentOf(ctx), in.MessageIDs)
			if err != nil {
				return nil, store.WithdrawResult{}, toolErr(ctx, "agent_withdraw", err)
			}
			auditOf(ctx).setDetail("withdrawn=" + strings.Join(res.Withdrawn, ","))
			return nil, res, nil
		})
	return s
}

// agents is GET /v1/agents: every enabled agent and how it is doing.
func (b *Broker) agents(w http.ResponseWriter, r *http.Request) {
	if len(b.StatusAgents) > 0 && !slices.Contains(b.StatusAgents, agentOf(r.Context())) {
		http.Error(w, "this agent may not read agent status", http.StatusForbidden)
		return
	}
	agents, err := b.store.AgentStatuses(r.Context())
	if err != nil {
		if r.Context().Err() == nil {
			slog.Error("agents", "err", err)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for i := range agents {
		agents[i].Online = b.notify.waiting(agents[i].ID)
	}
	off, err := b.store.SwitchStatus(r.Context())
	if err != nil {
		httpError(w, r, "switch status", err)
		return
	}
	respondJSON(w, map[string]any{"agents": agents, "off": off})
}

// events is GET /v1/events?after=<seq>: a Server-Sent Events stream of the caller's unacked messages after the
// cursor, then each new one as it arrives, with a comment line every heartbeat to keep the connection open. Clients
// connect out and hold it open; a client that reconnects passes the last seq it handled. agent_inbox stays the source
// of truth: the stream only says what arrived.
func (b *Broker) events(w http.ResponseWriter, r *http.Request) {
	agent := agentOf(r.Context())
	token := bearerToken(r)
	var cursor int64
	if s := r.URL.Query().Get("after"); s != "" {
		var err error
		if cursor, err = strconv.ParseInt(s, 10, 64); err != nil || cursor < 0 {
			http.Error(w, "after must be a message seq", http.StatusBadRequest)
			return
		}
	}
	flusher := http.NewResponseController(w)
	ch, cancel := b.notify.subscribe(agent) // before the first read, so a send in between still wakes us
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	b.recordAudit(r, http.StatusOK)
	_, _ = w.Write([]byte(": crosstalk\n\n"))
	if err := flusher.Flush(); err != nil {
		return
	}
	heartbeat := time.NewTicker(b.heartbeat)
	defer heartbeat.Stop()
	on := func() bool {
		off, err := b.store.SwitchStatus(r.Context())
		return err == nil && off == nil
	}
	for {
		// A token rotated or disabled since the stream opened ends it, before anything more is sent.
		authorized := func() bool {
			id, err := b.store.AuthenticateWithTTL(r.Context(), token, b.TokenTTL, b.TTLAgents)
			return err == nil && id == agent
		}
		if !authorized() || !on() {
			return
		}
		for {
			page, err := b.store.Inbox(r.Context(), store.InboxQuery{Agent: agent, After: cursor, Limit: store.MaxPage})
			if err != nil {
				if r.Context().Err() == nil {
					slog.Error("events", "err", err)
				}
				return
			}
			if page.Off != nil {
				return
			}
			for _, m := range page.Messages {
				if !authorized() {
					return
				}
				raw, _ := json.Marshal(m)
				if !on() {
					return
				}
				if _, err := fmt.Fprintf(w, "id: %d\nevent: message\ndata: %s\n\n", m.Seq, raw); err != nil {
					return
				}
				cursor = m.Seq
				if err := flusher.Flush(); err != nil {
					return
				}
			}
			if !page.HasMore {
				break
			}
		}
		select {
		case <-ch:
		case <-heartbeat.C: // also re-reads, so a missed wake costs one heartbeat at most
			if !on() {
				return
			}
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			if err := flusher.Flush(); err != nil {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}

// bearerToken reads the token as the auth middleware does: scheme in any case, any spacing.
func bearerToken(r *http.Request) string {
	if f := strings.Fields(r.Header.Get("Authorization")); len(f) == 2 && strings.EqualFold(f[0], "bearer") {
		return f[1]
	}
	return ""
}

// notifier wakes waiting agents when a message reaches them.
type notifier struct {
	mu      sync.Mutex
	waiters map[string]map[chan struct{}]struct{}
}

func (n *notifier) subscribe(agent string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	n.mu.Lock()
	if n.waiters[agent] == nil {
		n.waiters[agent] = map[chan struct{}]struct{}{}
	}
	n.waiters[agent][ch] = struct{}{}
	n.mu.Unlock()
	return ch, func() {
		n.mu.Lock()
		delete(n.waiters[agent], ch)
		if len(n.waiters[agent]) == 0 {
			delete(n.waiters, agent)
		}
		n.mu.Unlock()
	}
}

// waiting reports whether agent holds an event stream open.
func (n *notifier) waiting(agent string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.waiters[agent]) > 0
}

func (n *notifier) wake(agents []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range agents {
		wakeWaiters(n.waiters[a])
	}
}

func (n *notifier) wakeAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, waiters := range n.waiters {
		wakeWaiters(waiters)
	}
}

func wakeWaiters(waiters map[chan struct{}]struct{}) {
	for ch := range waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

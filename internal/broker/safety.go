package broker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/crosstalk/internal/store"
)

type auditKey struct{}

type requestAudit struct {
	mu         sync.Mutex
	at         int64
	agent      string
	op, detail string
	toolStatus int
	recorded   bool
}

func auditOf(ctx context.Context) *requestAudit {
	a, _ := ctx.Value(auditKey{}).(*requestAudit)
	return a
}

func (a *requestAudit) setDetail(detail string) {
	if a != nil {
		a.mu.Lock()
		a.detail = detail
		a.mu.Unlock()
	}
}

type auditedResponse struct {
	http.ResponseWriter
	status int
}

func (w *auditedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditedResponse) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *auditedResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func (b *Broker) auditRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), auditKey{}, &requestAudit{at: time.Now().UnixMilli()}))
		aw := &auditedResponse{ResponseWriter: w}
		defer func() {
			if value := recover(); value != nil {
				b.recordAudit(r, http.StatusInternalServerError)
				panic(value)
			}
			b.recordAudit(r, aw.status)
		}()
		next.ServeHTTP(aw, r)
	})
}

func (b *Broker) recordAudit(r *http.Request, status int) {
	a := auditOf(r.Context())
	a.mu.Lock()
	if a.recorded {
		a.mu.Unlock()
		return
	}
	a.recorded = true
	op := a.op
	if op == "" {
		if r.Pattern == "" {
			op = "HTTP unmatched"
		} else {
			path := r.Pattern
			if _, template, ok := strings.Cut(path, " "); ok {
				path = template
			}
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
				http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
				op = r.Method + " " + path
			default:
				op = "HTTP " + path
			}
		}
	}
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusUnauthorized && a.agent == "" {
		op = "auth"
	} else if status == http.StatusOK && a.toolStatus != 0 {
		status = a.toolStatus
	}
	entry := store.AuditEntry{At: a.at, Agent: a.agent, Op: op, Status: int64(status), Detail: a.detail}
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := b.store.AddAudit(ctx, entry); err != nil {
		slog.Error("write audit", "err", err)
	}
}

func auditTools(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		a := auditOf(ctx)
		if a == nil || method != "tools/call" {
			return next(ctx, method, req)
		}
		op := "tools/call"
		if call, ok := req.(*mcp.CallToolRequest); ok && call.Params != nil {
			switch call.Params.Name {
			case "agent_send", "agent_list", "agent_inbox", "agent_ack", "agent_withdraw":
				op = call.Params.Name
			}
		}
		a.mu.Lock()
		a.op = op
		a.mu.Unlock()
		res, err := next(ctx, method, req)
		if result, ok := res.(*mcp.CallToolResult); err != nil || (ok && result.IsError) {
			a.mu.Lock()
			if a.toolStatus == 0 {
				a.toolStatus = http.StatusBadRequest
			}
			a.mu.Unlock()
		}
		return res, err
	}
}

func toolErr(ctx context.Context, op string, err error) error {
	status := http.StatusInternalServerError
	var limit store.SendLimit
	var off *store.OffState
	switch {
	case errors.Is(err, store.ErrUnauthorized):
		status = http.StatusUnauthorized
	case errors.As(err, &limit), errors.Is(err, store.ErrSendLoop):
		status = http.StatusTooManyRequests
	case errors.As(err, &off):
		status = http.StatusServiceUnavailable
	case errors.Is(err, store.ErrInvalid), errors.Is(err, store.ErrKeyConflict):
		status = http.StatusBadRequest
	}
	if a := auditOf(ctx); a != nil {
		a.mu.Lock()
		a.toolStatus = status
		a.mu.Unlock()
	}
	if status != http.StatusInternalServerError {
		return err
	}
	slog.Error(op, "err", err)
	return errors.New("internal error")
}

func (b *Broker) audit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !slices.Contains(b.StatusAgents, agentOf(ctx)) {
		http.Error(w, "this agent may not read the audit log", http.StatusForbidden)
		return
	}
	var after int64
	limit := 100
	if value := r.URL.Query().Get("after"); value != "" {
		var err error
		if after, err = strconv.ParseInt(value, 10, 64); err != nil || after < 0 {
			http.Error(w, "after must be an audit seq", http.StatusBadRequest)
			return
		}
	}
	if value := r.URL.Query().Get("limit"); value != "" {
		var err error
		if limit, err = strconv.Atoi(value); err != nil || limit < 1 || limit > store.MaxAuditPage {
			http.Error(w, "limit must be 1 to "+strconv.Itoa(store.MaxAuditPage), http.StatusBadRequest)
			return
		}
	}
	entries, err := b.store.Audit(ctx, after, time.Time{}, limit)
	if err != nil {
		httpError(w, r, "read audit", err)
		return
	}
	off, err := b.store.SwitchStatus(ctx)
	if err != nil {
		httpError(w, r, "switch status", err)
		return
	}
	if len(entries) != 0 {
		after = entries[len(entries)-1].Seq
	}
	respondJSON(w, map[string]any{"entries": entries, "next": after, "off": off})
}

func (b *Broker) off(w http.ResponseWriter, r *http.Request) {
	if err := b.store.SwitchOff(r.Context(), agentOf(r.Context())); err != nil {
		httpError(w, r, "switch off", err)
		return
	}
	b.notify.wakeAll()
	w.WriteHeader(http.StatusNoContent)
}

func (b *Broker) token(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hash string `json:"token_sha256"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil || json.Unmarshal(raw, &in) != nil || len(in.Hash) != 64 {
		http.Error(w, "want token_sha256 as 64 hex characters", http.StatusBadRequest)
		return
	}
	hash, err := hex.DecodeString(in.Hash)
	if err != nil {
		http.Error(w, "want token_sha256 as 64 hex characters", http.StatusBadRequest)
		return
	}
	if err := b.store.RenewTokenHash(r.Context(), agentOf(r.Context()), hash); err != nil {
		if errors.Is(err, store.ErrTokenConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
		} else {
			httpError(w, r, "renew token", err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

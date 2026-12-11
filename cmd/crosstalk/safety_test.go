package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

type renewTransport func(*http.Request) (*http.Response, error)

func (transport renewTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestRenewTokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("old-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var hash string
	status := http.StatusConflict
	client := &http.Client{Transport: renewTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.Path != "/v1/token" || req.Header.Get("Authorization") != "Bearer old-token" {
			t.Error("wrong renewal request")
		}
		var in struct {
			Hash string `json:"token_sha256"`
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		hash = in.Hash
		if old, err := os.ReadFile(path); err != nil || string(old) != "old-token\n" {
			t.Errorf("token file changed before the broker responded: %v", err)
		}
		w := httptest.NewRecorder()
		w.Header().Set(broker.AuthenticatedHeader, "desk") // the broker accepted old-token
		w.WriteHeader(status)
		return w.Result(), nil
	})}
	if err := renewToken(context.Background(), client, "http://broker", path); err == nil {
		t.Fatal("expected rejected renewal")
	}
	if old, err := os.ReadFile(path); err != nil || string(old) != "old-token\n" {
		t.Fatalf("token file changed on rejection: %v", err)
	}
	if _, err := os.Stat(path + ".next"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged file was not removed on rejection: %v", err)
	}
	status = http.StatusNoContent
	if err := renewToken(context.Background(), client, "http://broker", path); err != nil {
		t.Fatal(err)
	}
	if fresh, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(fresh), "ctk_") || hex.EncodeToString(store.HashToken(strings.TrimSpace(string(fresh)))) != hash {
		t.Fatalf("token written does not match the new hash: %v", err)
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm() != 0o600 {
		t.Fatalf("token file is not mode 0600: %v, %v", stat, err)
	}
}

func TestRenewTokenRecoversLostResponse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	st, err := store.Open(filepath.Join(dir, "ct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old, err := st.AddAgent(t.Context(), "desk", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(old+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// desk is not a status agent, so GET /v1/agents answers 403 to a valid token: recovery must still work
	b := broker.New(st, nil)
	b.StatusAgents = []string{"someone-else"}
	handler := b.Handler()
	var posts int
	client := &http.Client{Transport: renewTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			posts++
			if info, err := os.Stat(path + ".next"); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("staged token not ready before POST: %v, %v", info, err)
			}
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if req.Method == http.MethodPost {
			if response.Code != http.StatusNoContent {
				t.Fatalf("broker did not commit renewal: HTTP %d", response.Code)
			}
			return nil, io.ErrUnexpectedEOF
		}
		if req.Method != http.MethodGet || req.URL.Path != "/v1/agents" {
			t.Fatalf("unexpected recovery request: %s %s", req.Method, req.URL.Path)
		}
		return response.Result(), nil
	})}
	if err := renewToken(t.Context(), client, "http://broker", path); err == nil || !strings.Contains(err.Error(), "outcome is unknown") {
		t.Fatalf("renewal error = %v, want unknown outcome", err)
	}
	if got, err := readTokenFile(path); err != nil || got != old {
		t.Fatalf("current token changed after lost response: %v", err)
	}
	staged, err := readTokenFile(path + ".next")
	if err != nil {
		t.Fatal(err)
	}
	if agent, err := st.Authenticate(t.Context(), staged); err != nil || agent != "desk" {
		t.Fatalf("staged token was not accepted by the broker: %v", err)
	}
	if err := renewToken(t.Context(), client, "http://broker", path); err != nil {
		t.Fatal(err)
	}
	if got, err := readTokenFile(path); err != nil || got != staged || posts != 1 {
		t.Fatalf("staged token not promoted without a second POST: posts = %d, err = %v", posts, err)
	}
	if _, err := os.Stat(path + ".next"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged file still exists after recovery: %v", err)
	}
}

func TestRenewTokenKeepsStagedOnUnexpectedSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("old-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: renewTransport(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.WriteHeader(http.StatusOK) // a proxy page, not the broker's 204
		return w.Result(), nil
	})}
	if err := renewToken(context.Background(), client, "http://broker", path); err == nil {
		t.Fatal("expected an unknown outcome for a 200")
	}
	if got, err := readTokenFile(path); err != nil || got != "old-token" {
		t.Fatalf("current token replaced on a 200: %v", err)
	}
	if _, err := os.Stat(path + ".next"); err != nil {
		t.Fatalf("staged token dropped on a 200: %v", err)
	}
}

func TestRenewTokenKeepsStagedOnProxyRefusal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("dead-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".next", []byte("live-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: renewTransport(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.WriteHeader(http.StatusForbidden) // a proxy, not the broker: no authentication header
		return w.Result(), nil
	})}
	if err := renewToken(context.Background(), client, "http://broker", path); err == nil {
		t.Fatal("expected an error when nothing could be verified")
	}
	if got, err := readTokenFile(path + ".next"); err != nil || got != "live-token" {
		t.Fatalf("staged token lost on a proxy 403: %v", err)
	}
	if got, err := readTokenFile(path); err != nil || got != "dead-token" {
		t.Fatalf("current token changed on a proxy 403: %v", err)
	}
}

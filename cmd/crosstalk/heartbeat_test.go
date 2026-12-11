package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fastHeartbeat(t *testing.T) {
	every, limit, timeout := heartbeatEvery, heartbeatLimit, checkTimeout
	heartbeatEvery, heartbeatLimit, checkTimeout = 10*time.Millisecond, 100*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { heartbeatEvery, heartbeatLimit, checkTimeout = every, limit, timeout })
}

// brokerState is how the fake broker answers whoami: up, down (an error) or hung (no answer at all).
type brokerState int32

const (
	up brokerState = iota
	down
	hung
)

func whoamiServer(state *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch brokerState(state.Load()) {
		case down:
			http.Error(w, "down", http.StatusBadGateway)
		case hung: // the body read first, so the server sees the client give up
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"you":"b"}}}`))
		}
	}))
}

// A client whose broker stops answering, with an error or not at all, keeps the heartbeat file while it can, then
// cancels its context and says why, so the process exits non-zero and its service manager restarts it.
func TestKeepAliveGivesUp(t *testing.T) {
	for _, broken := range []brokerState{down, hung} {
		fastHeartbeat(t)
		var state atomic.Int32
		srv := whoamiServer(&state)
		file := filepath.Join(t.TempDir(), "heartbeat")
		w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
		parent, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ctx, k, err := w.keepAlive(parent, "b", file)
		if err != nil {
			t.Fatal(err)
		}
		for {
			if b, err := os.ReadFile(file); err == nil && strings.HasPrefix(string(b), "20") {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Fatal("gave up while the broker answered")
		}
		state.Store(int32(broken))
		start := time.Now()
		select {
		case <-ctx.Done():
		case <-parent.Done():
			t.Fatalf("broker state %d: did not give up", broken)
		}
		if took := time.Since(start); took < heartbeatLimit || took > heartbeatEvery+heartbeatLimit+checkTimeout+100*time.Millisecond {
			t.Errorf("broker state %d: gave up after %v", broken, took)
		}
		if err := k.stop(); err == nil || !strings.Contains(err.Error(), "failing") {
			t.Errorf("broker state %d: stop = %v", broken, err)
		}
		cancel()
		srv.Close()
	}
}

// A brief outage is not a restart: failures are timed from the first in a row.
func TestHeartbeatRidesOutBlips(t *testing.T) {
	fastHeartbeat(t)
	var state atomic.Int32
	srv := whoamiServer(&state)
	defer srv.Close()
	w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	go func() { // down for 50 ms in every 150
		for ctx.Err() == nil {
			if time.Now().UnixMilli()/50%3 == 0 {
				state.Store(int32(down))
			} else {
				state.Store(int32(up))
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := w.heartbeat(ctx, filepath.Join(t.TempDir(), "heartbeat")); err != nil {
		t.Fatalf("heartbeat gave up on short outages: %v", err)
	}
}

// Stopping a healthy heartbeat is not a failure.
func TestKeepAliveStop(t *testing.T) {
	fastHeartbeat(t)
	var state atomic.Int32
	srv := whoamiServer(&state)
	defer srv.Close()
	w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
	_, k, err := w.keepAlive(context.Background(), "b", filepath.Join(t.TempDir(), "heartbeat"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := k.stop(); err != nil {
		t.Fatalf("stop = %v", err)
	}
}

// At startup too, a broker that never answers, or refuses the token, ends the client instead of holding it forever.
func TestWhoamiRetryGivesUp(t *testing.T) {
	fastHeartbeat(t)
	for _, status := range []int{http.StatusBadGateway, http.StatusUnauthorized} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "no", status)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
		_, err := w.whoamiRetry(ctx)
		if err == nil || ctx.Err() != nil || errors.Is(err, errRefused) != (status == http.StatusUnauthorized) {
			t.Errorf("status %d: whoamiRetry = %v", status, err)
		}
		cancel()
		srv.Close()
	}
}

// A client stuck in a handler that ignores cancellation is still ended, after exitGrace.
func TestKeepAliveForcesExit(t *testing.T) {
	fastHeartbeat(t)
	grace, exit := exitGrace, exitProcess
	exited := make(chan int, 1)
	exitGrace, exitProcess = 50*time.Millisecond, func(code int) { exited <- code }
	defer func() { exitGrace, exitProcess = grace, exit }()
	var state atomic.Int32
	state.Store(int32(down))
	srv := whoamiServer(&state)
	defer srv.Close()
	w := &waiter{base: srv.URL, token: "t", client: newHTTPClient()}
	_, k, err := w.keepAlive(context.Background(), "b", filepath.Join(t.TempDir(), "heartbeat"))
	if err != nil {
		t.Fatal(err)
	}
	defer k.stop() // before the fake exit is undone
	select {       // the client never returns, so stop is not called in time
	case code := <-exited:
		if code != 1 {
			t.Fatalf("exit code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stuck client was not ended")
	}
	if k.stop() == nil {
		t.Fatal("stop gave no reason")
	}
}

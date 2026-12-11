package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// heartbeatEvery is how often the client checks its broker link, and heartbeatLimit how long checks may keep failing
// before the client exits so that its service manager (launchd KeepAlive, systemd Restart) starts it again: a link
// that hangs with the process alive is then a restart within heartbeatEvery+heartbeatLimit+checkTimeout, about four
// and a half minutes, with no person involved.
var heartbeatEvery, heartbeatLimit, checkTimeout = time.Minute, 3 * time.Minute, 30 * time.Second

// exitGrace is how long a client whose heartbeat gave up may take to return on its own, through its usual cleanup,
// before exitProcess ends it: a handler that ignores cancellation (a stuck lock, a hung command) cannot keep it alive.
var exitGrace, exitProcess = 30 * time.Second, os.Exit

func heartbeatFlag(fs *flag.FlagSet) *string {
	return fs.String("heartbeat", "", "file rewritten after each successful broker check, about once a minute (default: heartbeat-<agent> under the user config dir)")
}

// keeper runs the heartbeat beside a client.
type keeper struct {
	cancel          context.CancelFunc
	gaveUp, stopped chan struct{} // closed once the heartbeat gave up; once stop is called
	done            chan struct{} // closed when the heartbeat, and any grace period after it, are over
	dead            error         // why it gave up; set before gaveUp is closed
	stopOnce        sync.Once
}

// keepAlive checks the broker link beside the client. When the link has been dead for heartbeatLimit it cancels the
// context it returns, and exits the process after exitGrace unless stop is called first. The caller returns failed's
// error, so the process exits non-zero, and calls stop once its cleanup is over.
func (w *waiter) keepAlive(ctx context.Context, agent, file string) (context.Context, *keeper, error) {
	if file == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, nil, err
		}
		file = filepath.Join(dir, "crosstalk", "heartbeat-"+agent)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	k := &keeper{cancel: cancel, gaveUp: make(chan struct{}), stopped: make(chan struct{}), done: make(chan struct{})}
	grace := exitGrace
	go func() {
		defer close(k.done)
		if k.dead = w.heartbeat(ctx, file); k.dead == nil {
			return
		}
		close(k.gaveUp)
		slog.Error("crosstalk: the broker link is dead; exiting so the service manager restarts this client", "err", k.dead)
		cancel()
		select {
		case <-k.stopped:
		case <-time.After(grace):
			slog.Error("crosstalk: the client did not stop on its own; exiting now", "after", grace)
			exitProcess(1)
		}
	}()
	return ctx, k, nil
}

// failed says why the heartbeat gave up, or nil if it has not.
func (k *keeper) failed() error {
	select {
	case <-k.gaveUp:
		return k.dead
	default:
		return nil
	}
}

// stop ends the heartbeat and its grace period, waits for them, and says why the heartbeat gave up, if it did.
func (k *keeper) stop() error {
	k.stopOnce.Do(func() { close(k.stopped) })
	k.cancel()
	<-k.done
	return k.dead
}

// heartbeat checks the broker every heartbeatEvery, with this agent's token, and writes the time of each success to
// file. It returns an error once checks have failed for heartbeatLimit, and nil when ctx ends. That time runs from the
// start of the first failed check in a row, not from the last success, so a laptop waking from sleep gets heartbeatLimit
// to reconnect.
func (w *waiter) heartbeat(ctx context.Context, file string) error {
	tick := time.NewTicker(heartbeatEvery)
	defer tick.Stop()
	var failingSince time.Time
	for {
		start := time.Now()
		check, cancel := context.WithTimeout(ctx, checkTimeout)
		_, err := w.whoami(check)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			failingSince = time.Time{}
			if err := writeAtomic(file, []byte(time.Now().UTC().Format(time.RFC3339)+"\n")); err != nil {
				slog.Warn("crosstalk: writing the heartbeat file", "err", err)
			}
		} else {
			if failingSince.IsZero() {
				failingSince = start
			}
			failing := time.Since(failingSince)
			if failing >= heartbeatLimit {
				return fmt.Errorf("broker checks failing for %s: %w", failing.Round(time.Second), err)
			}
			slog.Warn("crosstalk: broker check failed", "err", err, "failing for", failing.Round(time.Second))
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return nil
		}
	}
}

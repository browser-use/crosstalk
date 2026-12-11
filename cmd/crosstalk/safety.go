package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

func safetyCmd(ctx context.Context, command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	path := dbFlag(fs)
	var since *time.Duration
	if command == "audit" {
		since = fs.Duration("since", 24*time.Hour, "show audit entries no older than this")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (since != nil && *since <= 0) {
		return fmt.Errorf("%s: unexpected arguments or invalid -since", command)
	}
	st, err := store.Open(*path)
	if err != nil {
		return err
	}
	defer st.Close()
	switch command {
	case "on":
		return st.SwitchOn(ctx)
	case "off":
		return st.SwitchOff(ctx, "local CLI")
	}
	var after int64
	cutoff := time.Now().Add(-*since)
	enc := json.NewEncoder(os.Stdout)
	for {
		rows, err := st.Audit(ctx, after, cutoff, store.MaxAuditPage)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := enc.Encode(row); err != nil {
				return err
			}
			after = row.Seq
		}
		if len(rows) < store.MaxAuditPage {
			return nil
		}
	}
}

func tokenCmd(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "renew" {
		return errors.New("token: want renew")
	}
	fs := flag.NewFlagSet("token renew", flag.ContinueOnError)
	base := fs.String("url", os.Getenv("CROSSTALK_URL"), "broker base URL ($CROSSTALK_URL)")
	path := fs.String("file", "", "file containing the current token")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *base == "" || *path == "" || fs.NArg() != 0 {
		return errors.New("token renew: need -url (or $CROSSTALK_URL) and -file")
	}
	return renewToken(ctx, newHTTPClient(), *base, *path)
}

func renewToken(ctx context.Context, client *http.Client, base, path string) error {
	old, err := readTokenFile(path)
	if err != nil {
		return err
	}
	next := path + ".next"
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	promote := func() error {
		if err := os.Rename(next, path); err != nil {
			return fmt.Errorf("broker renewed the token but could not promote %s: %w", next, err)
		}
		return dir.Sync()
	}
	ctx, cancel := context.WithTimeout(ctx, idleTimeout)
	defer cancel()
	base = strings.TrimRight(base, "/")
	// request returns the status and whether the broker itself authenticated the token (its header, never a proxy's)
	request := func(method, endpoint, token, body string) (int, bool, error) {
		req, err := http.NewRequestWithContext(ctx, method, base+endpoint, strings.NewReader(body))
		if err != nil {
			return 0, false, errors.New("invalid broker URL")
		}
		req.Header = extraHeaders()
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, false, errors.New("broker request failed")
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get(broker.AuthenticatedHeader) != "", nil
	}
	token, err := readTokenFile(next)
	pending := err == nil
	switch {
	case pending:
		status, known, err := request(http.MethodGet, "/v1/agents", old, "")
		if err != nil {
			return fmt.Errorf("could not check current token; keeping %s: %w", next, err)
		}
		if status == http.StatusUnauthorized {
			status, known, err = request(http.MethodGet, "/v1/agents", token, "")
			if err != nil {
				return fmt.Errorf("could not check staged token; keeping %s: %w", next, err)
			}
			if known {
				return promote()
			}
			return fmt.Errorf("could not verify staged token (HTTP %d); keeping %s", status, next)
		}
		if !known {
			return fmt.Errorf("could not verify current token (HTTP %d); keeping %s", status, next)
		}
	case errors.Is(err, os.ErrNotExist):
		token = store.NewToken()
		if err := stageToken(next, token); err != nil {
			return err
		}
	default:
		return err
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	body := `{"token_sha256":"` + hex.EncodeToString(store.HashToken(token)) + `"}`
	status, known, err := request(http.MethodPost, "/v1/token", old, body)
	if err != nil {
		return fmt.Errorf("token renewal outcome is unknown; keeping %s: %w", next, err)
	}
	switch {
	case status == http.StatusNoContent && known: // the broker's only answer to a committed renewal
		return promote()
	// only a fresh token the broker refused is dropped; while a staged token is pending it is never deleted, since the
	// current one may already be dead
	case !pending && known && status >= 400 && status < 500:
		if err := os.Remove(next); err != nil {
			return fmt.Errorf("token renewal refused (HTTP %d); could not remove %s: %w", status, next, err)
		}
		if err := dir.Sync(); err != nil {
			return err
		}
		return fmt.Errorf("token renewal refused (HTTP %d)", status)
	default:
		return fmt.Errorf("token renewal outcome is unknown (HTTP %d); keeping %s", status, next)
	}
}

func readTokenFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if len(strings.Fields(token)) != 1 {
		return "", fmt.Errorf("token file %s must contain one token", path)
	}
	return token, nil
}

func stageToken(path, token string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".crosstalk-token-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0o600); err == nil {
		_, err = fmt.Fprintln(tmp, token)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Link(tmp.Name(), path)
}

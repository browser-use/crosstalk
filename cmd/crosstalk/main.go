// Command crosstalk runs the crosstalk broker and its small clients.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/browser-use/crosstalk/internal/broker"
	"github.com/browser-use/crosstalk/internal/store"
)

const usage = `crosstalk: a message broker for MCP agents.

Broker:
  crosstalk serve   [-addr :8000] [-db crosstalk.db] [-policy allow.json] [-status-agents id,...]
                    [-transcript-readers id,...] [-transcript-days 14]
                    [-send-limit ` + store.DefaultSendLimits + `] [-token-ttl 0] [-ttl-agents id,...]
  crosstalk audit   [-db ...] [-since 24h]
  crosstalk on|off  [-db ...]
  crosstalk token renew -url https://broker -file path
  crosstalk agent add <id> [-description text] [-db ...]   prints the new agent's token once
  crosstalk agent add <id> -token-sha256 <hex> [...]        registers a token the agent made itself, by its hash
  crosstalk agent list    [-all] [-db ...]
  crosstalk agent rotate  <id> [-token-sha256 <hex>] [-db ...]  new token; the old one stops working
  crosstalk agent disable <id> [-db ...]

Wake-up clients (token in $CROSSTALK_TOKEN):
  crosstalk watch   -url https://broker -exec 'command'      runs command once per new message, JSON on stdin
  crosstalk codex   -url https://broker [-- codex options]    gives each new message to one long-running Codex thread
  crosstalk channel -url https://broker                       Claude Code channel (stdio MCP server)
  watch and codex: [-approver file] [-approval-from agent,...] [-approval-batch duration] [-used file]
  codex also supports [-notify]
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx, os.Args[2:])
	case "audit", "on", "off":
		err = safetyCmd(ctx, os.Args[1], os.Args[2:])
	case "token":
		err = tokenCmd(ctx, os.Args[2:])
	case "agent":
		err = agentCmd(ctx, os.Args[2:])
	case "watch":
		err = watch(ctx, os.Args[2:])
	case "codex":
		err = codex(ctx, os.Args[2:])
	case "channel":
		err = channel(ctx, os.Args[2:])
	case "version":
		fmt.Println(broker.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", os.Args[1], usage)
	}
	if err != nil && !(errors.Is(err, context.Canceled) && longRunning[os.Args[1]]) {
		fmt.Fprintln(os.Stderr, "crosstalk:", err)
		os.Exit(1)
	}
}

// longRunning commands end on a signal; that is not an error.
var longRunning = map[string]bool{"serve": true, "watch": true, "codex": true, "channel": true}

func dbFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("CROSSTALK_DB")
	if def == "" {
		def = "crosstalk.db"
	}
	return fs.String("db", def, "SQLite database path ($CROSSTALK_DB)")
}

// parse parses flags that may come before or after one positional argument.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

func serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8000", "listen address")
	db := dbFlag(fs)
	policyFile := fs.String("policy", "", "optional JSON allow-list of who may message whom")
	statusAgents := fs.String("status-agents", "", "comma-separated agent IDs that may read agent status and audit (default: all may read status, none may read audit)")
	transcriptReaders := fs.String("transcript-readers", "", "comma-separated agent IDs that may read other agents' transcripts, or * (default: none)")
	transcriptDays := fs.Int("transcript-days", 14, "days a transcript entry is kept")
	sendLimit := fs.String("send-limit", store.DefaultSendLimits, "per-sender rolling count/duration fuse; off disables the fuse, not the loop guard")
	tokenTTL := fs.Duration("token-ttl", 0, "maximum token age for -ttl-agents (0 disables expiry)")
	ttlAgents := fs.String("ttl-agents", "", "comma-separated agent IDs subject to -token-ttl")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *transcriptDays < 1 || *transcriptDays > 36500 {
		return errors.New("-transcript-days must be 1 to 36500")
	}
	limits, err := store.ParseSendLimits(*sendLimit)
	if err != nil {
		return err
	}
	if *tokenTTL < 0 {
		return errors.New("-token-ttl cannot be negative")
	}
	var expiring []string
	if *ttlAgents != "" {
		expiring = strings.Split(*ttlAgents, ",")
		for _, id := range expiring {
			if !store.ValidAgentID(id) {
				return fmt.Errorf("-ttl-agents: %q is not an agent ID", id)
			}
		}
	}
	var mayReadTranscripts []string
	if *transcriptReaders != "" {
		mayReadTranscripts = strings.Split(*transcriptReaders, ",")
		for _, id := range mayReadTranscripts {
			if id != "*" && !store.ValidAgentID(id) {
				return fmt.Errorf("-transcript-readers: %q is not an agent ID or *", id)
			}
		}
	}
	var mayReadStatus []string
	if *statusAgents != "" {
		mayReadStatus = strings.Split(*statusAgents, ",")
		for _, id := range mayReadStatus {
			if !store.ValidAgentID(id) {
				return fmt.Errorf("-status-agents: %q is not an agent ID", id)
			}
		}
	}
	var policy *broker.Policy
	if *policyFile != "" {
		var err error
		if policy, err = broker.LoadPolicy(*policyFile); err != nil {
			return err
		}
	}
	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	b := broker.New(st, policy)
	b.StatusAgents, b.TranscriptReaders = mayReadStatus, mayReadTranscripts
	b.SendLimits, b.TokenTTL, b.TTLAgents = limits, *tokenTTL, expiring
	if err := st.PurgeAudit(ctx, time.Now().Add(-store.AuditRetention)); err != nil {
		return fmt.Errorf("prune audit: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	purged := make(chan struct{})
	go func() {
		defer close(purged)
		purgeExpired(ctx, st, time.Duration(*transcriptDays)*24*time.Hour)
	}()
	srv := &http.Server{Addr: *addr, Handler: b.Handler(), ReadHeaderTimeout: 10 * time.Second}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	slog.Info("crosstalk serving", "addr", *addr, "db", *db, "version", broker.Version)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped // in-flight requests finish before the database closes
	<-purged
	return nil
}

// purgeExpired prunes transcripts now and both logs hourly until ctx ends.
func purgeExpired(ctx context.Context, st *store.Store, keep time.Duration) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if _, err := st.PurgeTranscripts(ctx, time.Now().Add(-keep)); err != nil && ctx.Err() == nil {
			slog.Error("purge transcripts", "err", err)
		}
		select {
		case <-tick.C:
			if err := st.PurgeAudit(ctx, time.Now().Add(-store.AuditRetention)); err != nil && ctx.Err() == nil {
				slog.Error("prune audit", "err", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

func agentCmd(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("agent: want add, list, rotate or disable")
	}
	fs := flag.NewFlagSet("agent "+args[0], flag.ExitOnError)
	db := dbFlag(fs)
	desc := fs.String("description", "", "what this agent is (add only)")
	all := fs.Bool("all", false, "include disabled agents (list only)")
	hashHex := fs.String("token-sha256", "", "add or rotate: register a token made elsewhere by its SHA-256 (hex) instead of printing a new one")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	st, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	one := func() (string, error) {
		if len(pos) != 1 {
			return "", fmt.Errorf("agent %s: want one agent id", args[0])
		}
		return pos[0], nil
	}
	switch args[0] {
	case "add":
		id, err := one()
		if err != nil {
			return err
		}
		if *hashHex != "" {
			h, err := hex.DecodeString(*hashHex)
			if err != nil {
				return fmt.Errorf("-token-sha256: %w", err)
			}
			return st.AddAgentHash(ctx, id, *desc, h)
		}
		token, err := st.AddAgent(ctx, id, *desc)
		if err != nil {
			return err
		}
		fmt.Println(token)
	case "rotate":
		id, err := one()
		if err != nil {
			return err
		}
		if *hashHex != "" {
			h, err := hex.DecodeString(*hashHex)
			if err != nil {
				return fmt.Errorf("-token-sha256: %w", err)
			}
			return st.SetTokenHash(ctx, id, h)
		}
		token, err := st.RotateToken(ctx, id)
		if err != nil {
			return err
		}
		fmt.Println(token)
	case "disable":
		id, err := one()
		if err != nil {
			return err
		}
		return st.DisableAgent(ctx, id)
	case "list":
		agents, err := st.Agents(ctx, *all)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCREATED\tDISABLED\tDESCRIPTION")
		for _, a := range agents {
			fmt.Fprintf(tw, "%s\t%s\t%v\t%s\n", a.ID, a.CreatedAt.Format(time.DateOnly), a.Disabled, a.Description)
		}
		return tw.Flush()
	default:
		return fmt.Errorf("agent: unknown subcommand %q", args[0])
	}
	return nil
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

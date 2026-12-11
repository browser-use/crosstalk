package store

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func TestLoopGuardScopeAndWindow(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	send := func(sender, body, key string, recipients ...string) SendResult {
		t.Helper()
		result, err := st.Send(ctx, SendRequest{Sender: sender, Body: body, IdempotencyKey: key, Recipients: recipients})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for index := range 5 {
		send("a", "repeat", strconv.Itoa(index), "b")
	}
	if !send("a", "repeat", "4", "b").Duplicate {
		t.Fatal("retry was not deduplicated")
	}
	send("a", "repeat", "different-recipient", "c")
	send("a", "different body", "different-body", "b")
	send("c", "repeat", "different-sender", "b")
	blocked := SendRequest{Sender: "a", Body: "repeat", IdempotencyKey: "multicast", Recipients: []string{"b", "c"}}
	if _, err := st.Send(ctx, blocked); err == nil {
		t.Fatal("multicast bypassed the per-recipient loop guard")
	}
	if page, err := st.Inbox(ctx, InboxQuery{Agent: "c"}); err != nil || len(page.Messages) != 1 {
		t.Fatalf("refused multicast was partially delivered: %+v, %v", page, err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE messages SET created_at = ?`, time.Now().Add(-11*time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	send("a", "repeat", "multicast", "b", "c")
}

func TestAuditRetentionAndCursor(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	now := time.Now()
	for _, at := range []time.Time{now.Add(-31 * 24 * time.Hour), now.Add(-time.Hour), now} {
		if err := st.AddAudit(ctx, AuditEntry{At: at.UnixMilli(), Agent: "a", Op: "test", Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PurgeAudit(ctx, now.Add(-AuditRetention)); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Audit(ctx, 0, time.Time{}, 1)
	if err != nil || len(rows) != 1 || rows[0].Seq != 2 {
		t.Fatalf("first page: %+v, %v", rows, err)
	}
	rows, err = st.Audit(ctx, rows[0].Seq, time.Time{}, 1)
	if err != nil || len(rows) != 1 || rows[0].Seq != 3 {
		t.Fatalf("second page: %+v, %v", rows, err)
	}
	rows, err = st.Audit(ctx, 0, now.Add(-30*time.Minute), 10)
	if err != nil || len(rows) != 1 || rows[0].Seq != 3 {
		t.Fatalf("since: %+v, %v", rows, err)
	}
}

func TestRotationRefreshesTokenAge(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	old, err := st.RotateToken(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE agents SET token_set_at = 0 WHERE id = 'a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateWithTTL(ctx, old, time.Hour, []string{"a"}); err != ErrUnauthorized {
		t.Fatalf("old token: %v", err)
	}
	next, err := st.RotateToken(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if id, err := st.AuthenticateWithTTL(ctx, next, time.Hour, []string{"a"}); id != "a" || err != nil {
		t.Fatalf("fresh token: %q, %v", id, err)
	}
}

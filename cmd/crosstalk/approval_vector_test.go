package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// TestApprovalSharedVector is the test vector shared with the service that signs approval statements: both sides
// must produce and accept exactly this signature.
func TestApprovalSharedVector(t *testing.T) {
	spki, err := base64.StdEncoding.DecodeString("MCowBQYDK2VwAyEAiojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	pins := approvalPins{senders: []string{"sarath"}, keys: map[string]ed25519.PublicKey{"vector": pub.(ed25519.PublicKey)}}
	st := approvalStatement{Version: 2, Approval: "0123456789abcdef0123456789abcdef", Card: "1795865285.414276", Choice: "1",
		Feature: "crosstalk-audit", Sender: "sarath", At: "2026-11-28T14:05:09Z", StepUpAt: "2026-11-28T14:03:00Z", Key: "vector",
		Signature: "tTL5T7jE9J4yvtjTqx3mIedCZA39mp6W3g4h_iUruXIfoXLWdkuP-cA6wkxLhxkU2B3FlQrilHmQw5TO0mibDw"}
	if err := verifyApproval(pins, st, time.Date(2026, 11, 28, 14, 10, 0, 0, time.UTC)); err != nil {
		t.Fatalf("shared vector: %v", err)
	}
}

func TestApprovalSharedVectorV3(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(spki); got != "MCowBQYDK2VwAyEAiojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=" {
		t.Fatalf("seed public key = %s", got)
	}
	const signature = "etvJ0TUEinG6OYnb-VvS0CKVwsDVHOPiayUV033QVPIdLaz7HZfgJoXolROKNWCpPOfml-DKSr8VoLGLJZZSDA"
	pins := approvalPins{senders: []string{"sarath"}, keys: map[string]ed25519.PublicKey{"vector": public}}
	st := approvalStatement{Version: 3, Approval: "0123456789abcdef0123456789abcdef", Card: "1795865285.414276", Choice: "1",
		Feature: "crosstalk-audit", Sender: "sarath", At: "2026-11-28T14:05:09Z", StepUpAt: "2026-11-28T14:03:00Z", Key: "vector",
		Shas: []string{strings.Repeat("1", 64), strings.Repeat("a", 64)}, Signature: signature}
	if err := verifyApproval(pins, st, time.Date(2026, 11, 28, 14, 10, 0, 0, time.UTC)); err != nil {
		t.Fatalf("v3 shared vector: %v", err)
	}
	signTestApproval(&st, private)
	if st.Signature != signature {
		t.Fatalf("v3 signature = %s, want %s", st.Signature, signature)
	}
}

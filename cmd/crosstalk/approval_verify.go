package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

var approvalEncoding = base64.RawURLEncoding.Strict()

// approvalNonce is the shape the signer gives every approval id: 32 lowercase hex characters, so it never holds the
// space that separates a nonce from its message in the used-approvals file.
var approvalNonce = regexp.MustCompile(`^[0-9a-f]{32}$`)
var approvalSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

type approvalStatement struct {
	Version   int      `json:"v"`
	Approval  string   `json:"approval"`
	Card      string   `json:"card"`
	Choice    string   `json:"choice"`
	Feature   string   `json:"feature"`
	Sender    string   `json:"sender"`
	At        string   `json:"at"`
	StepUpAt  string   `json:"step_up_at"`
	Key       string   `json:"key"`
	Signature string   `json:"sig"`
	Shas      []string `json:"shas,omitempty"`
}

type approvalPins struct {
	senders []string
	keys    map[string]ed25519.PublicKey
}

func verifyApproval(pins approvalPins, statement approvalStatement, now time.Time) error {
	domain := "crosstalk-approval/v2"
	switch statement.Version {
	case 2:
		if statement.Shas != nil {
			return errors.New("invalid sha list")
		}
	case 3:
		domain = "crosstalk-approval/v3"
		if len(statement.Shas) < 1 || len(statement.Shas) > 50 {
			return errors.New("invalid sha list")
		}
		for index, sha := range statement.Shas {
			if !approvalSHA.MatchString(sha) || (index > 0 && statement.Shas[index-1] >= sha) {
				return errors.New("invalid sha list")
			}
		}
	default:
		return errors.New("unsupported version")
	}
	if !approvalNonce.MatchString(statement.Approval) {
		return errors.New("invalid approval id")
	}
	for _, field := range []string{statement.Approval, statement.Card, statement.Choice, statement.Feature, statement.Sender} {
		if strings.TrimSpace(field) == "" || strings.ContainsFunc(field, func(char rune) bool {
			return unicode.IsControl(char) || unicode.In(char, unicode.Cf, unicode.Zl, unicode.Zp)
		}) {
			return errors.New("invalid approval fields")
		}
	}
	at, err := time.Parse(time.RFC3339, statement.At)
	if err != nil {
		return errors.New("invalid approval time")
	}
	if at.After(now.Add(5 * time.Minute)) {
		return errors.New("approval in the future")
	}
	stepUpAt, err := time.Parse(time.RFC3339, statement.StepUpAt)
	if err != nil || stepUpAt.After(at) || stepUpAt.Before(at.Add(-5*time.Minute)) {
		return errors.New("invalid step-up time")
	}
	if !slices.Contains(pins.senders, statement.Sender) {
		return errors.New("sender not allowed")
	}
	key, ok := pins.keys[statement.Key]
	if !ok {
		return errors.New("unknown key")
	}
	sig, err := approvalEncoding.DecodeString(statement.Signature)
	fields := []string{domain, statement.Approval, statement.Card, statement.Choice,
		statement.Feature, statement.Sender, statement.At, statement.StepUpAt}
	if statement.Version == 3 {
		fields = append(fields, strings.Join(statement.Shas, ","))
	}
	if err != nil || !ed25519.Verify(key, []byte(strings.Join(fields, "\n")), sig) {
		return errors.New("invalid signature")
	}
	return nil
}

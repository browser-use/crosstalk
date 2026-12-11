package broker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/browser-use/crosstalk/internal/store"
)

// Policy says which agents may message which. A nil Policy allows everything.
//
// The file is JSON: {"allow": {"<sender>": ["<recipient>", ...], ...}}. "*" as a sender applies to every sender, and
// "*" as a recipient means anyone. With a policy loaded, a sender it does not name (directly or through "*") may
// message nobody.
type Policy struct {
	Allow map[string][]string `json:"allow"`
}

// LoadPolicy reads a policy file.
func LoadPolicy(path string) (*Policy, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // The operator names the file.
	if err != nil {
		return nil, err
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("policy %s: more than one JSON value", path)
	}
	for from, tos := range p.Allow {
		for _, id := range append([]string{from}, tos...) {
			if id != "*" && !store.ValidAgentID(id) {
				return nil, fmt.Errorf("policy %s: %q is not an agent ID or *", path, id)
			}
		}
	}
	return &p, nil
}

// Allows reports whether from may message to.
func (p *Policy) Allows(from, to string) bool {
	if p == nil {
		return true
	}
	for _, list := range [][]string{p.Allow[from], p.Allow["*"]} {
		if slices.Contains(list, to) || slices.Contains(list, "*") {
			return true
		}
	}
	return false
}

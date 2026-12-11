// Package transcript is what an agent reports about its own work: the messages it got, what it said and the tools it
// used, with long text cut and anything shaped like a secret masked.
package transcript

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Entry is one line of an agent's transcript. Entries are only added: a later one with the same ID replaces the earlier
// one for a reader, such as a tool call that was running and then completed.
type Entry struct {
	Seq        int64     `json:"seq,omitempty"` // the broker's
	ID         string    `json:"id"`            // unique per agent, with Status
	ThreadID   string    `json:"thread_id,omitempty"`
	TurnID     string    `json:"turn_id,omitempty"`
	Kind       string    `json:"kind"`   // turn, message, agent, tool or error
	Status     string    `json:"status"` // such as running, completed or failed
	MessageID  string    `json:"message_id,omitempty"`
	From       string    `json:"from,omitempty"` // who sent a message; empty if it did not come from the broker
	Name       string    `json:"name,omitempty"` // the tool
	Input      string    `json:"input,omitempty"`
	Text       string    `json:"text,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	At         time.Time `json:"at"`
}

// Kinds are the kinds of entry.
var Kinds = map[string]bool{"turn": true, "message": true, "agent": true, "tool": true, "error": true}

// Limits on an entry's text, in bytes.
const (
	MaxInput    = 8 << 10
	MaxToolText = 4 << 10
	MaxText     = 32 << 10
	maxMasked   = 2 << 20 // text longer than this is left out: cutting before masking would lose what names a secret
)

// Masker hides secrets: anything shaped like one, and the given literals.
type Masker struct{ Literals []string }

// Entry masks and cuts e's text.
func (m Masker) Entry(e *Entry) {
	limit := MaxText
	if e.Kind == "tool" {
		limit = MaxToolText
	}
	e.Input = Cut(m.Text(e.Input), MaxInput)
	e.Text = Cut(m.Text(e.Text), limit)
	e.Name = Cut(m.Text(e.Name), 200)
}

const secret = "[secret]"

const secretWord = `(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|cookie)`

var (
	privateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)`)
	// Headers whose whole value is secret.
	header = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-[\w-]*(?:key|token|secret|auth))(\\*["']?\s*[:=]\s*\\*["']?)[^"'\r\n\\]+`)
	// Tokens known by their prefix.
	prefixed   = regexp.MustCompile(`\b(?:(?:sk|rk|pk)[-_][A-Za-z0-9_-]{16,}|(?:gh[pousr]_|github_pat_|glpat-|xox[a-z]-|xapp-|whsec_|ctk_|npm_|hf_|AIza|ya29\.|SG\.|dop_v1_|lin_api_|shp[a-z]{2}_|ntn_|pplx-|exe[0-9]+[._])[A-Za-z0-9._~+/=-]{12,}|bu_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){1,2})`)
	authScheme = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{12,})`)
	userinfo   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@"']*:)[^\s/@"']+@`)
	userFlag   = regexp.MustCompile(`(\s(?:-u|--user)[ =]?\\*["']?[^\s:"'\\]+:)[^\s"'\\]+`)
	// name=value, name: value, "name": "value" and --name value.
	assigned = regexp.MustCompile(`(?i)(/?[\w.-]*` + secretWord + `[\w.-]*)(\\*["']?\s*(?::=|[:=])\s*)(\\*"[^"]*"|'[^']*'|[^\s"'\\,;&}]+)`)
	flagged  = regexp.MustCompile(`(?i)(--[\w-]*` + secretWord + `[\w-]*)(\s+)(\\*"[^"]*"|'[^']*'|[^\s"'\\,;&}-][^\s"'\\,;&}]{3,})`)
	// Text typed into another program, where a password has no shape of its own.
	// name: {…} and name: […], whole or cut off.
	block     = regexp.MustCompile(`(?i)(/?[\w.-]*` + secretWord + `[\w.-]*)\\*["']?\s*(?::=|[:=])\s*[{\[]`)
	typed     = regexp.MustCompile(`(?i)(?:\.(?:fill|type|typewrite|send_keys|sendKeys|set_text|set_edit_text|type_keys)|\b(?:pyautogui|keyboard)\.write|\b(?:fill_input|fill_text|type_text|typeText|insertText|insert_text|pressSequentially|press_sequentially|setValue|set_value))\(`)
	keystroke = regexp.MustCompile(`(?i)(\bkeystroke\s+|\bset\s+(?:the\s+)?value\s+of\s[^"'\n]{0,200}(?:"[^"\n]{0,200}"[^"'\n]{0,200}){0,3}\sto\s+)(?:\\*"[^"]*"|'[^']*')`)
	// Arguments that are secrets by the command's own rules.
	argument = regexp.MustCompile(`(?i)(\bsshpass\s+-p\s*|\bsecurity\s[^\n]{0,200}?\s-w\s+|\bcliclick\s[^\n]{0,200}?\bt:)[^\n]*`)
	// Commands that print a secret, which may have no shape of its own.
	printing = regexp.MustCompile(`(?i)\bsecurity\s+find-(?:generic|internet)-password|\bop\s+(?:read|item\s+get)\b|\bpass\s+show\b|\bgh\s+auth\s+token|\bgcloud\s+auth\s+print|\bpbpaste\b|\b(?:cat|head|tail|less|more|bat|sed|base64)\b[^\n;|]*(?:(?:token|secret|password|credentials?)["']?(?:[\s;|)]|$)|\.netrc|\.env\b|\.pem\b|/id_(?:rsa|ed25519)\b)`)
	hexRun   = regexp.MustCompile(`(sha256:)?\b[0-9a-fA-F]{64,}\b`)
	tokenRun = regexp.MustCompile(`[A-Za-z0-9_+=-]{32,}`)

	secretName = regexp.MustCompile(`(?i)` + secretWord)
	countName  = regexp.MustCompile(`(?i)(?:tokens|token_?(?:count|usage|limit|budget)s?|tokenizer)$`)
	typingTool = regexp.MustCompile(`(?i)(?:^|[._-])(?:type|fill|paste|keystrokes?|insert|set_?value|set_?text)(?:$|[._-])`)
)

// Text masks what is shaped like a secret in s. Text that is already masked stays as it is.
func (m Masker) Text(s string) string {
	if len(s) > maxMasked {
		return fmt.Sprintf("[%d bytes left out]", len(s))
	}
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
	for _, l := range m.Literals {
		if len(l) >= 4 {
			s = strings.ReplaceAll(s, l, secret)
		}
	}
	s = privateKey.ReplaceAllString(s, secret)
	s = hideBlocks(s)
	s = header.ReplaceAllString(s, "${1}${2}"+secret)
	s = userinfo.ReplaceAllString(s, "${1}"+secret+"@")
	s = prefixed.ReplaceAllString(s, secret)
	s = authScheme.ReplaceAllStringFunc(s, func(match string) string {
		g := authScheme.FindStringSubmatch(match)
		if len(g[3]) < 24 && !strings.ContainsAny(g[3], "0123456789") { // a word
			return match
		}
		return g[1] + g[2] + secret
	})
	s = userFlag.ReplaceAllString(s, "${1}"+secret)
	s = replaceValue(assigned, s)
	s = replaceValue(flagged, s)
	s = hideTyped(s)
	s = keystroke.ReplaceAllString(s, "${1}[typed text]")
	s = argument.ReplaceAllString(s, "${1}"+secret)
	s = hexRun.ReplaceAllStringFunc(s, func(match string) string {
		if strings.HasPrefix(match, "sha256:") {
			return match
		}
		return secret
	})
	return tokenRun.ReplaceAllStringFunc(s, func(match string) string {
		if looksRandom(match) {
			return secret
		}
		return match
	})
}

// replaceValue masks the third group of each match, keeping its quotes, unless the name is a count or the value names
// a variable or placeholder.
func replaceValue(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(match string) string {
		g := re.FindStringSubmatch(match)
		value := g[3]
		open := value[:len(value)-len(strings.TrimLeft(value, `\"'`))]
		bare := strings.Trim(value, `\"'`)
		path := strings.HasPrefix(g[1], "/") && strings.Contains(g[2], ":")
		if path || countName.MatchString(g[1]) || bare == "" || bare == secret || strings.HasPrefix(bare, "[secret") ||
			strings.HasPrefix(bare, "$") || (strings.HasPrefix(bare, "<") && strings.HasSuffix(bare, ">")) {
			return match
		}
		return g[1] + g[2] + open + secret + open
	})
}

const typedText = "[typed text])"

// hideTyped leaves out the arguments of calls that type text.
func hideTyped(s string) string {
	var out strings.Builder
	for {
		at := typed.FindStringIndex(s)
		if at == nil {
			out.WriteString(s)
			return out.String()
		}
		out.WriteString(s[:at[1]])
		out.WriteString(typedText)
		s = s[at[1]:]
		if rest, ok := strings.CutPrefix(s, typedText); ok {
			s = rest
			continue
		}
		// To the call's end, however its quotes are read, and at least to the end of its line.
		end := strings.IndexByte(s, '\n')
		if end < 0 {
			end = len(s)
		}
		s = s[max(end, closing(s, "", false), closing(s, "\"'`", true), closing(s, "\"'`", false)):]
	}
}

// hideBlocks leaves out objects and lists under secret-looking names.
func hideBlocks(s string) string {
	var out strings.Builder
	for {
		at := block.FindStringSubmatchIndex(s)
		if at == nil {
			out.WriteString(s)
			return out.String()
		}
		name, open := s[at[2]:at[3]], at[1]-1
		if countName.MatchString(name) || strings.HasPrefix(name, "/") || strings.HasPrefix(s[open:], secret) {
			out.WriteString(s[:at[1]])
			s = s[at[1]:]
			continue
		}
		out.WriteString(s[:open])
		out.WriteString(secret)
		s = s[at[1]:]
		s = s[max(closing(s, "", false), closing(s, "\"'", true), closing(s, "\"'", false)):]
	}
}

// closing is the end of the bracket s is inside of, or of s if it does not close. Brackets inside the given quotes do
// not count; escapes says whether a backslash escapes a quote.
func closing(s, quotes string, escapes bool) int {
	depth, quote := 1, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case escapes && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case strings.IndexByte(quotes, c) >= 0:
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

func encode(v any) string {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSpace(out.String())
}

// PrintsSecret says whether a command prints a secret, so its output is not shown.
func PrintsSecret(command string) bool { return printing.MatchString(command) }

// looksRandom says whether a long run of token characters is random: mixed case with digits and high entropy.
func looksRandom(s string) bool {
	var lower, upper, digit int
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
		switch {
		case r >= 'a' && r <= 'z':
			lower++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= '0' && r <= '9':
			digit++
		}
	}
	if lower < 2 || upper < 2 || digit < 2 {
		return false
	}
	var bits float64
	for _, n := range counts {
		p := float64(n) / float64(len(s))
		bits -= p * math.Log2(p)
	}
	return bits >= 4
}

// Arguments is a tool call's JSON arguments as text: values of secret-looking names and text typed into another
// program are left out. Other text still needs Text.
func Arguments(tool string, raw json.RawMessage) (text string, typing bool) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(raw) == 0 || dec.Decode(&v) != nil || v == nil {
		return "", typingTool.MatchString(tool)
	}
	if s, ok := v.(string); ok { // JSON in a string, or plain text
		if json.Valid([]byte(s)) && strings.HasPrefix(strings.TrimSpace(s), "{") {
			return Arguments(tool, json.RawMessage(s))
		}
		if typingTool.MatchString(tool) {
			return "[typed text]", true
		}
		return s, false
	}
	typing = typingTool.MatchString(tool) || typesText(v)
	return encode(hide(v, false, typing)), typing
}

// typesText says whether any part of v is an action that types text.
func typesText(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if s, ok := x.(string); ok && (k == "action" || k == "type") && typingTool.MatchString(s) {
				return true
			}
			if typesText(x) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if typesText(x) {
				return true
			}
		}
	}
	return false
}

// shownKeys are the arguments of a typing tool that say where it types, not what.
var shownKeys = map[string]bool{"action": true, "type": true, "app": true, "bundle_id": true, "window": true, "window_id": true, "element": true,
	"element_id": true, "element_index": true, "selector": true, "ref": true, "target": true, "role": true, "index": true}

func hide(v any, all, typing bool) any {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if _, ok := x.(string); ok && typing && shownKeys[strings.ToLower(k)] {
				continue
			}
			v[k] = hide(x, all || (secretName.MatchString(k) && !countName.MatchString(k)), typing)
		}
		return v
	case []any:
		for i := range v {
			v[i] = hide(v[i], all, typing)
		}
		return v
	case nil, bool:
		return v
	case string:
		if typing && !all {
			return "[typed text]"
		}
	}
	if all {
		return secret
	}
	return v
}

// Cut shortens s to about limit bytes, keeping its start and its end.
func Cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	head, tail := limit*3/4, len(s)-limit/4
	for head > 0 && !utf8.RuneStart(s[head]) {
		head--
	}
	for tail < len(s) && !utf8.RuneStart(s[tail]) {
		tail++
	}
	return s[:head] + fmt.Sprintf("\n[… %d bytes cut …]\n", tail-head) + s[tail:]
}

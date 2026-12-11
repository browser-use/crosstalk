package transcript

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTextMasksSecrets(t *testing.T) {
	m := Masker{Literals: []string{"literal-from-the-environment"}}
	const key = "AbCdEf0123456789GhIjKlMnOpQrStUv" // random-looking
	for _, s := range []string{
		"Authorization: Bearer abc123def456ghi789",
		`curl -H "Authorization: Basic abc123def456ghi789" https://x`,
		`-H 'Cookie: sid=hunter2hunter2; other=hunter2hunter2'`,
		`{"headers":{"X-Api-Key":"hunter2hunter2"}}`,
		"OPENAI_API_KEY=sk-proj-abcdefghijklmnop1234",
		"export DB_PASSWORD='hunter2hunter2'",
		`{"password": "hunter2hunter2"}`,
		`{\"client_secret\":\"hunter2hunter2\"}`,
		"tool --token hunter2hunter2 --verbose",
		"tool --api-key=hunter2hunter2",
		"postgres://user:hunter2hunter2@host/db",
		"curl -u user:hunter2hunter2 https://x",
		"ctk_0123456789abcdef0123456789abcdef", "ghp_abcdefghij0123456789abcdefghij012345", "AKIAABCDEFGHIJKLMNOP",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\ncut off here",
		`tell application "System Events" to keystroke "hunter2hunter2"`,
		`page.locator("#p").fill("hunter2hunter2")`,
		"value " + key + " end", strings.Repeat("0a1b2c3d", 8),
		`{"credentials":{"user":"hunter2","pin":1234}}`, "{\"a\":1}\n{\"token\":[\"hunter2\"]}",
		`page.fill(getSelector(), "hunter2")`, "page.fill(\n  '#p',\n  'hunter2')", `el.type("a) hunter2")`, `x = page.fill("hunter2`,
		`{"credentials":{"pin":777},"padding":"aaa`, `Result: {"credentials":{"a":["}"],"pin":777}} done`, `token = [777, 778]`, `credentials = {'a': '}', 'pin': 'hunter2'} `,
		"page.fill(\")\n hunter2\")", `\"page.fill(\\\"#p\\\", \\\")hunter2\\\")\"`,
		`pyautogui.write("hunter2")`, `pyautogui.typewrite('hunter2', interval=1)`, `el.send_keys("hunter2")`,
		`set value of text field "pw" of window 1 to "hunter2"`, "sshpass -p hunter2 ssh x", "security add-generic-password -a x -w hunter2", "cliclick c:1,2 t:'hunter2 x'",
		"PASSWORD=hunter2", "password: hunter2", "curl -d 'password=hunter2&x=1' https://x", `say --token hunter2`,
		"a literal-from-the-environment b",
	} {
		got := m.Text(s)
		for _, bad := range []string{"hunter2", "1234}", "777", "abc123def", "abcdefghij", "0123456789abcdef", "ABCDEFGHIJ", "\nabc\n", "cut off here", key, "0a1b2c3d", "literal-from"} {
			if strings.Contains(got, bad) && strings.Contains(s, bad) {
				t.Errorf("%q still shows %q: %q", s, bad, got)
			}
		}
		if again := m.Text(got); again != got {
			t.Errorf("masked twice: %q then %q", got, again)
		}
	}
}

func TestTextKeepsOrdinaryText(t *testing.T) {
	for _, s := range []string{
		"git checkout aa211dd0f1e2d3c4b5a697887766554433221100",
		"image sha256:" + strings.Repeat("ab12", 16),
		"m_0123456789abcdef01234567 in 01a1b970-c06f-7a10-9d52-0123456789ab",
		"max_tokens: 4096", "a basic understanding of the bearer arrangement",
		"/Users/me/Documents/Codex/2026-11-08/agent-bridge/notes.md",
		"/tmp/secret: notes", `{"token_usage":{"input_tokens":12}}`, `Result: {"a":[1,{"b":"c"}]}`, `{"b":1, "a":[2]}`, "if type(x) is str:", "tokens: 12, total_tokens=34",
		"TOKEN=$OTHER", "api_key=<your-key>", "Fixed the test and pushed the branch.",
	} {
		if got := (Masker{}).Text(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestArguments(t *testing.T) {
	for _, c := range []struct{ tool, in, want string }{
		{"x.get", `{"url":"https://a?b=1&c=<d>","n":1}`, `{"n":1,"url":"https://a?b=1&c=<d>"}`},
		{"x.get", `{"credentials":{"user":"a","pin":1234,"on":true}}`, `{"credentials":{"on":true,"pin":"[secret]","user":"[secret]"}}`},
		{"desktop.type_text", `{"text":"hunter2","delay":1}`, `{"delay":1,"text":"[typed text]"}`},
		{"desktop.computer", `{"action":"type","text":"hunter2"}`, `{"action":"type","text":"[typed text]"}`},
		{"computer", `{"action":"type","data":"hunter2","x":3}`, `{"action":"type","data":"[typed text]","x":3}`},
		{"desktop.computer", `{"actions":[{"type":"type","text":"hunter2"}]}`, `{"actions":[{"text":"[typed text]","type":"type"}]}`},
		{"x.run", `"{\"password\":\"hunter2\"}"`, `{"password":"[secret]"}`},
		{"x.run", `null`, ""},
		{"x.run", ``, ""},
	} {
		if got, _ := Arguments(c.tool, json.RawMessage(c.in)); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.tool, c.in, got, c.want)
		}
	}
}

func TestEntryCutsAfterMasking(t *testing.T) {
	e := Entry{Kind: "tool", Text: strings.Repeat("é", MaxToolText) + " ghp_abcdefghij0123456789abcdefghij012345", Input: strings.Repeat("x ", MaxInput)}
	Masker{}.Entry(&e)
	if len(e.Text) > MaxToolText+64 || len(e.Input) > MaxInput+64 || !utf8.ValidString(e.Text) || strings.Contains(e.Text, "abcdefghij") ||
		!strings.Contains(e.Text, "bytes cut") || !strings.HasSuffix(e.Text, "[secret]") {
		t.Errorf("cut to %d and %d bytes: …%q", len(e.Text), len(e.Input), e.Text[len(e.Text)-60:])
	}
	e = Entry{Kind: "tool", Text: `{"credentials":{"pin":"hunter2"},"padding":"` + strings.Repeat("a", 100<<10) + `"}`}
	Masker{}.Entry(&e)
	if strings.Contains(e.Text, "hunter2") {
		t.Errorf("cut before it was masked: %q", e.Text[:80])
	}
	e = Entry{Kind: "agent", Text: strings.Repeat("a ", 33<<10) + `{"credentials":{"value":"` + strings.Repeat("b", 40<<10) + `hunter2"}}`}
	Masker{}.Entry(&e)
	if strings.Contains(e.Text, "hunter2") {
		t.Errorf("cut before it was masked: %q", e.Text[len(e.Text)-80:])
	}
	e = Entry{Kind: "agent", Text: strings.Repeat("x", maxMasked+1)}
	Masker{}.Entry(&e)
	if e.Text != "[2097153 bytes left out]" {
		t.Errorf("huge text: %d bytes", len(e.Text))
	}
	e = Entry{Kind: "agent", Text: strings.Repeat("x.fill(", (256<<10)/7)}
	start := time.Now()
	Masker{}.Entry(&e)
	if took := time.Since(start); took > 60*time.Second || len(e.Text) > MaxText+64 {
		t.Errorf("huge text: %d bytes after %s", len(e.Text), took)
	}
}

func TestPrintsSecret(t *testing.T) {
	for command, want := range map[string]bool{
		"security find-generic-password -s x -w": true, "op read op://a/b": true, "gh auth token": true, "pbpaste": true,
		"cat ~/.config/x/token": true, "cat 'a/secret' | head": true, "head -3 .env": true, "cat ~/.ssh/id_ed25519": true, "/bin/zsh -lc 'cat ~/.netrc'": true,
		"cat internal/token.go": false, "sed -n 1,5p secrets_test.go": false, "ls token": false, "go test ./...": false, "cat environment.md": false,
	} {
		if got := PrintsSecret(command); got != want {
			t.Errorf("%q: %v", command, got)
		}
	}
}

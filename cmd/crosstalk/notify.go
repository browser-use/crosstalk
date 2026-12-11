package main

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/browser-use/crosstalk/internal/store"
)

func notificationScript(m store.Message, checked bool) string {
	var check, body string
	if checked {
		check, body, _ = strings.Cut(m.Body, "\n")
	} else {
		body = cleanApprovalBody(m.Body, false)
	}
	body = cleanApprovalBody(notificationLine(body), false)
	if chars := []rune(body); len(chars) > 120 {
		body = string(chars[:120])
	}
	script := "display notification " + appleScriptText(body) + " with title " + appleScriptText(notificationLine("From "+m.From))
	if checked {
		script += " subtitle " + appleScriptText(notificationLine(check))
	}
	return script
}

func notificationLine(value string) string {
	return strings.Map(func(char rune) rune {
		if unicode.IsControl(char) || unicode.In(char, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return char
	}, value)
}

func appleScriptText(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

func notifyMessage(ctx context.Context, m store.Message, checked bool) {
	if runtime.GOOS != "darwin" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "osascript", "-e", notificationScript(m, checked)).Run()
}

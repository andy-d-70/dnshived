package loglevel

import (
	"context"
	"io"
	"log"
	"slices"
	"strings"
)

// Capture puts the level filter in front of the standard logger of a program that logs with package log.
func Capture(w io.Writer) {
	w = NonBlocking(w)
	log.SetOutput(Writer(w))
	mu.Lock()
	captured = w
	mu.Unlock()
	go Summarize(context.Background())
}

// Writer filters the finished lines of a log.Logger by level and passes them on to w.
func Writer(w io.Writer) io.Writer { return filter{w} }

type filter struct{ w io.Writer }

// Subsystems that are always written: logins, operator actions and changes of the node itself.
var alwaysSubsystems = []string{"API", "AUDIT", "AUTH", "BOOTSTRAP", "CATCHUP", "DECOMMISSION", "INIT", "LAB", "PASSWORD", "PENDING", "RESET"}

var warningWords = []string{"warn", "error", "deny", "denied", "fail", "refus", "cannot", "reject", "invalid", "damaged", "fatal", "panic", "no answer",
	"deadline reached", "dropped", "expired", "in use", "lost", "mismatch", "missing", "no such", "timed out", "timeout", "unreachable"}

func (f filter) Write(p []byte) (int, error) {
	text := strings.TrimSuffix(string(p), "\n")
	msg := withoutTime(text)
	tag := tagOf(msg)
	l := line{level: Info, text: text, w: f.w}
	lower := strings.ReplaceAll(strings.ToLower(msg), " 0 failed", "")
	always := slices.Contains(alwaysSubsystems, subsystem(tag)) || tag == "PROBE:HISTORY" || strings.HasPrefix(msg, "query ")
	if !always && slices.ContainsFunc(warningWords, func(word string) bool { return strings.Contains(lower, word) }) {
		l.level = Warning
	}
	switch m := mode.Load(); {
	case always:
		emit(l)
	case m == modeAuto:
		route(tag, scopeText(msg), l)
	case l.level >= Level(m):
		emit(l)
	}
	return len(p), nil
}

// withoutTime drops the date and time a log.Logger puts in front.
func withoutTime(s string) string {
	if len(s) > 20 && s[4] == '/' && s[7] == '/' && s[13] == ':' {
		return s[20:]
	}
	return s
}

// scopeText returns the scope or interface a finished line names. A word without a digit, "-" or "_" is taken
// as ordinary text, so such a line is written rather than summed up.
func scopeText(msg string) string {
	for _, marker := range []string{"scope ", "scope=", "client interface "} {
		_, rest, ok := strings.Cut(msg, marker)
		if !ok {
			continue
		}
		end := strings.IndexFunc(rest, func(r rune) bool {
			return !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
		})
		if end < 0 {
			end = len(rest)
		}
		if name := strings.TrimRight(rest[:end], "."); strings.ContainsAny(name, "-_0123456789") {
			return name
		}
	}
	return ""
}

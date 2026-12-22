package loglevel

import (
	"context"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Level int32

const (
	Debug Level = iota
	Info
	Warning
)

const (
	escalateFor    = 5 * time.Minute
	summaryEvery   = time.Hour
	summaryMaxTags = 12
	burstFor       = 10 * time.Second
	burstTick      = 2 * time.Second
	burstNames     = 8
	warnBurstFor   = 30 * time.Second
	warnBurstNames = 100
	heldMax        = 4096
	heldAge        = 2 * time.Minute
	heldShown      = 20
)

// line is one message on its way out; w is nil for the standard logger.
type line struct {
	level Level
	text  string
	w     io.Writer
}

type heldLine struct {
	line
	at         time.Time
	sub, scope string
}

type burst struct {
	tag   string
	level Level
	until time.Time
	more  int
	names []string
	w     io.Writer
}

var (
	mode atomic.Int32

	mu         sync.Mutex
	escalated  = map[string]time.Time{}
	suppressed = map[string]int{}
	lastValue  = map[string]string{}
	bursts     = map[string]*burst{}
	held       [heldMax]heldLine
	heldNext   int
	captured   io.Writer
	now        = time.Now

	outMu   sync.Mutex
	journal = os.Getenv("JOURNAL_STREAM") != ""
)

const modeAuto int32 = -1

func init() {
	mode.Store(modeAuto)
}

func Set(name string) error {
	switch name {
	case "", "auto":
		mode.Store(modeAuto)
	case "debug":
		mode.Store(int32(Debug))
	case "info":
		mode.Store(int32(Info))
	case "warning":
		mode.Store(int32(Warning))
	default:
		return fmt.Errorf("log_level: invalid value %q (must be auto, debug, info, or warning)", name)
	}
	return nil
}

func Current() string {
	switch m := mode.Load(); {
	case m == modeAuto:
		return "auto"
	case Level(m) == Debug:
		return "debug"
	case Level(m) == Info:
		return "info"
	default:
		return "warning"
	}
}

func Debugf(format string, args ...any) {
	logf(Debug, format, args...)
}

func Infof(format string, args ...any) {
	logf(Info, format, args...)
}

func Warnf(format string, args ...any) {
	logf(Warning, format, args...)
}

// Setting is the level as the configuration stores it, "" for auto.
func Setting() string {
	if c := Current(); c != "auto" {
		return c
	}
	return ""
}

// Stepf logs at info when ok, and at warning otherwise.
func Stepf(ok bool, format string, args ...any) {
	if ok {
		Infof(format, args...)
		return
	}
	Warnf(format, args...)
}

// InfoOnChange logs at info when value differs from the last value seen for key; a repeat is logged only in debug
// mode (an escalated subsystem would otherwise print every repeat), and counted for the summary in auto mode.
func InfoOnChange(key, value, format string, args ...any) {
	if changedValue(key, value) {
		Infof(format, args...)
		return
	}
	repeat(format, args...)
}

// WarnOnChange is InfoOnChange at warning level.
func WarnOnChange(key, value, format string, args ...any) {
	if changedValue(key, value) {
		Warnf(format, args...)
		return
	}
	repeat(format, args...)
}

func changedValue(key, value string) bool {
	mu.Lock()
	defer mu.Unlock()
	changed := lastValue[key] != value
	lastValue[key] = value
	return changed
}

func repeat(format string, args ...any) {
	switch m := mode.Load(); {
	case m == modeAuto:
		count(tagOf(format))
	case Level(m) == Debug:
		emit(newLine(Debug, fmt.Sprintf(format, args...)))
	}
}

func logf(level Level, format string, args ...any) {
	m := mode.Load()
	if m != modeAuto {
		if level >= Level(m) {
			emit(newLine(level, fmt.Sprintf(format, args...)))
		}
		return
	}
	route(tagOf(format), scopeArg(format, args), newLine(level, fmt.Sprintf(format, args...)))
}

func newLine(level Level, msg string) line {
	mu.Lock()
	w := captured
	mu.Unlock()
	if w != nil {
		msg = now().Format("2006/01/02 15:04:05 ") + msg
	}
	return line{level: level, text: msg, w: w}
}

// route decides in auto mode what happens to one line: a warning brings out what was held back for its scope (or
// subsystem) and opens it up. Lines naming a scope are written once, per tag if routine and per wording if a warning,
// and then summed up; a summed warning neither releases nor opens anything.
func route(tag, scope string, l line) {
	sub := subsystem(tag)
	mu.Lock()
	out := endBursts()
	switch {
	case l.level == Warning:
		t := now()
		key := "sub:" + sub
		if scope != "" {
			key = "scope:" + scope
		}
		open := t.Before(escalated[key])
		if !open && scope != "" {
			wording := tag + "\x00" + strings.ReplaceAll(withoutTime(l.text), scope, "*")
			if b := bursts[wording]; b != nil {
				b.add(scope, warnBurstNames)
				hold(sub, scope, l)
				break
			}
			bursts[wording] = &burst{tag: tag, level: Warning, until: t.Add(warnBurstFor), w: l.w}
		}
		if !open {
			out = append(out, release(sub, scope)...)
		}
		if len(escalated) >= heldMax {
			maps.DeleteFunc(escalated, func(_ string, until time.Time) bool { return !t.Before(until) })
		}
		escalated[key] = t.Add(escalateFor)
		out = append(out, l)
	case isEscalated(sub, scope), l.level == Info && scope == "":
		out = append(out, l)
	case l.level == Info:
		if b := bursts[tag]; b != nil {
			b.add(scope, burstNames)
			hold(sub, scope, l)
		} else {
			bursts[tag] = &burst{tag: tag, level: Info, until: now().Add(burstFor), w: l.w}
			out = append(out, l)
		}
	default:
		suppressed[tag]++
		hold(sub, scope, l)
	}
	mu.Unlock()
	for _, o := range out {
		emit(o)
	}
}

func (b *burst) add(scope string, limit int) {
	b.more++
	if len(b.names) < limit {
		b.names = append(b.names, scope)
	}
}

func isEscalated(sub, scope string) bool {
	t := now()
	return t.Before(escalated["sub:"+sub]) || (scope != "" && t.Before(escalated["scope:"+scope]))
}

func hold(sub, scope string, l line) {
	held[heldNext] = heldLine{line: l, at: now(), sub: sub, scope: scope}
	heldNext = (heldNext + 1) % heldMax
}

// release takes the newest held lines of scope (or of sub when the warning names none), oldest first.
func release(sub, scope string) []line {
	since := now().Add(-heldAge)
	var out []line
	for i := 1; i <= heldMax && len(out) < heldShown; i++ {
		h := &held[(heldNext-i+heldMax)%heldMax]
		if h.text == "" || h.at.Before(since) {
			continue
		}
		if scope != "" && h.scope != scope || scope == "" && h.sub != sub {
			continue
		}
		out = append(out, line{level: h.level, text: "[HELD " + h.at.Format("15:04:05") + "] " + h.text, w: h.w})
		h.text = ""
	}
	slices.Reverse(out)
	return out
}

// endBursts closes the bursts whose window is over and returns their summary lines.
func endBursts() []line {
	var out []line
	t := now()
	for key, b := range bursts {
		if t.Before(b.until) {
			continue
		}
		delete(bursts, key)
		if b.more == 0 {
			continue
		}
		msg := fmt.Sprintf("[%s] %d more like this: %s", b.tag, b.more, strings.Join(b.names, ", "))
		if n := b.more - len(b.names); n > 0 {
			msg += fmt.Sprintf(" (+%d)", n)
		}
		if b.w != nil {
			msg = t.Format("2006/01/02 15:04:05 ") + msg
		}
		out = append(out, line{level: b.level, text: msg, w: b.w})
	}
	return out
}

func flushBursts() {
	mu.Lock()
	out := endBursts()
	mu.Unlock()
	for _, o := range out {
		emit(o)
	}
}

// emit writes one line; under systemd a warning carries the syslog warning priority.
func emit(l line) {
	prefix := ""
	if journal && l.level == Warning {
		prefix = "<4>"
	}
	switch {
	case l.w != nil:
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = io.WriteString(l.w, prefix+l.text+"\n")
	case prefix != "":
		log.New(log.Writer(), prefix, log.Flags()).Print(l.text)
	default:
		log.Print(l.text)
	}
}

// scopeArg returns the argument that names the scope or interface the message is about.
func scopeArg(format string, args []any) string {
	for _, marker := range []string{"scope %", "scope=%", "client interface %"} {
		i := strings.Index(format, marker)
		if i < 0 {
			continue
		}
		before := strings.ReplaceAll(format[:i+len(marker)-1], "%%", "")
		if n := strings.Count(before, "%"); n < len(args) {
			return fmt.Sprint(args[n])
		}
	}
	return ""
}

// tagOf returns the bracketed tag of a format string, e.g. "AGENT:TOKEN_ACQ" for "[AGENT:TOKEN_ACQ] ...".
func tagOf(format string) string {
	if !strings.HasPrefix(format, "[") {
		return ""
	}
	end := strings.IndexByte(format, ']')
	if end < 2 {
		return ""
	}
	return format[1:end]
}

func subsystem(tag string) string {
	sub, _, _ := strings.Cut(tag, ":")
	return sub
}

func count(tag string) {
	mu.Lock()
	suppressed[tag]++
	mu.Unlock()
}

// Summarize ends the bursts and, once per summaryEvery, logs one line listing the suppressed debug messages.
func Summarize(ctx context.Context) {
	t := time.NewTicker(summaryEvery)
	defer t.Stop()
	b := time.NewTicker(burstTick)
	defer b.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.C:
			flushBursts()
		case <-t.C:
			flushSummary()
		}
	}
}

func flushSummary() {
	if mode.Load() != modeAuto {
		return
	}
	mu.Lock()
	counts := suppressed
	suppressed = map[string]int{}
	mu.Unlock()
	if len(counts) == 0 {
		return
	}
	tags := make([]string, 0, len(counts))
	for tag := range counts {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	var parts []string
	for i, tag := range tags {
		if i == summaryMaxTags {
			parts = append(parts, fmt.Sprintf("+%d more", len(tags)-summaryMaxTags))
			break
		}
		parts = append(parts, fmt.Sprintf("%s x%d", tag, counts[tag]))
	}
	emit(newLine(Info, fmt.Sprintf("[LOG:SUMMARY] routine messages in the last %s, not logged at auto: %s", summaryEvery, strings.Join(parts, ", "))))
}

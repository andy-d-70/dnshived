// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"strings"
)

// importLine is one record line to read. bad says why it cannot be read, note is shown with it when it can.
type importLine struct {
	text, note, bad string
}

// maxParenthesisLines bounds how far a ( is followed to its ).
const maxParenthesisLines = 500

const dnsmasqAddressNote = "dnsmasq answers this for every name below it as well; only the name itself is imported"

// importLines splits pasted text into record lines: a record in parentheses becomes one line, a hosts line with several
// names one line per name, and dnsmasq's host-record= and address= the zone lines they stand for.
func importLines(text string) (out []importLine, cut bool) {
	raws := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	if len(raws) > importMaxLines {
		raws, cut = raws[:importMaxLines], true
	}
	for i := 0; i < len(raws); i++ {
		raw := raws[i]
		if joined, last, ok := joinParentheses(raws, i); ok {
			raw, i = joined, last
		}
		out = append(out, expandImportLine(raw)...)
		if len(out) > importMaxLines {
			return out[:importMaxLines], true
		}
	}
	return out, cut
}

// scanParentheses returns the line without its comment and without parentheses, and how many stay open. Both only
// count outside a quoted string.
func scanParentheses(s string) (clean string, open int) {
	var b strings.Builder
	inQ, esc := false, false
	for _, c := range s {
		switch {
		case esc:
			esc = false
		case inQ && c == '\\':
			esc = true
		case c == '"':
			inQ = !inQ
		case !inQ && c == ';':
			return b.String(), open
		case !inQ && c == '(':
			open++
			c = ' '
		case !inQ && c == ')':
			open--
			c = ' '
		}
		b.WriteRune(c)
	}
	return b.String(), open
}

func joinParentheses(raws []string, i int) (joined string, last int, ok bool) {
	clean, open := scanParentheses(raws[i])
	if open <= 0 || strings.HasPrefix(strings.TrimSpace(raws[i]), "#") {
		return "", 0, false
	}
	var b strings.Builder
	b.WriteString(clean)
	for j := i + 1; j < len(raws) && j-i < maxParenthesisLines; j++ {
		c, o := scanParentheses(raws[j])
		b.WriteString(" " + c)
		if open += o; open <= 0 {
			return b.String(), j, true
		}
	}
	// Never closed: the following lines are records of their own.
	return "", 0, false
}

func expandImportLine(raw string) []importLine {
	trim := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(trim, "host-record="):
		return expandHostRecord(trim)
	case strings.HasPrefix(trim, "address=/"):
		return expandDnsmasqAddress(trim)
	}
	if raw == "" || raw[0] == ' ' || raw[0] == '\t' {
		return []importLine{{text: raw}}
	}
	line, _, _ := strings.Cut(trim, "#")
	f := splitZoneFields(line)
	if len(f) >= 2 {
		if _, ok := addrType(f[0]); ok && !isImportType(f[1]) && !strings.EqualFold(f[1], "IN") && !isPlainNumber(f[1]) {
			var out []importLine
			for _, name := range f[1:] {
				out = append(out, importLine{text: f[0] + " " + name})
			}
			return out
		}
	}
	return []importLine{{text: raw}}
}

func dnsmasqZoneLine(name, ttl, addr, typ string) string {
	if strings.Contains(name, ".") && !strings.HasSuffix(name, ".") {
		name += "."
	}
	if ttl != "" {
		ttl += " "
	}
	return name + " " + ttl + "IN " + typ + " " + addr
}

func expandHostRecord(trim string) []importLine {
	var names, addrs []string
	ttl := ""
	for _, part := range strings.Split(strings.TrimPrefix(trim, "host-record="), ",") {
		part = strings.TrimSpace(part)
		switch _, isAddr := addrType(part); {
		case part == "":
		case isAddr:
			addrs = append(addrs, part)
		case isPlainNumber(part):
			ttl = part
		default:
			names = append(names, part)
		}
	}
	if len(names) == 0 || len(addrs) == 0 {
		return []importLine{{text: trim, bad: "a host-record needs a name and an address"}}
	}
	var out []importLine
	for _, name := range names {
		for _, addr := range addrs {
			typ, _ := addrType(addr)
			if len(out) > importMaxLines {
				return out
			}
			out = append(out, importLine{text: dnsmasqZoneLine(name, ttl, addr, typ)})
		}
	}
	return out
}

func expandDnsmasqAddress(trim string) []importLine {
	parts := strings.Split(strings.TrimPrefix(trim, "address=/"), "/")
	addr := strings.TrimSpace(parts[len(parts)-1])
	typ, ok := addrType(addr)
	if !ok || len(parts) < 2 {
		return []importLine{{text: trim, bad: fmt.Sprintf("this address= line has no IP address to import (%q)", addr)}}
	}
	var out []importLine
	for _, name := range parts[:len(parts)-1] {
		if name == "" || name == "#" {
			out = append(out, importLine{text: trim, bad: "an address= line for all names cannot be a record"})
			continue
		}
		out = append(out, importLine{text: dnsmasqZoneLine(name, "", addr, typ), note: dnsmasqAddressNote})
	}
	return out
}

func originName(name, origin string) string {
	name = strings.ToLower(name)
	if strings.HasSuffix(name, ".") {
		return strings.TrimSuffix(name, ".")
	}
	return name + "." + origin
}

func originOwner(owner, origin string) string {
	switch {
	case owner == "@":
		return origin + "."
	case strings.HasSuffix(owner, ".") || isPlainNumber(owner) || strings.EqualFold(owner, "IN"):
		return owner
	}
	return owner + "." + origin + "."
}

func originTarget(target, origin, domain string) string {
	if target == "" || strings.HasSuffix(target, ".") {
		return target
	}
	abs := origin + "."
	if target != "@" {
		abs = target + "." + abs
	}
	if rel, ok := zoneHost(abs, domain); ok {
		return rel
	}
	return abs
}

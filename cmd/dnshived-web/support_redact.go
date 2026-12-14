// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"dnshived/internal/config"
)

// The redactor makes log and status text safe to hand to someone outside: passwords and keys are removed, and
// names and addresses become placeholders that stay the same within one file, so that lines can still be related.

var (
	supportSecretLine = regexp.MustCompile(`(?i)join code|one-time|\botp\b|passw|passphrase|authorization:|bearer `)
	supportEmail      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+`)
	supportMAC        = regexp.MustCompile(`\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
	supportIPv6       = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*`)
	supportIPv4       = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)
	supportLong       = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)
	supportHostField  = regexp.MustCompile(`(?i)\b((?:client[-_ ]?)?host(?:name)?[=: ]+)("[^"]*"|[^\s,)"]+)`)
	supportToken      = regexp.MustCompile(`[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?`)
)

type redactor struct {
	names   map[string]string // value -> placeholder
	domains []string          // local domains: every name below one is replaced
	secrets []string
	count   map[string]int
}

func newRedactor() *redactor {
	return &redactor{names: map[string]string{}, count: map[string]int{}}
}

func (r *redactor) name(kind, v string) string {
	if p, ok := r.names[v]; ok {
		return p
	}
	r.count[kind]++
	p := fmt.Sprintf("%s-%d", kind, r.count[kind])
	r.names[v] = p
	return p
}

func (r *redactor) secret(v string) {
	if len(v) >= 4 {
		r.secrets = append(r.secrets, v)
	}
}

// Keys whose values are settings words, not names.
var supportSettingKeys = map[string]bool{
	"type": true, "parent": true, "preferred_worker": true, "color": true, "lease_time": true, "mode": true,
	"role": true, "action": true, "state": true, "kind": true,
}

// learn collects the names the configuration holds, and its secrets.
func (r *redactor) learn(c config.Cluster) error {
	r.secret(c.PSK)
	r.secret(c.BackupPassword)
	for _, t := range c.APITokens {
		r.secret(t.Token)
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	var tree map[string]any
	if err := json.Unmarshal(b, &tree); err != nil {
		return err
	}
	for _, key := range []string{"scopes", "parked_scopes"} {
		scopes, _ := tree[key].(map[string]any)
		for _, n := range slices.Sorted(maps.Keys(scopes)) {
			r.name("scope", n)
		}
	}
	for _, d := range c.LocalDomains {
		if n := strings.Trim(strings.ToLower(d.Name), "."); n != "" {
			r.name("domain", n)
			r.domains = append(r.domains, n)
		}
	}
	for _, key := range []string{"scopes", "parked_scopes", "global_dns_records", "local_domains", "access",
		"default_dns_checks", "scope_defaults", "default_dhcp_options"} {
		r.walk(tree[key])
	}
	return nil
}

func (r *redactor) walk(v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if !supportSettingKeys[k] {
				r.walk(x[k])
			}
		}
	case []any:
		for _, e := range x {
			r.walk(e)
		}
	case string:
		for _, p := range strings.FieldsFunc(x, func(c rune) bool { return c == ',' || c == ' ' || c == '=' || c == '/' }) {
			p = strings.Trim(p, ".")
			if len(p) < 3 || strings.HasPrefix(p, "option") || strings.HasPrefix(p, "core-") ||
				strings.Trim(p, "0123456789.:smhd") == "" {
				continue
			}
			r.name("name", p)
		}
	}
}

func (r *redactor) lookup(token string) (string, bool) {
	if p, ok := r.names[token]; ok {
		return p, true
	}
	lower := strings.ToLower(token)
	for _, d := range r.domains {
		if strings.HasSuffix(lower, "."+d) {
			return r.name("host", lower), true
		}
	}
	p, ok := r.names[lower]
	return p, ok
}

// token replaces a known name, also where it is one part of a longer word such as DNSHIVED_<scope> or <scope>.leases.
func (r *redactor) token(t string) string {
	if p, ok := r.lookup(t); ok {
		return p
	}
	for _, sep := range []string{"_", "."} {
		if strings.Contains(t, sep) {
			parts := strings.Split(t, sep)
			for i := range parts {
				parts[i] = r.token(parts[i])
			}
			return strings.Join(parts, sep)
		}
	}
	for _, prefix := range []string{"leases-", "reservations-", "dnsmasq-"} {
		if rest, found := strings.CutPrefix(t, prefix); found {
			if p, ok := r.lookup(rest); ok {
				return prefix + p
			}
		}
	}
	return t
}

func (r *redactor) line(s string) string {
	if supportSecretLine.MatchString(s) {
		return "[line removed: it mentions a password or a code]"
	}
	for _, v := range r.secrets {
		s = strings.ReplaceAll(s, v, "[secret]")
	}
	s = supportEmail.ReplaceAllStringFunc(s, func(m string) string { return r.name("mail", m) })
	s = supportHostField.ReplaceAllString(s, "${1}[name]")
	s = supportMAC.ReplaceAllStringFunc(s, func(m string) string { return r.name("mac", strings.ToLower(m)) })
	s = supportIPv6.ReplaceAllStringFunc(s, func(m string) string {
		a, err := netip.ParseAddr(strings.TrimRight(m, ":."))
		if err != nil || a.IsLoopback() || a.IsUnspecified() {
			return m
		}
		return r.name("ip6", a.String())
	})
	s = supportIPv4.ReplaceAllStringFunc(s, func(m string) string {
		a, err := netip.ParseAddr(m)
		if err != nil || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || m == "255.255.255.255" {
			return m
		}
		return r.name("ip", m)
	})
	s = supportLong.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m, "0123456789") && strings.Trim(m, "0123456789-_/=+") != "" {
			return "[long value]"
		}
		return m
	})
	return supportToken.ReplaceAllStringFunc(s, r.token)
}

// journalLine also replaces the machine's host name, the second field of a short-iso journal line.
func (r *redactor) journalLine(s, node string) string {
	when, rest, ok := strings.Cut(s, " ")
	if !ok || len(when) < 19 || when[4] != '-' {
		return r.line(s)
	}
	_, msg, ok := strings.Cut(rest, " ")
	if !ok {
		return r.line(s)
	}
	return when + " " + node + " " + r.line(msg)
}

func (r *redactor) text(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = r.line(lines[i])
	}
	return strings.Join(lines, "\n")
}

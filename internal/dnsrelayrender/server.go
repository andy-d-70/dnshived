// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsrelayrender

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ValidServer says whether the relay can use an upstream entry: dnsmasq's server= forms
// ([/domain/...]address[#port][@source]); the address may be left out after domains, or be # for the other servers.
func ValidServer(s string) bool {
	rest := strings.TrimSpace(s)
	if strings.HasPrefix(rest, "/") {
		i := strings.LastIndexByte(rest, '/')
		if i == 0 || strings.ContainsAny(rest[:i], "*") {
			return false
		}
		if rest = rest[i+1:]; rest == "" || rest == "#" {
			return true
		}
	}
	rest, _, _ = strings.Cut(rest, "@")
	host, port := rest, "53"
	if h, p, ok := strings.Cut(rest, "#"); ok {
		host, port = strings.Trim(h, "[]"), p
	} else if h, p, err := net.SplitHostPort(rest); err == nil {
		host, port = h, p
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

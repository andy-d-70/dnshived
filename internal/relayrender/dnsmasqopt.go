// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type optType uint8

const (
	otGuess optType = iota
	otAddrs
	otString
	otInt1
	otInt2
	otInt4
	otNames
	otRefused
)

type dnsmasqOpt struct {
	code uint8
	typ  optType
}

// dnsmasqOpts is dnsmasq's DHCPv4 option name table with the value type dnsmasq encodes each option with.
var dnsmasqOpts = map[string]dnsmasqOpt{
	"netmask": {1, otRefused}, "time-offset": {2, otInt4}, "router": {3, otAddrs}, "dns-server": {6, otAddrs},
	"log-server": {7, otAddrs}, "lpr-server": {9, otAddrs}, "hostname": {12, otRefused}, "boot-file-size": {13, otInt2},
	"domain-name": {15, otString}, "swap-server": {16, otAddrs}, "root-path": {17, otString}, "extension-path": {18, otString},
	"ip-forward-enable": {19, otInt1}, "non-local-source-routing": {20, otInt1}, "policy-filter": {21, otAddrs},
	"max-datagram-reassembly": {22, otInt2}, "default-ttl": {23, otInt1}, "mtu": {26, otInt2}, "all-subnets-local": {27, otInt1},
	"broadcast": {28, otRefused}, "router-discovery": {31, otInt1}, "router-solicitation": {32, otAddrs},
	"static-route": {33, otAddrs}, "trailer-encapsulation": {34, otInt1}, "arp-timeout": {35, otInt4}, "ethernet-encap": {36, otInt1},
	"tcp-ttl": {37, otInt1}, "tcp-keepalive": {38, otInt4}, "nis-domain": {40, otString}, "nis-server": {41, otAddrs},
	"ntp-server": {42, otAddrs}, "vendor-encap": {43, otRefused}, "netbios-ns": {44, otAddrs}, "netbios-dd": {45, otAddrs},
	"netbios-nodetype": {46, otInt1}, "netbios-scope": {47, otGuess}, "x-windows-fs": {48, otAddrs}, "x-windows-dm": {49, otAddrs},
	"requested-address": {50, otRefused}, "lease-time": {51, otRefused}, "option-overload": {52, otRefused},
	"message-type": {53, otRefused}, "server-identifier": {54, otRefused}, "parameter-request": {55, otRefused},
	"message": {56, otRefused}, "max-message-size": {57, otRefused}, "t1": {58, otRefused}, "t2": {59, otRefused},
	"vendor-class": {60, otGuess}, "client-id": {61, otRefused}, "nis+-domain": {64, otString}, "nis+-server": {65, otAddrs},
	"tftp-server": {66, otString}, "bootfile-name": {67, otString}, "mobile-ip-home": {68, otAddrs}, "smtp-server": {69, otAddrs},
	"pop3-server": {70, otAddrs}, "nntp-server": {71, otAddrs}, "irc-server": {74, otAddrs}, "user-class": {77, otGuess},
	"rapid-commit": {80, otGuess}, "fqdn": {81, otRefused}, "agent-id": {82, otRefused}, "client-arch": {93, otInt2},
	"client-interface-id": {94, otGuess}, "client-machine-id": {97, otGuess}, "posix-timezone": {100, otString},
	"tzdb-timezone": {101, otString}, "ipv6-only": {108, otInt4}, "subnet-select": {118, otRefused}, "domain-search": {119, otNames},
	"sip-server": {120, otGuess}, "classless-static-route": {121, otGuess}, "vendor-id-encap": {125, otGuess},
	"tftp-server-address": {150, otAddrs}, "server-ip-address": {255, otRefused},
}

var dnsmasqOptByCode = func() map[uint8]dnsmasqOpt {
	m := make(map[uint8]dnsmasqOpt, len(dnsmasqOpts))
	for _, o := range dnsmasqOpts {
		m[o.code] = o
	}
	return m
}()

var (
	hexValueRe = regexp.MustCompile(`^[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2})+$`)
	labelRe    = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)
	errOpt     = errors.New("not converted exactly")
)

// convertDnsmasqOption turns one stored dnsmasq dhcp-option value into the option code and the bytes dnsmasq
// would send. Every form it cannot reproduce exactly is refused, so the scope keeps forwarding to dnsmasq.
func convertDnsmasqOption(s string) (uint8, []byte, error) {
	s = strings.TrimSpace(s)
	head, rest, ok := strings.Cut(s, ",")
	if !ok {
		return 0, nil, fmt.Errorf("%w: no value", errOpt)
	}
	head = strings.TrimSpace(head)
	var opt dnsmasqOpt
	switch {
	case strings.HasPrefix(head, "option:"):
		name := strings.ToLower(strings.TrimPrefix(head, "option:"))
		if o, known := dnsmasqOpts[name]; known {
			opt = o
		} else if code, err := parseCode(name); err == nil {
			opt = byCode(code)
		} else {
			return 0, nil, fmt.Errorf("%w: unknown option name %q", errOpt, name)
		}
	default:
		code, err := parseCode(head)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: %q (tags, vendor classes, encapsulated and DHCPv6 options stay with dnsmasq)", errOpt, head)
		}
		opt = byCode(code)
	}
	if opt.typ == otRefused {
		return 0, nil, fmt.Errorf("%w: option %d is set by the server itself", errOpt, opt.code)
	}
	vals, err := splitValues(rest)
	if err != nil {
		return 0, nil, err
	}
	b, err := encodeValues(opt, vals)
	if err != nil {
		return 0, nil, err
	}
	return opt.code, b, nil
}

func parseCode(s string) (uint8, error) {
	n, err := strconv.ParseUint(s, 10, 8)
	if err != nil || n == 0 || n == 255 {
		return 0, errOpt
	}
	return uint8(n), nil
}

func byCode(code uint8) dnsmasqOpt {
	if o, ok := dnsmasqOptByCode[code]; ok {
		return o
	}
	return dnsmasqOpt{code: code, typ: otGuess}
}

type optValue struct {
	text   string
	quoted bool
}

// splitValues splits a comma separated value list; commas inside double quotes belong to the value.
func splitValues(s string) ([]optValue, error) {
	var out []optValue
	var cur strings.Builder
	quoted, inQuote := false, false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote, quoted = !inQuote, true
		case r == ',' && !inQuote:
			out = append(out, optValue{strings.TrimSpace(cur.String()), quoted})
			cur.Reset()
			quoted = false
		case r == '\\':
			return nil, fmt.Errorf("%w: escapes", errOpt)
		default:
			cur.WriteRune(r)
		}
	}
	if inQuote {
		return nil, fmt.Errorf("%w: unterminated quote", errOpt)
	}
	out = append(out, optValue{strings.TrimSpace(cur.String()), quoted})
	for _, v := range out {
		if v.text == "" {
			return nil, fmt.Errorf("%w: empty value", errOpt)
		}
	}
	return out, nil
}

func encodeValues(opt dnsmasqOpt, vals []optValue) ([]byte, error) {
	switch opt.typ {
	case otAddrs:
		return addrs(vals)
	case otString:
		if len(vals) != 1 {
			return nil, fmt.Errorf("%w: option %d takes one value", errOpt, opt.code)
		}
		return []byte(vals[0].text), nil
	case otInt1, otInt2, otInt4:
		if len(vals) != 1 || vals[0].quoted {
			return nil, fmt.Errorf("%w: option %d takes one number", errOpt, opt.code)
		}
		return integer(opt, vals[0].text)
	case otNames:
		return names(vals)
	}
	if b, err := addrs(vals); err == nil {
		return b, nil
	}
	if len(vals) != 1 {
		return nil, fmt.Errorf("%w: mixed value list for option %d", errOpt, opt.code)
	}
	v := vals[0]
	if !v.quoted && hexValueRe.MatchString(v.text) {
		var b []byte
		for _, p := range strings.Split(v.text, ":") {
			n, _ := strconv.ParseUint(p, 16, 8)
			b = append(b, byte(n))
		}
		return b, nil
	}
	if !v.quoted {
		if _, err := strconv.ParseInt(v.text, 10, 64); err == nil {
			return nil, fmt.Errorf("%w: a bare number for option %d has no defined size", errOpt, opt.code)
		}
		if strings.Trim(v.text, "0123456789.:") == "" {
			return nil, fmt.Errorf("%w: %q for option %d", errOpt, v.text, opt.code)
		}
	}
	return []byte(v.text), nil
}

func addrs(vals []optValue) ([]byte, error) {
	b := make([]byte, 0, 4*len(vals))
	for _, v := range vals {
		a, err := netip.ParseAddr(v.text)
		if v.quoted || err != nil || !a.Is4() {
			return nil, fmt.Errorf("%w: %q is not an IPv4 address", errOpt, v.text)
		}
		if a.IsUnspecified() {
			return nil, fmt.Errorf("%w: 0.0.0.0 means dnsmasq's own address", errOpt)
		}
		b = append(b, a.AsSlice()...)
	}
	return b, nil
}

func integer(opt dnsmasqOpt, s string) ([]byte, error) {
	size := map[optType]int{otInt1: 1, otInt2: 2, otInt4: 4}[opt.typ]
	n, err := strconv.ParseInt(s, 10, 64)
	lo, hi := int64(0), int64(1)<<(8*size)-1
	if opt.code == 2 {
		lo, hi = math.MinInt32, math.MaxInt32
	}
	if err != nil || n < lo || n > hi {
		return nil, fmt.Errorf("%w: %q is not a %d-byte number for option %d", errOpt, s, size, opt.code)
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(n))
	return b[4-size:], nil
}

// names encodes a domain search list as RFC 1035 labels without compression (RFC 3397 allows both).
func names(vals []optValue) ([]byte, error) {
	var b []byte
	for _, v := range vals {
		name := strings.TrimSuffix(v.text, ".")
		if name == "" || len(name) > 253 {
			return nil, fmt.Errorf("%w: %q is not a domain name", errOpt, v.text)
		}
		for _, l := range strings.Split(name, ".") {
			if !labelRe.MatchString(l) {
				return nil, fmt.Errorf("%w: %q is not a domain name", errOpt, v.text)
			}
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		b = append(b, 0)
	}
	return b, nil
}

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
	otSIP
)

type dnsmasqOpt struct {
	code uint8
	typ  optType
}

// dnsmasqOpts is dnsmasq's DHCPv4 option name table with the value type dnsmasq encodes each option with.
var dnsmasqOpts = map[string]dnsmasqOpt{
	"netmask": {1, otAddrs}, "time-offset": {2, otInt4}, "router": {3, otAddrs}, "dns-server": {6, otAddrs},
	"log-server": {7, otAddrs}, "lpr-server": {9, otAddrs}, "hostname": {12, otString}, "boot-file-size": {13, otInt2},
	"domain-name": {15, otString}, "swap-server": {16, otAddrs}, "root-path": {17, otString}, "extension-path": {18, otString},
	"ip-forward-enable": {19, otInt1}, "non-local-source-routing": {20, otInt1}, "policy-filter": {21, otAddrs},
	"max-datagram-reassembly": {22, otInt2}, "default-ttl": {23, otInt1}, "mtu": {26, otInt2}, "all-subnets-local": {27, otInt1},
	"broadcast": {28, otAddrs}, "router-discovery": {31, otInt1}, "router-solicitation": {32, otAddrs},
	"static-route": {33, otAddrs}, "trailer-encapsulation": {34, otInt1}, "arp-timeout": {35, otInt4}, "ethernet-encap": {36, otInt1},
	"tcp-ttl": {37, otInt1}, "tcp-keepalive": {38, otInt4}, "nis-domain": {40, otString}, "nis-server": {41, otAddrs},
	"ntp-server": {42, otAddrs}, "vendor-encap": {43, otGuess}, "netbios-ns": {44, otAddrs}, "netbios-dd": {45, otAddrs},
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
	"sip-server": {120, otSIP}, "classless-static-route": {121, otGuess}, "vendor-id-encap": {125, otGuess},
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

// optEnv is what a dhcp-option line is read against: the address dnsmasq would put in for 0.0.0.0, and the tag the
// scope's clients carry.
type optEnv struct {
	self  netip.Addr
	scope string
}

type parsedOpt struct {
	code     uint8
	val      []byte
	skip     bool   // dnsmasq would never send this line
	suppress bool   // the line removes the option, including the server's default
	sub      bool   // val is one sub-option of code; all of them are sent together
	class    string // only for a vendor class containing this
	known    string // "yes": only for clients with a reservation; "no": only for others
}

// parseDnsmasqOption reads one stored dnsmasq dhcp-option value and gives the bytes dnsmasq would send.
func parseDnsmasqOption(s string, env optEnv) (parsedOpt, error) {
	var out parsedOpt
	rest := strings.TrimSpace(s)
	viEnterprise, encapOf := uint64(0), uint8(0)
	vi := false
	for {
		head, tail, more := strings.Cut(rest, ",")
		head = strings.TrimSpace(head)
		prefix, arg, ok := strings.Cut(head, ":")
		switch {
		case ok && prefix == "tag":
			switch {
			case arg == "known":
				out.known = "yes"
			case arg == "!known":
				out.known = "no"
			case arg == env.scope || strings.HasPrefix(arg, "!") && arg != "!"+env.scope:
			default:
				out.skip = true
			}
		case ok && prefix == "vendor":
			out.class, out.sub, out.code = arg, true, 43
		case ok && prefix == "encap":
			code, err := parseCode(arg)
			if err != nil {
				return out, fmt.Errorf("%w: %q", errOpt, head)
			}
			encapOf = code
		case ok && prefix == "vi-encap":
			n, err := strconv.ParseUint(arg, 10, 32)
			if err != nil {
				return out, fmt.Errorf("%w: %q", errOpt, head)
			}
			viEnterprise, vi = n, true
		case strings.HasPrefix(head, "option6:"):
			out.skip = true
			return out, nil
		default:
			return out, out.value(head, tail, more, env, encapOf, vi, uint32(viEnterprise))
		}
		if !more {
			return out, fmt.Errorf("%w: no option in %q", errOpt, s)
		}
		rest = tail
	}
}

func (out *parsedOpt) value(head, rest string, hasValue bool, env optEnv, encapOf uint8, vi bool, enterprise uint32) error {
	sub := out.sub || encapOf != 0 || vi
	var opt dnsmasqOpt
	name, named := strings.CutPrefix(head, "option:")
	name = strings.ToLower(name)
	if o, known := dnsmasqOpts[name]; named && known && !sub {
		opt = o
	} else if code, err := parseCode(name); err == nil {
		if sub {
			opt = dnsmasqOpt{code: code, typ: otGuess}
		} else {
			opt = byCode(code)
		}
		if named && opt.code == 121 {
			return fmt.Errorf("%w: dnsmasq does not accept option:121", errOpt)
		}
	} else {
		return fmt.Errorf("%w: unknown option %q", errOpt, head)
	}
	if opt.typ == otRefused {
		return fmt.Errorf("%w: option %d is set by the server itself", errOpt, opt.code)
	}
	if !sub {
		out.code = opt.code
		empty := strings.TrimSpace(rest) == ""
		if !hasValue || empty && opt.typ != otGuess {
			out.suppress = true
			return nil
		}
	}
	var b []byte
	if strings.TrimSpace(rest) != "" {
		vals, err := splitValues(rest)
		if err != nil {
			return err
		}
		self := env.self
		if sub {
			self = netip.Addr{}
		}
		if b, err = encodeValues(opt, vals, self); err != nil {
			return err
		}
	}
	switch {
	case !sub:
		out.val = b
		return nil
	case len(b) > 255:
		return fmt.Errorf("%w: sub-option %d is longer than 255 bytes", errOpt, opt.code)
	}
	tlv := append([]byte{opt.code, byte(len(b))}, b...)
	switch {
	case vi:
		if len(tlv) > 255 {
			return fmt.Errorf("%w: sub-option %d is too long", errOpt, opt.code)
		}
		out.code, out.sub = 125, true
		out.val = append(append(binary.BigEndian.AppendUint32(nil, enterprise), byte(len(tlv))), tlv...)
	case encapOf != 0:
		out.code, out.sub, out.val = encapOf, true, tlv
	default:
		out.val = tlv
	}
	return nil
}

// DHCPOptionBytes gives the code and bytes a plain dhcp-option value ("66,pxe.example.lan") is served as. A value that
// depends on the server's own address comes back with a documentation address in it.
func DHCPOptionBytes(s string) (uint8, []byte, error) {
	p, err := parseDnsmasqOption(s, optEnv{self: netip.AddrFrom4([4]byte{203, 0, 113, 254})})
	switch {
	case err != nil:
		return 0, nil, err
	case p.skip || p.suppress || p.sub || p.class != "" || p.known != "":
		return 0, nil, fmt.Errorf("%w: %q is not a plain option value", errOpt, s)
	}
	return p.code, p.val, nil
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

// splitValues splits a comma separated value list; commas inside double quotes belong to the value, and only there
// a backslash escapes the next character.
func splitValues(s string) ([]optValue, error) {
	var out []optValue
	var cur strings.Builder
	quoted, inQuote, escaped := false, false, false
	flush := func() {
		text := cur.String()
		if !quoted {
			text = strings.TrimSpace(text)
		}
		out = append(out, optValue{text, quoted})
		cur.Reset()
		quoted = false
	}
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
			switch r {
			case 't':
				r = '\t'
			case 'n':
				r = '\n'
			case 'r':
				r = '\r'
			case 'b':
				r = '\b'
			case 'e':
				r = 0x1b
			}
			cur.WriteRune(r)
		case r == '\\' && inQuote:
			escaped = true
		case r == '"':
			inQuote, quoted = !inQuote, true
		case r == ',' && !inQuote:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	if inQuote {
		return nil, fmt.Errorf("%w: unterminated quote", errOpt)
	}
	flush()
	return out, nil
}

var decimalRe = regexp.MustCompile(`^-?[0-9]{1,10}[bsi]?$`)

func joined(vals []optValue) []byte {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = v.text
	}
	return []byte(strings.Join(parts, ","))
}

func encodeValues(opt dnsmasqOpt, vals []optValue, self netip.Addr) ([]byte, error) {
	switch opt.typ {
	case otAddrs:
		b, ok := addrList(vals, self, false)
		if !ok {
			return nil, fmt.Errorf("%w: option %d takes IPv4 addresses", errOpt, opt.code)
		}
		return b, nil
	case otString:
		return joined(vals), nil
	case otInt1, otInt2, otInt4:
		if len(vals) == 1 && !vals[0].quoted && decimalRe.MatchString(vals[0].text) {
			return integer(opt, strings.TrimRight(vals[0].text, "bsi"))
		}
		return joined(vals), nil
	case otNames:
		return names(vals)
	case otSIP:
		if b, ok := addrList(vals, self, false); ok {
			return append([]byte{1}, b...), nil
		}
		b, err := names(vals)
		return append([]byte{0}, b...), err
	}
	if len(vals) == 1 && !vals[0].quoted {
		v := vals[0].text
		if decimalRe.MatchString(v) {
			return sized(v)
		}
		if hexValueRe.MatchString(v) {
			var b []byte
			for _, p := range strings.Split(v, ":") {
				n, _ := strconv.ParseUint(p, 16, 8)
				b = append(b, byte(n))
			}
			return b, nil
		}
	}
	if b, ok := addrList(vals, self, true); ok {
		return b, nil
	}
	numeric := true
	for _, v := range vals {
		numeric = numeric && !v.quoted && strings.Trim(v.text, "0123456789.: ") == ""
	}
	if numeric {
		return nil, fmt.Errorf("%w: dnsmasq does not accept %q for option %d", errOpt, joined(vals), opt.code)
	}
	return joined(vals), nil
}

// sized encodes a number for an option without a defined width: the smallest that holds it, or the one the suffix
// b, s or i names.
func sized(v string) ([]byte, error) {
	digits := strings.TrimRight(v, "bsi")
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n < math.MinInt32 || n > math.MaxUint32 {
		return nil, fmt.Errorf("%w: %q does not fit 4 bytes", errOpt, v)
	}
	u, size := uint32(n), 1
	switch suffix := strings.TrimPrefix(v, digits); {
	case suffix == "s":
		size = 2
	case suffix == "i" || suffix == "" && u&0xffff0000 != 0:
		size = 4
	case suffix == "" && u&0xff00 != 0:
		size = 2
	}
	return binary.BigEndian.AppendUint32(nil, u)[4-size:], nil
}

// addrList encodes a list of addresses; with prefixes, "a.b.c.d/n" becomes the compact destination of RFC 3442.
// 0.0.0.0 stands for self when self is set.
func addrList(vals []optValue, self netip.Addr, prefixes bool) ([]byte, bool) {
	var b []byte
	for _, v := range vals {
		if v.quoted {
			return nil, false
		}
		if p, err := netip.ParsePrefix(v.text); prefixes && err == nil && p.Addr().Is4() {
			a := p.Addr().As4()
			b = append(append(b, byte(p.Bits())), a[:(p.Bits()+7)/8]...)
			continue
		}
		a, err := netip.ParseAddr(v.text)
		if err != nil || !a.Is4() {
			return nil, false
		}
		if a.IsUnspecified() && self.IsValid() {
			a = self
		}
		b = append(b, a.AsSlice()...)
	}
	return b, true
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

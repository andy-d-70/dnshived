package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"dnshived/internal/config"
)

const maxBatchScopes = 300

var batchSlotRun = regexp.MustCompile(`[xXyY]+`)

// batchExpandPattern fills the counter of a name pattern. The last run of x and y characters that holds an x is the counter slot: it takes
// the last width digits of start+i. A counter that outgrows its slot would change the fixed part and is refused.
func batchExpandPattern(pattern string, start, i int) (string, error) {
	lo, hi := -1, -1
	for _, m := range batchSlotRun.FindAllStringIndex(pattern, -1) {
		if strings.ContainsAny(pattern[m[0]:m[1]], "xX") {
			lo, hi = m[0], m[1]
		}
	}
	if lo < 0 {
		return "", errors.New("the pattern has no x to count with, for example dante_12xy")
	}
	width := hi - lo
	n := start + i
	div := 1
	for k := 0; k < width; k++ {
		div *= 10
	}
	if n < 0 || n/div != start/div {
		return "", fmt.Errorf("the counter outgrows %d digits at %d, the fixed part of the pattern would change", width, n)
	}
	return pattern[:lo] + fmt.Sprintf("%0*d", width, n%div) + pattern[hi:], nil
}

// batchVLANRange lists first, first+step ... up to last.
func batchVLANRange(first, last, step int) ([]int, error) {
	if step < 1 {
		step = 1
	}
	if first < 1 || last > 4094 || last < first {
		return nil, errors.New("VLAN ids run from 1 to 4094, first not above last")
	}
	var out []int
	for v := first; v <= last; v += step {
		out = append(out, v)
		if len(out) > maxBatchScopes {
			return nil, fmt.Errorf("more than %d scopes in one batch", maxBatchScopes)
		}
	}
	return out, nil
}

// batchSubnetRange lists the equally sized networks from first to last.
func batchSubnetRange(first, last netip.Prefix) ([]netip.Prefix, error) {
	if !first.Addr().Is4() || !last.Addr().Is4() || first.Bits() != last.Bits() || first.Bits() < 8 || first.Bits() > 30 {
		return nil, errors.New("first and last subnet must be IPv4 networks of the same size, /8 to /30")
	}
	first, last = first.Masked(), last.Masked()
	if first.Addr() != batchPrefixBase(first) || last.Addr().Compare(first.Addr()) < 0 {
		return nil, errors.New("the last subnet is below the first")
	}
	size := uint64(1) << (32 - first.Bits())
	a, b := batchIP4Num(first.Addr()), batchIP4Num(last.Addr())
	if (b-a)%size != 0 {
		return nil, errors.New("the last subnet does not fall on the first one's boundaries")
	}
	if (b-a)/size >= maxBatchScopes {
		return nil, fmt.Errorf("more than %d scopes in one batch", maxBatchScopes)
	}
	var out []netip.Prefix
	for v := a; v <= b; v += size {
		out = append(out, netip.PrefixFrom(batchNum4(v), first.Bits()))
	}
	return out, nil
}

func batchPrefixBase(p netip.Prefix) netip.Addr { return p.Masked().Addr() }

func batchIP4Num(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
}

func batchNum4(v uint64) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// batchMoveIP keeps the host part of ip when the network changes from one prefix to another.
func batchMoveIP(ip netip.Addr, from, to netip.Prefix) (netip.Addr, bool) {
	if !ip.Is4() || !from.Contains(ip) {
		return ip, false
	}
	off := batchIP4Num(ip) - batchIP4Num(from.Masked().Addr())
	if off >= uint64(1)<<(32-to.Bits()) {
		return ip, false
	}
	return batchNum4(batchIP4Num(to.Masked().Addr()) + off), true
}

// batchMoveAddr moves "a.b.c.d" or "a.b.c.d/n"; the prefix length of an address with one becomes that of the new network.
func batchMoveAddr(s string, from, to netip.Prefix) (string, bool) {
	s = strings.TrimSpace(s)
	host, _, hasLen := strings.Cut(s, "/")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return s, false
	}
	n, ok := batchMoveIP(ip, from, to)
	if !ok {
		return s, false
	}
	if hasLen {
		return fmt.Sprintf("%s/%d", n, to.Bits()), true
	}
	return n.String(), true
}

var batchIPv4Token = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// batchMoveText moves every IPv4 address inside the old network in free text such as option lines.
func batchMoveText(s string, from, to netip.Prefix) (string, int) {
	count := 0
	out := batchIPv4Token.ReplaceAllStringFunc(s, func(tok string) string {
		if m, ok := batchMoveAddr(tok, from, to); ok {
			count++
			return m
		}
		return tok
	})
	return out, count
}

// batchScopePrefix is the network of a scope, from its VIP.
func batchScopePrefix(sc config.ScopeConfig) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(sc.VIP)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// batchMoveScope returns a copy of src with everything that depends on its network moved to the new one, and what
// could not follow. Reservations move only when withRes is set; shelved ones stay out of copies.
func batchMoveScope(src config.ScopeConfig, from, to netip.Prefix, withRes bool) (config.ScopeConfig, []string) {
	var notes []string
	sc := src
	sc.Extra = nil
	one := func(label, v string) string {
		if v == "" {
			return v
		}
		if m, ok := batchMoveAddr(v, from, to); ok {
			return m
		}
		notes = append(notes, label+" "+v+" is not in the old network and stays")
		return v
	}
	sc.VIP = one("VIP", src.VIP)
	sc.NodeIP = one("node address", src.NodeIP)
	sc.Gateway = one("gateway", src.Gateway)
	sc.DHCPRange = [2]string{one("pool start", src.DHCPRange[0]), one("pool end", src.DHCPRange[1])}
	if src.NodeIPOverrides != nil {
		sc.NodeIPOverrides = make(map[string]string, len(src.NodeIPOverrides))
		for k, v := range src.NodeIPOverrides {
			sc.NodeIPOverrides[k] = one("node address of "+k, v)
		}
	}
	sc.ClientDNSServer, _ = batchMoveText(src.ClientDNSServer, from, to)
	sc.DHCPOptions = nil
	for _, l := range src.DHCPOptions {
		m, _ := batchMoveText(l, from, to)
		sc.DHCPOptions = append(sc.DHCPOptions, m)
	}
	sc.DNSRecords = nil
	for _, r := range src.DNSRecords {
		if r.Type == "PTR" {
			notes = append(notes, "reverse (PTR) records are not rewritten")
		}
		if r.Type == "A" {
			if m, ok := batchMoveAddr(r.Value, from, to); ok {
				r.Value = m
			}
		}
		sc.DNSRecords = append(sc.DNSRecords, r)
	}
	sc.Shelved = nil
	sc.Reservations = nil
	for _, r := range src.Reservations {
		if !withRes {
			continue
		}
		if m, ok := batchMoveAddr(r.IP, from, to); ok {
			r.IP = m
		} else {
			notes = append(notes, fmt.Sprintf("reservation %s %s does not fit the new network", r.MAC, r.IP))
		}
		sc.Reservations = append(sc.Reservations, r)
	}
	sc.ContentLinks = nil
	if src.ContentLinks != nil {
		sc.ContentLinks = make(map[string]config.ContentLink, len(src.ContentLinks))
		for k, v := range src.ContentLinks {
			sc.ContentLinks[k] = v
		}
	}
	return sc, notes
}

// batchReservationClashes reports reservations that sit on the scope's own addresses, inside the pool or twice.
func batchReservationClashes(sc config.ScopeConfig) []string {
	var out []string
	own := map[string]string{}
	for label, v := range map[string]string{"VIP": sc.VIP, "node address": sc.NodeIP, "gateway": sc.Gateway} {
		if h, _, _ := strings.Cut(v, "/"); h != "" {
			own[h] = label
		}
	}
	lo, e1 := netip.ParseAddr(sc.DHCPRange[0])
	hi, e2 := netip.ParseAddr(sc.DHCPRange[1])
	pfx, havePfx := batchScopePrefix(sc)
	seen := map[string]bool{}
	for _, r := range sc.Reservations {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			continue
		}
		switch {
		case own[r.IP] != "":
			out = append(out, fmt.Sprintf("reservation %s is on the %s address %s", r.MAC, own[r.IP], r.IP))
		case e1 == nil && e2 == nil && ip.Compare(lo) >= 0 && ip.Compare(hi) <= 0:
			out = append(out, fmt.Sprintf("reservation %s (%s) is inside the DHCP pool", r.MAC, r.IP))
		case havePfx && !pfx.Contains(ip):
			out = append(out, fmt.Sprintf("reservation %s (%s) is outside the scope's network", r.MAC, r.IP))
		}
		if seen[r.IP] {
			out = append(out, "address "+r.IP+" is reserved twice")
		}
		seen[r.IP] = true
	}
	return out
}

func batchAtoi(s string, d int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return d
}

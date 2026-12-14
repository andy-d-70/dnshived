// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
	"dnshived/internal/dnscentralrender"
)

func diffCluster() config.Cluster {
	return config.Cluster{
		Scopes: map[string]config.ScopeConfig{
			"a": {
				DNSRecords: []config.DNSRecord{
					{Name: "web.a.lan.", Type: "A", Value: "192.0.2.10", TTL: 300},
					{Name: "web.a.lan.", Type: "AAAA", Value: "2001:db8::10"},
					{Name: "multi.a.lan.", Type: "A", Value: "192.0.2.11"},
					{Name: "multi.a.lan.", Type: "A", Value: "192.0.2.12"},
					{Name: "Alias.A.lan.", Type: "CNAME", Value: "web.a.lan.", TTL: 60},
					{Name: "out.a.lan.", Type: "CNAME", Value: "elsewhere.example."},
					{Name: "txt.a.lan.", Type: "TXT", Value: "hello"},
					{Name: "_ldap._tcp.a.lan.", Type: "SRV", Target: "web.a.lan.", Port: 389, Priority: 1, Weight: 2},
					{Name: "a.lan.", Type: "MX", Target: "web.a.lan.", Priority: 10},
					{Name: "a.lan.", Type: "CAA", CAATag: "issue", Value: "ca.example"},
					{Name: "naptr.a.lan.", Type: "NAPTR", NAPTROrder: 1, Priority: 2, NAPTRFlags: "s", NAPTRService: "SIP+D2U", Target: "_sip._udp.a.lan."},
					{Name: "raw.a.lan.", Type: "RAW", RRType: 65400, RRDataHex: "0102"},
					{Name: "99.2.0.192.in-addr.arpa.", Type: "PTR", Value: "named.a.lan."},
					{Name: "other.a.lan.", Type: "A", Value: "192.0.2.99"},
					{Name: "*.wild.a.lan.", Type: "A", Value: "192.0.2.60"},
				},
				Reservations: []config.Reservation{{MAC: "aa:bb:cc:00:00:01", IP: "192.0.2.50", Hostname: "printer", Names: []string{"printer.a.lan"}}},
			},
		},
		GlobalDNSRecords: []config.DNSRecord{
			{Name: "second.a.lan.", Type: "A", Value: "192.0.2.10"},
			{Name: "web.a.lan.", Type: "A", Value: "192.0.2.10", TTL: 300},
		},
	}
}

func readName(m []byte, off int) (string, int) {
	var labels []string
	end := -1
	for hops := 0; hops < 32 && off < len(m); {
		n := int(m[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")) + ".", end
		case n&0xc0 == 0xc0:
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(m[off:]) & 0x3fff)
			hops++
		default:
			labels = append(labels, string(m[off+1:off+1+n]))
			off += 1 + n
		}
	}
	return "?", len(m)
}

// upstreamRcode marks an answer that came from the upstream, whatever else it holds.
const upstreamRcode = 4

// fakeUpstream answers every query with upstreamRcode.
func fakeUpstream(t *testing.T) string {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := l.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				buf[2] |= 0x80
				buf[3] = 0x80 | upstreamRcode
				l.WriteTo(buf[:n], from)
			}
		}
	}()
	_, port, _ := net.SplitHostPort(l.LocalAddr().String())
	return "127.0.0.1#" + port
}

// summary is the response code and the answer records in a stable order.
func summary(m []byte) string {
	rcode := m[3] & 0x0f
	if rcode == upstreamRcode {
		return "forwarded"
	}
	off := 12
	for i := 0; i < int(binary.BigEndian.Uint16(m[4:])); i++ {
		_, off = readName(m, off)
		off += 4
	}
	var out []string
	for i := 0; i < int(binary.BigEndian.Uint16(m[6:])); i++ {
		var owner string
		owner, off = readName(m, off)
		typ := binary.BigEndian.Uint16(m[off:])
		ttl := binary.BigEndian.Uint32(m[off+4:])
		n := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		data := fmt.Sprintf("%x", m[off:off+n])
		switch typ {
		case 5, 12:
			data, _ = readName(m, off)
		case 15:
			name, _ := readName(m, off+2)
			data = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(m[off:]), name)
		case 33:
			name, _ := readName(m, off+6)
			data = fmt.Sprintf("%x %s", m[off:off+6], name)
		}
		off += n
		out = append(out, fmt.Sprintf("%s %d %d %s", owner, typ, ttl, data))
	}
	sort.Strings(out)
	return fmt.Sprintf("rcode=%d [%s]", rcode, strings.Join(out, "; "))
}

func query(name string, typ uint16) []byte {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	w, err := dnsanswer.ToWire(strings.TrimSuffix(name, "."))
	if err != nil {
		panic(err)
	}
	q = append(q, w...)
	return append(q, byte(typ>>8), byte(typ), 0, 1)
}

func startDnsmasq(t *testing.T, c config.Cluster) string {
	t.Helper()
	bin, err := exec.LookPath("dnsmasq")
	if err != nil {
		t.Skip("dnsmasq is not installed")
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	_, port, _ := net.SplitHostPort(addr)
	l.Close()
	dir := t.TempDir()
	text, err := dnscentralrender.Render(c, "127.0.0.1", dir)
	if err != nil {
		t.Fatal(err)
	}
	var conf []string
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "user=") && !strings.HasPrefix(line, "group=") && !strings.HasPrefix(line, "port=") && !strings.HasPrefix(line, "addn-hosts=") {
			conf = append(conf, line)
		}
	}
	path := filepath.Join(dir, "dnsmasq.conf")
	if err := os.WriteFile(path, []byte(strings.Join(conf, "\n")+"port="+port+"\nno-hosts\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd := exec.Command(bin, "--no-daemon", "--pid-file=", "--log-facility=-", "--conf-file="+path)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(stderr.String())
		}
	})
	return addr
}

func ask(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 4096)
	for try := 0; try < 20; try++ {
		conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err = conn.Write(q); err == nil {
			var n int
			if n, err = conn.Read(buf); err == nil {
				return buf[:n]
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no answer from dnsmasq: %v", err)
	return nil
}

func TestFileTableAnswersLikeDnsmasq(t *testing.T) {
	c := diffCluster()
	c.ScopeDefaults = &config.ScopeDefaults{Upstream: []string{fakeUpstream(t)}}
	addr := startDnsmasq(t, c)
	records := dnscentralrender.Records(c)
	spec, errs := SpecFromRecords(records, 1, 60)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	table, err := spec.Build()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{"nothere.a.lan.": true, "lan.": true, "x.web.a.lan.": true, "foo.wild.a.lan.": true, "wild.a.lan.": true, "1.2.0.192.in-addr.arpa.": true}
	for _, rr := range spec.RRs {
		names[rr.Owner] = true
	}
	for _, r := range records {
		if ip, err := netip.ParseAddr(r.Value); err == nil {
			names[dnsanswer.ReverseName(ip)] = true
		}
	}
	var sorted []string
	for n := range names {
		sorted = append(sorted, strings.TrimSuffix(n, ".")+".")
	}
	sort.Strings(sorted)
	same, total := 0, 0
	var diffs []string
	for _, name := range sorted {
		for _, typ := range []uint16{1, 28, 5, 12, 16, 15, 33, 35, 257, 65400} {
			q := query(name, typ)
			want := summary(ask(t, addr, q))
			got := "forwarded"
			if resp, status := table.Respond(q, make([]byte, 0, 4096), false); status == dnsanswer.Answered || status == dnsanswer.Alias {
				got = summary(resp)
			}
			total++
			// dnsmasq names an address once; the table lists every name, and must list that one too.
			if got == want || typ == 12 && moreNames(want, got) {
				same++
				continue
			}
			diffs = append(diffs, fmt.Sprintf("%s type %d\n    dnsmasq: %s\n    table:   %s", name, typ, want, got))
		}
	}
	t.Logf("%d of %d answers identical", same, total)
	if len(diffs) > 0 {
		t.Errorf("%d differences:\n%s", len(diffs), strings.Join(diffs, "\n"))
	}
}

func moreNames(want, got string) bool {
	w, wok := strings.CutPrefix(want, "rcode=0 [")
	g, gok := strings.CutPrefix(got, "rcode=0 [")
	if !wok || !gok || w == "]" {
		return false
	}
	have := strings.Split(strings.TrimSuffix(g, "]"), "; ")
	for _, rr := range strings.Split(strings.TrimSuffix(w, "]"), "; ") {
		f := strings.Fields(rr)
		if !slices.ContainsFunc(have, func(h string) bool {
			x := strings.Fields(h)
			return len(x) == 4 && len(f) == 4 && x[0] == f[0] && x[1] == f[1] && x[3] == f[3]
		}) {
			return false
		}
	}
	return true
}

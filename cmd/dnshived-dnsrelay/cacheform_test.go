package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type testRR struct {
	typ  uint16
	ttl  uint32
	data []byte
}

func testMsg(flags uint16, name string, qtype uint16, sections ...[]testRR) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m, 7)
	binary.BigEndian.PutUint16(m[2:], flags)
	binary.BigEndian.PutUint16(m[4:], 1)
	for _, l := range bytes.Split([]byte(name), []byte(".")) {
		m = append(append(m, byte(len(l))), l...)
	}
	m = append(m, 0)
	m = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(m, qtype), 1)
	for s, rrs := range sections {
		binary.BigEndian.PutUint16(m[6+2*s:], uint16(len(rrs)))
		for _, rr := range rrs {
			if rr.typ == typeOPT {
				m = append(m, 0)
			} else {
				m = append(m, 0xc0, 12)
			}
			m = binary.BigEndian.AppendUint16(m, rr.typ)
			class := uint16(1)
			if rr.typ == typeOPT {
				class = 4096
			}
			m = binary.BigEndian.AppendUint16(m, class)
			m = binary.BigEndian.AppendUint32(m, rr.ttl)
			m = binary.BigEndian.AppendUint16(m, uint16(len(rr.data)))
			m = append(m, rr.data...)
		}
	}
	return m
}

func soaData(minimum uint32) []byte {
	return binary.BigEndian.AppendUint32(append([]byte{0, 0}, make([]byte, 16)...), minimum)
}

func TestCacheForm(t *testing.T) {
	a := testRR{1, 300, []byte{10, 0, 0, 1}}
	soa := func(ttl, minimum uint32) testRR { return testRR{typeSOA, ttl, soaData(minimum)} }
	opt := testRR{typ: typeOPT}
	for _, tc := range []struct {
		name  string
		resp  []byte
		qtype uint16
		ttl   uint32
		ok    bool
	}{
		{"positive", testMsg(0x8180, "a.test", 1, []testRR{a}), 1, 300, true},
		{"mx is cached too", testMsg(0x8180, "a.test", 15, []testRR{{15, 60, []byte{0, 10, 0}}}), 15, 60, true},
		{"name error with soa uses the smaller value", testMsg(0x8183, "x.test", 1, nil, []testRR{soa(600, 120)}), 1, 120, true},
		{"no data with soa", testMsg(0x8180, "a.test", 28, nil, []testRR{soa(30, 120)}), 28, 30, true},
		{"negative is capped", testMsg(0x8183, "x.test", 1, nil, []testRR{soa(86400, 86400)}), 1, maxNegativeTTL, true},
		{"name error without soa", testMsg(0x8183, "x.test", 1), 1, 0, false},
		{"referral", testMsg(0x8180, "a.test", 1, nil, []testRR{{2, 300, []byte{0}}}), 1, 0, false},
		{"server failure", testMsg(0x8182, "a.test", 1, []testRR{a}), 1, 0, false},
		{"truncated", testMsg(0x8380, "a.test", 1, []testRR{a}), 1, 0, false},
		{"any", testMsg(0x8180, "a.test", 255, []testRR{a}), 255, 0, false},
		{"ttl zero", testMsg(0x8180, "a.test", 1, []testRR{{1, 0, a.data}}), 1, 0, false},
		{"opt is cut off", testMsg(0x8180, "a.test", 1, []testRR{a}, nil, []testRR{opt}), 1, 300, true},
		{"opt not last", testMsg(0x8180, "a.test", 1, []testRR{a}, nil, []testRR{opt, a}), 1, 0, false},
		{"extended rcode", testMsg(0x8180, "a.test", 1, []testRR{a}, nil, []testRR{{typ: typeOPT, ttl: 1 << 24}}), 1, 0, false},
		{"trailing bytes", append(testMsg(0x8180, "a.test", 1, []testRR{a}), 1), 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored, ttl, ok := cacheForm(tc.resp, tc.qtype)
			if ok != tc.ok || ok && ttl != tc.ttl {
				t.Fatalf("ok=%v ttl=%d, want %v %d", ok, ttl, tc.ok, tc.ttl)
			}
			if ok && hasOPT(stored) {
				t.Fatal("the stored form must not carry OPT")
			}
		})
	}
}

func TestReadQuery(t *testing.T) {
	opt := func(flags uint32, data []byte) []byte {
		return testMsg(0x0100, "a.test", 1, nil, nil, []testRR{{typeOPT, flags, data}})
	}
	if o := readQuery(testMsg(0x0100, "a.test", 1)); o.noCache || o.edns || o.udpSize != plainUDPSize {
		t.Fatalf("plain: %+v", o)
	}
	if o := readQuery(opt(0x8000, nil)); o.noCache || !o.edns || !o.do || o.udpSize != maxUDPAnswer {
		t.Fatalf("edns with DO: %+v", o)
	}
	if o := readQuery(opt(0, []byte{0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8})); o.noCache {
		t.Fatalf("a cookie does not change the answer: %+v", o)
	}
	for name, q := range map[string][]byte{
		"client subnet":     opt(0, []byte{0, 8, 0, 4, 0, 1, 24, 0}),
		"broken option":     opt(0, []byte{0, 10, 0, 99}),
		"not recursive":     testMsg(0x0000, "a.test", 1),
		"edns version 1":    opt(1<<16, nil),
		"short":             {1, 2, 3},
		"bytes after query": append(testMsg(0x0100, "a.test", 1), 0),
	} {
		if !readQuery(q).noCache {
			t.Errorf("%s: must bypass the cache", name)
		}
	}
}

func TestForClient(t *testing.T) {
	stored := func() []byte { return testMsg(0x8180, "a.test", 1, []testRR{{1, 300, []byte{10, 0, 0, 1}}}) }
	q := testMsg(0x0100, "A.TeSt", 1, nil, nil, []testRR{{typ: typeOPT, ttl: 0x8000}})
	got := forClient(stored(), q, readQuery(q), true, false)
	if !bytes.Contains(got, []byte("A\x04TeSt")) {
		t.Fatalf("the client's spelling is expected: %x", got)
	}
	if !hasOPT(got) || binary.BigEndian.Uint16(got[10:]) != 1 || got[len(got)-4] != 0x80 {
		t.Fatalf("OPT with DO expected: %x", got)
	}
	plain := testMsg(0x0100, "a.test", 1)
	if got := forClient(stored(), plain, readQuery(plain), true, false); hasOPT(got) {
		t.Fatal("no OPT for a client that sent none")
	}
	var many []testRR
	for range 60 {
		many = append(many, testRR{1, 300, []byte{10, 0, 0, 1}})
	}
	big := func() []byte { return testMsg(0x8180, "a.test", 1, many) }
	cut := forClient(big(), plain, readQuery(plain), true, false)
	if len(cut) > plainUDPSize || cut[2]&0x02 == 0 || binary.BigEndian.Uint16(cut[6:]) != 0 {
		t.Fatalf("too big for plain UDP must be truncated: %d bytes", len(cut))
	}
	if got := forClient(big(), plain, readQuery(plain), false, false); len(got) != len(big()) {
		t.Fatal("TCP is never truncated")
	}
}

func FuzzCacheForms(f *testing.F) {
	f.Add(testMsg(0x8180, "a.test", 1, []testRR{{1, 300, []byte{10, 0, 0, 1}}}, nil, []testRR{{typ: typeOPT}}))
	f.Add(testMsg(0x8183, "a.test", 1, nil, []testRR{{typeSOA, 60, soaData(60)}}))
	f.Add(testMsg(0x0100, "a.test", 1, nil, nil, []testRR{{typeOPT, 0, []byte{0, 8, 0, 0}}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		o := readQuery(b)
		if stored, _, ok := cacheForm(append([]byte(nil), b...), 1); ok && !o.noCache {
			forClient(append([]byte(nil), stored...), b, o, true, false)
		}
		if !o.noCache {
			forClient(append([]byte(nil), b...), b, o, true, false)
		}
	})
}

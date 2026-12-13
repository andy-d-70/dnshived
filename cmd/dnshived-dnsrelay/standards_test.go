// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueryProblem(t *testing.T) {
	two := testQuery(7, "a")
	two[5] = 2
	none := testQuery(7, "a")[:12]
	none[5] = 0
	status := testQuery(7, "a")
	status[2] |= 2 << 3
	response := testQuery(7, "a")
	response[2] |= 0x80
	for name, tc := range map[string]struct {
		msg   []byte
		rcode byte
	}{"two questions": {two, rcodeFormErr}, "no question": {none, rcodeFormErr}, "other opcode": {status, rcodeNotImp}} {
		got := queryProblem(tc.msg)
		if len(got) != 12 || got[0] != 0 || got[1] != 7 || got[2]&0x80 == 0 || got[2]&0x78 != tc.msg[2]&0x78 || got[3]&0x0f != tc.rcode || !bytes.Equal(got[4:], make([]byte, 8)) {
			t.Errorf("%s: %x", name, got)
		}
	}
	if queryProblem(response) != nil || queryProblem([]byte{1, 2, 3}) != nil {
		t.Error("a response or a fragment must not be answered")
	}
}

func TestRememberFailure_DoublesAndEnds(t *testing.T) {
	t.Cleanup(flushFailures)
	k := cacheKey{qnameRaw: "dead", qtype: 1, qclass: 1}
	now := time.Unix(1000, 0)
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		rememberFailure(k, rcodeServFail, 0, now)
		want *= time.Second
		if _, ok := cachedFailure(k, now.Add(want-time.Millisecond)); !ok {
			t.Fatalf("not held for %v", want)
		}
		if _, ok := cachedFailure(k, now.Add(want)); ok {
			t.Fatalf("held longer than %v", want)
		}
		now = now.Add(want)
	}
	now = now.Add(failureRemembers)
	rememberFailure(k, rcodeRefused, 0, now)
	if rc, ok := cachedFailure(k, now); !ok || rc != rcodeRefused {
		t.Fatalf("rcode %d %v", rc, ok)
	}
	if _, ok := cachedFailure(k, now.Add(time.Second)); ok {
		t.Error("an old failure must start over at the minimum")
	}
}

func TestRememberFailure_Bounded(t *testing.T) {
	t.Cleanup(flushFailures)
	for i := range maxFailures + 100 {
		rememberFailure(cacheKey{qtype: uint16(i), qclass: uint16(i >> 16)}, rcodeServFail, 0, time.Now())
	}
	failures.Lock()
	defer failures.Unlock()
	if len(failures.m) != maxFailures {
		t.Errorf("%d entries", len(failures.m))
	}
}

func TestNoteOutcome(t *testing.T) {
	t.Cleanup(flushFailures)
	setCfg(t, func(*Config) {})
	k := cacheKey{qnameRaw: "x", qtype: 1, qclass: 1}
	q := testQuery(1, "x")
	held := func() bool { _, ok := cachedFailure(k, time.Now()); return ok }
	answer := func(rcode byte) []byte { r := bytes.Clone(q); r[2] |= 0x80; r[3] = rcode; return r }

	noRD := bytes.Clone(q)
	noRD[2] &^= 1
	noteOutcome(k, noRD, answer(rcodeRefused))
	if held() {
		t.Error("a refusal of a query without recursion desired must not be held")
	}
	noteOutcome(k, q, answer(rcodeServFail))
	if !held() {
		t.Error("SERVFAIL must be held")
	}
	noteOutcome(k, q, answer(3))
	if held() {
		t.Error("a real answer must end it")
	}
}

func TestFailedLookupIsNotSentOnAgain(t *testing.T) {
	t.Cleanup(flushFailures)
	up := listenLocal(t, "127.0.0.1")
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := up.ReadFromUDP(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			buf[2] |= 0x80
			buf[3] = rcodeServFail
			_, _ = up.WriteToUDP(buf[:n], from)
		}
	}()
	usePool(t, up.LocalAddr().(*net.UDPAddr))
	setCfg(t, func(c *Config) { c.Timeout = Duration(time.Second) })
	srv, cli := listenLocal(t, "127.0.0.1"), listenLocal(t, "127.0.0.1")
	from := cli.LocalAddr().(*net.UDPAddr)
	buf := make([]byte, 512)
	for i := range 3 {
		processUDPQuery(srv, testQuery(uint16(i+1), "broken"), from, nil)
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := cli.Read(buf)
		if err != nil || n < 12 || buf[1] != byte(i+1) || buf[3]&0x0f != rcodeServFail {
			t.Fatalf("query %d: %v %x", i, err, buf[:n])
		}
		forwardWG.Wait()
	}
	if got := asked.Load(); got != 1 {
		t.Errorf("the resolver was asked %d times", got)
	}
}

func TestTCPDeadline(t *testing.T) {
	opened := time.Unix(1000, 0)
	if d := tcpDeadline(opened, opened.Add(time.Minute)); d != opened.Add(time.Minute+tcpIdleTimeout) {
		t.Errorf("idle: %v", d)
	}
	if d := tcpDeadline(opened, opened.Add(tcpMaxLifetime)); d != opened.Add(tcpMaxLifetime) {
		t.Errorf("lifetime: %v", d)
	}
}

func TestTCPAnswersAMalformedQueryAndStaysOpen(t *testing.T) {
	setCfg(t, func(c *Config) { c.MaxPacketSize = 4096 })
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.AcceptTCP()
		if err != nil {
			return
		}
		handleTCPConn(c, 0, nil)
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	q := testQuery(5, "a")
	q[5] = 2
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	for range 2 {
		if _, err := c.Write(append([]byte{0, byte(len(q))}, q...)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 14)
		if _, err := io.ReadFull(c, got); err != nil || got[1] != 12 || got[5]&0x0f != rcodeFormErr {
			t.Fatalf("%v %x", err, got)
		}
	}
	c.Close()
	<-done
}

func optRecord(q []byte, size uint16, version byte) []byte {
	q = append(q, 0, 0, typeOPT, byte(size>>8), byte(size), 0, version, 0, 0, 0, 0)
	q[11]++
	return q
}

func TestAdditionalProblem(t *testing.T) {
	q := func() []byte { return testQuery(1, "cam") }
	if additionalProblem(q()) != nil || additionalProblem(optRecord(q(), 4096, 0)) != nil {
		t.Fatal("a plain query was refused")
	}
	two := additionalProblem(optRecord(optRecord(q(), 1232, 0), 1232, 0))
	if two == nil || two[3]&0x0f != rcodeFormErr {
		t.Errorf("two OPT records: %x", two)
	}
	ver := additionalProblem(optRecord(q(), 1232, 1))
	if ver == nil || ver[3]&0x0f != 0 || ver[11] != 1 || ver[len(ver)-6] != extendedBadVers {
		t.Errorf("EDNS version 1: %x", ver)
	}
	answers := q()
	answers[7] = 1
	cut := optRecord(q(), 1232, 0)
	for name, msg := range map[string][]byte{"answers in a query": answers, "cut record": cut[:len(cut)-3]} {
		if r := additionalProblem(msg); r == nil || r[3]&0x0f != rcodeFormErr {
			t.Errorf("%s: %x", name, r)
		}
	}
}

func TestAnswerLargerThanTheClientTakesIsTruncated(t *testing.T) {
	t.Cleanup(flushFailures)
	up := listenLocal(t, "127.0.0.1")
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := up.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q := bytes.Clone(buf[:n])
			if o := readQueryLimit(q); o.edns {
				end, _ := questionEndOffset(q)
				asked.Store(int32(binary.BigEndian.Uint16(q[end+3:])))
			}
			q[2] |= 0x80
			q[7] = 1
			end, _ := questionEndOffset(q)
			rr := append([]byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 7, 208}, make([]byte, 2000)...)
			_, _ = up.WriteToUDP(append(q[:end:end], rr...), from)
		}
	}()
	usePool(t, up.LocalAddr().(*net.UDPAddr))
	setCfg(t, func(c *Config) { c.Timeout = Duration(time.Second) })
	srv, cli := listenLocal(t, "127.0.0.1"), listenLocal(t, "127.0.0.1")
	from := cli.LocalAddr().(*net.UDPAddr)
	buf := make([]byte, 4096)
	for name, query := range map[string][]byte{"plain": testQuery(1, "big"), "edns 4096": optRecord(testQuery(2, "huge"), 4096, 0)} {
		processUDPQuery(srv, query, from, nil)
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := cli.Read(buf)
		forwardWG.Wait()
		if err != nil || n > 512 || buf[2]&0x02 == 0 {
			t.Errorf("%s: %d bytes, flags %x, %v", name, n, buf[2:4], err)
		}
	}
	if got := asked.Load(); got != maxUDPAnswer {
		t.Errorf("the resolver was asked for up to %d bytes", got)
	}
}

func TestCacheKeepsWhatIsAskedFor(t *testing.T) {
	cacheFlushAll()
	t.Cleanup(func() { cacheFlushAll() })
	setCfg(t, func(c *Config) { c.CacheSize = 2 * cacheShardCount })
	var same []cacheKey
	for i := 0; len(same) < 3; i++ {
		k := cacheKey{qnameRaw: strconv.Itoa(i), qtype: 1, qclass: 1}
		if cacheShardIndex(k) == 0 {
			same = append(same, k)
		}
	}
	answer := append(testQuery(1, "a"), 0)
	cacheSet(same[0], answer, 60)
	cacheSet(same[1], answer, 60)
	cacheGet(same[0])
	cacheSet(same[2], answer, 60)
	if _, ok := cacheGet(same[0]); !ok {
		t.Error("the entry just asked for was dropped")
	}
	if _, ok := cacheGet(same[1]); ok {
		t.Error("the entry nobody asked for was kept")
	}
}

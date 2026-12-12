// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"net"
	"strings"
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func newShadowRelay(t *testing.T) (*Relay, *fakeUDPConn, *clientInterface) {
	t.Helper()
	silenceLog(t)
	cfg := Config{
		ServerAddr: "127.0.0.21:67",
		ClientInterfaces: []ClientInterfaceConfig{
			{Name: "ens19.42", GIAddr: "192.168.10.22", ServerIdentifier: "192.168.10.1", Scope: "office", Shadow: localScope()},
		},
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	serverConn := newFakeUDPConn()
	r.setServerConn(serverConn)
	openTestGates(r)
	ci := r.clientIfaces[0]
	ci.conn = newFakeUDPConn()
	r.applyShadow(cfg)
	if r.shadow.Load() == nil {
		t.Fatal("shadow did not start")
	}
	return r, serverConn, ci
}

// central stands in for dnsmasq: an engine with the same scope, answering the client's own packet.
func central(t *testing.T) *dhcpserver.Engine {
	t.Helper()
	s := *localScope()
	s.Name = "office"
	e, err := dhcpserver.NewEngine(&dhcpserver.Config{Scopes: []dhcpserver.Scope{s}}, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func centralReply(t *testing.T, e *dhcpserver.Engine, req []byte, mutate func(*dhcpserver.Packet)) []byte {
	t.Helper()
	p, err := dhcpserver.Decode(req)
	if err != nil {
		t.Fatal(err)
	}
	res := e.Handle(p, dhcpserver.Inbound{Scope: "office"})
	if res.Reply == nil {
		t.Fatalf("central did not answer: %s", res.Reason)
	}
	rp, _ := dhcpserver.Decode(res.Reply)
	rp.GIAddr = [4]byte{192, 168, 10, 22}
	if mutate != nil {
		mutate(rp)
	}
	b, err := dhcpserver.Encode(rp, 1500)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var fromCentral = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 21), Port: 67}

func exchangeVia(t *testing.T, r *Relay, ci *clientInterface, c *dhcpserver.Engine, req []byte, mutate func(*dhcpserver.Packet)) *dhcpserver.Packet {
	t.Helper()
	reply := centralReply(t, c, req, mutate)
	r.handleClientRequest(ci, append([]byte(nil), req...), &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	r.handleServerReply(ci, reply, fromCentral)
	p, _ := dhcpserver.Decode(reply)
	return p
}

func TestShadow_AgreesWithCentral(t *testing.T) {
	r, _, ci := newShadowRelay(t)
	c := central(t)
	off := exchangeVia(t, r, ci, c, clientPacket(t, dhcpserver.Discover, nil), nil)
	exchangeVia(t, r, ci, c, clientPacket(t, dhcpserver.Request, map[uint8][]byte{54: {192, 168, 10, 1}, 50: off.YIAddr[:]}), nil)
	s := ci.shadow.snapshot()
	if s == nil || s.Requests != 2 || s.Compared != 2 || s.Matched != 2 || len(s.Differences) != 0 || s.Streak != 2 || s.LastDifference != nil {
		t.Fatalf("both answers agree: %+v", s)
	}
}

func TestShadow_OptionDifference(t *testing.T) {
	r, _, ci := newShadowRelay(t)
	exchangeVia(t, r, ci, central(t), clientPacket(t, dhcpserver.Discover, nil), func(p *dhcpserver.Packet) { p.Options[42] = []byte{10, 0, 0, 1} })
	s := ci.shadow.snapshot()
	if s.Streak != 0 || s.LastDifference == nil {
		t.Fatalf("a difference resets the streak: %+v", s)
	}
	if s.Matched != 0 || s.Differences["options"] != 1 || s.Options["42"] != 1 || len(s.Samples) != 1 || !strings.Contains(s.Samples[0].Detail, "42") {
		t.Fatalf("an option only the central server sends is a difference: %+v", s)
	}
}

func TestShadow_CentralSilent(t *testing.T) {
	r, _, ci := newShadowRelay(t)
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	r.sweepShadow(time.Now().Add(shadowWait / 2))
	if s := ci.shadow.snapshot(); s.Compared != 0 {
		t.Fatal("nothing is decided before the wait is over")
	}
	r.sweepShadow(time.Now().Add(shadowWait + time.Second))
	s := ci.shadow.snapshot()
	if s.Differences["type"] != 1 || !strings.Contains(s.Samples[0].Detail, "central nothing, own OFFER") {
		t.Fatalf("a silent central server is a difference: %+v", s)
	}
}

func TestShadow_LearnsCentralDecision(t *testing.T) {
	r, _, _ := newShadowRelay(t)
	sh := r.shadow.Load()
	req, _ := dhcpserver.Decode(clientPacket(t, dhcpserver.Request, map[uint8][]byte{50: {192, 168, 10, 100}}))
	ours := &dhcpserver.Packet{Op: 2, XID: req.XID, YIAddr: [4]byte{192, 168, 10, 100}, Options: map[uint8][]byte{53: {byte(dhcpserver.Ack)}}}
	ack := &dhcpserver.Packet{Op: 2, XID: req.XID, YIAddr: [4]byte{192, 168, 10, 105}, Options: map[uint8][]byte{53: {byte(dhcpserver.Ack)}, 51: {0, 0, 0x0e, 0x10}}}
	sh.mu.Lock()
	sh.eng.Handle(req, dhcpserver.Inbound{Scope: "office"})
	sh.learn("office", &shadowPending{req: dhcpserver.Request, client: req.ClientKey(), hw: req.HWAddr(), ours: ours}, ack, time.Now())
	disc, _ := dhcpserver.Decode(clientPacket(t, dhcpserver.Discover, nil))
	res := sh.eng.Handle(disc, dhcpserver.Inbound{Scope: "office"})
	other, _ := dhcpserver.Decode(clientPacket(t, dhcpserver.Discover, nil))
	other.CHAddr[5] = 0x99
	res2 := sh.eng.Handle(other, dhcpserver.Inbound{Scope: "office"})
	sh.mu.Unlock()
	off, _ := dhcpserver.Decode(res.Reply)
	off2, _ := dhcpserver.Decode(res2.Reply)
	if off.YIAddr != [4]byte{192, 168, 10, 105} {
		t.Fatalf("the shadow follows the central server's lease: offered %v", off.YIAddr)
	}
	if off2.YIAddr == [4]byte{192, 168, 10, 105} {
		t.Fatal("the learned lease is held: another client must not be offered it")
	}
	r2, _, ci2 := newShadowRelay(t)
	exchangeVia(t, r2, ci2, central(t), clientPacket(t, dhcpserver.Discover, nil), func(p *dhcpserver.Packet) { p.YIAddr = [4]byte{192, 168, 10, 109} })
	if s := ci2.shadow.snapshot(); s.Differences["allocation"] != 1 || s.Matched != 1 {
		t.Fatalf("another free address for a new client is information, not a difference: %+v", s)
	}
}

func TestShadow_DroppedRequestIsNotCompared(t *testing.T) {
	r, _, ci := newShadowRelay(t)
	r.clientRateLimit.Store(1)
	r.clientRateBurst.Store(1)
	from := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), from)
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), from)
	if s := ci.shadow.snapshot(); s.Requests != 1 {
		t.Fatalf("only forwarded requests are shadowed: %+v", s)
	}
}

func TestShadow_SyncWithoutGap(t *testing.T) {
	r, _, _ := newShadowRelay(t)
	l := dhcpserver.Lease{Scope: "office", IP: [4]byte{192, 168, 10, 100}, ClientKey: "x", State: dhcpserver.StateActive,
		Start: time.Now().UnixMilli(), Expiry: time.Now().Add(time.Hour).UnixMilli(), LeaseSecs: 3600}
	row := dhcpserver.RemoteRow{ID: dhcpserver.LeaseRowID(l.Scope, l.IP), Rev: 7, Body: l.Encode()}
	if rep := r.leaseSync(dhcpserver.ExchangeIn{Rows: []dhcpserver.RemoteRow{row}, Head: 9, After: 5}); !rep.Active || rep.Out.Have != 0 {
		t.Fatalf("rows after a gap are taken, but the shadow stays at its revision: %+v", rep)
	}
	if rep := r.leaseSync(dhcpserver.ExchangeIn{Rows: []dhcpserver.RemoteRow{row}, Head: 9}); rep.Out.Have != 9 {
		t.Fatalf("rows from the start advance the shadow: %+v", rep)
	}
	_ = dnsstore.ID{}
}

func TestSearchNames(t *testing.T) {
	plain := []byte("\x04corp\x05local\x00\x03lab\x04corp\x05local\x00")
	compressed := []byte("\x04corp\x05local\x00\x03lab\xc0\x00")
	a, err1 := searchNames(plain)
	b, err2 := searchNames(compressed)
	if err1 != nil || err2 != nil || len(a) != 2 || a[1] != "lab.corp.local" || strings.Join(a, ",") != strings.Join(b, ",") {
		t.Fatalf("%v %v %v %v", a, b, err1, err2)
	}
	for _, bad := range [][]byte{{3, 'a'}, {0xc0}, {0xc0, 0x00}} {
		if _, err := searchNames(bad); err == nil {
			t.Errorf("%x must fail", bad)
		}
	}
	x := &dhcpserver.Packet{Options: map[uint8][]byte{119: plain}}
	y := &dhcpserver.Packet{Options: map[uint8][]byte{119: compressed}}
	if d := diffOptions(x, y); len(d) != 0 {
		t.Fatalf("compressed and plain search lists are the same: %v", d)
	}
}

func FuzzSearchNames(f *testing.F) {
	f.Add([]byte("\x04corp\x05local\x00\x03lab\xc0\x00"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = searchNames(b) })
}

func BenchmarkShadowCycle(b *testing.B) {
	for _, on := range []bool{false, true} {
		b.Run(map[bool]string{false: "off", true: "on"}[on], func(b *testing.B) {
			cfg := Config{ServerAddr: "127.0.0.21:67", ClientInterfaces: []ClientInterfaceConfig{
				{Name: "ens19.42", GIAddr: "192.168.10.22", ServerIdentifier: "192.168.10.1", Scope: "office", Shadow: localScope()},
			}, ShadowOff: !on}
			r, err := New(cfg)
			if err != nil {
				b.Fatal(err)
			}
			r.setServerConn(discardUDPConn{})
			ci := r.clientIfaces[0]
			ci.conn, ci.reply = discardUDPConn{}, discardUDPConn{}
			ci.rateLimit.Store(1 << 30)
			ci.rateBurst.Store(1 << 30)
			ci.limiter = newTokenBucket(1 << 30)
			r.clientRateLimit.Store(1 << 30)
			r.clientRateBurst.Store(1 << 30)
			openTestGates(r)
			r.applyShadow(cfg)
			reqTmpl := clientPacketB(b, dhcpserver.Discover)
			s := *localScope()
			s.Name = "office"
			c, _ := dhcpserver.NewEngine(&dhcpserver.Config{Scopes: []dhcpserver.Scope{s}}, nil, time.Now)
			p, _ := dhcpserver.Decode(reqTmpl)
			rp, _ := dhcpserver.Decode(c.Handle(p, dhcpserver.Inbound{Scope: "office"}).Reply)
			rp.GIAddr = [4]byte{192, 168, 10, 22}
			repTmpl, _ := dhcpserver.Encode(rp, 1500)
			req, rep := make([]byte, len(reqTmpl)), make([]byte, len(repTmpl))
			client := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
			b.ReportAllocs()
			for b.Loop() {
				copy(req, reqTmpl)
				copy(rep, repTmpl)
				r.handleClientRequest(ci, req, client)
				r.handleServerReply(ci, rep, fromCentral)
			}
		})
	}
}

func clientPacketB(b *testing.B, mt dhcpserver.MessageType) []byte {
	p := &dhcpserver.Packet{Op: 1, HType: 1, HLen: 6, XID: 0xabcd, Options: map[uint8][]byte{53: {byte(mt)}}}
	copy(p.CHAddr[:], []byte{0xaa, 0xbb, 0xcc, 0, 0, 7})
	out, err := dhcpserver.Encode(p, 1500)
	if err != nil {
		b.Fatal(err)
	}
	return out
}

func TestShadow_AddsScopeKeepingWhatItLearned(t *testing.T) {
	r, _, ci := newShadowRelay(t)
	c := central(t)
	off := exchangeVia(t, r, ci, c, clientPacket(t, dhcpserver.Discover, nil), nil)
	exchangeVia(t, r, ci, c, clientPacket(t, dhcpserver.Request, map[uint8][]byte{54: {192, 168, 10, 1}, 50: off.YIAddr[:]}), nil)
	sh := r.shadow.Load()
	sh.mu.Lock()
	sh.have = 7
	sh.mu.Unlock()
	cfg := Config{ServerAddr: "127.0.0.21:67", ClientInterfaces: []ClientInterfaceConfig{
		{Name: "ens19.42", GIAddr: "192.168.10.22", ServerIdentifier: "192.168.10.1", Scope: "office", Shadow: localScope()},
		{Name: "ens19.43", GIAddr: "192.168.20.22", ServerIdentifier: "192.168.20.1", Scope: "lab", Shadow: secondScope()},
	}}
	r.applyShadow(cfg)
	if r.shadow.Load() != sh || !sh.covers("lab") || !sh.covers("office") {
		t.Fatal("adding a scope reconfigures the running shadow")
	}
	p, _ := dhcpserver.Decode(clientPacket(t, dhcpserver.Discover, nil))
	sh.mu.Lock()
	res := sh.eng.Handle(p, dhcpserver.Inbound{Scope: "office"})
	have := sh.have
	sh.mu.Unlock()
	got, _ := dhcpserver.Decode(res.Reply)
	if got.YIAddr != off.YIAddr {
		t.Fatalf("the shadow keeps the lease it learned: %v, want %v", got.YIAddr, off.YIAddr)
	}
	if have != 0 {
		t.Fatalf("a new scope asks the cluster for every lease again: have %d", have)
	}
}

func TestShadow_ReplyBeforeRequestReturnsIsCompared(t *testing.T) {
	r, serverConn, ci := newShadowRelay(t)
	c := central(t)
	req := clientPacket(t, dhcpserver.Discover, nil)
	reply := centralReply(t, c, req, nil)
	serverConn.onWrite = func([]byte) { r.handleServerReply(ci, reply, fromCentral) }
	r.handleClientRequest(ci, append([]byte(nil), req...), &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	r.sweepShadow(time.Now().Add(shadowWait + time.Second))
	s := ci.shadow.snapshot()
	if s.Compared != 1 || s.Matched != 1 || s.Differences["type"] != 0 {
		t.Fatalf("a reply that arrives while the request is still being forwarded must be compared: %+v", s)
	}
}

func TestShadow_FailedForwardIsNotCompared(t *testing.T) {
	r, serverConn, ci := newShadowRelay(t)
	serverConn.writeErr = net.ErrClosed
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	r.sweepShadow(time.Now().Add(shadowWait + time.Second))
	if s := ci.shadow.snapshot(); s != nil && s.Compared != 0 {
		t.Fatalf("a request that never reached the central server is not compared: %+v", s)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"dnshived/internal/dnsstore"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

var (
	macA     = [6]byte{0xaa, 0xbb, 0xcc, 0, 0, 0xa1}
	macB     = [6]byte{0xaa, 0xbb, 0xcc, 0, 0, 0xb2}
	macRes   = [6]byte{0xaa, 0xbb, 0xcc, 0, 0, 1}
	serverID = []byte{10, 0, 10, 1}
	office   = Inbound{Scope: "office"}
)

func newTestEngine(t *testing.T, mutate func(c *Config)) (*Engine, *fakeClock) {
	t.Helper()
	c := testConfig(t)
	if mutate != nil {
		mutate(c)
	}
	clk := &fakeClock{t: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	e, err := NewEngine(c, nil, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return e, clk
}

func req(mt MessageType, mac [6]byte, opts map[uint8][]byte) *Packet {
	p := &Packet{Op: opBootRequest, HType: 1, HLen: 6, XID: 0x1234, Options: map[uint8][]byte{optMessageType: {byte(mt)}}}
	copy(p.CHAddr[:], mac[:])
	for c, v := range opts {
		p.Options[c] = v
	}
	return p
}

func decodeReply(t *testing.T, r Result) *Packet {
	t.Helper()
	if r.Reply == nil {
		t.Fatalf("no reply (%s)", r.Reason)
	}
	p, err := Decode(r.Reply)
	if err != nil {
		t.Fatalf("reply does not decode: %v", err)
	}
	return p
}

func ip4(s string) []byte {
	a := netip.MustParseAddr(s).As4()
	return a[:]
}

// dora runs DISCOVER and REQUEST and returns the ACK.
func dora(t *testing.T, e *Engine, mac [6]byte, extra map[uint8][]byte) (*Packet, Result) {
	t.Helper()
	off := decodeReply(t, e.Handle(req(Discover, mac, extra), office))
	if off.MessageType() != Offer {
		t.Fatalf("got %d, want OFFER", off.MessageType())
	}
	opts := map[uint8][]byte{optServerID: serverID, optRequestedIP: off.YIAddr[:]}
	for c, v := range extra {
		opts[c] = v
	}
	res := e.Handle(req(Request, mac, opts), office)
	ack := decodeReply(t, res)
	if ack.MessageType() != Ack || ack.YIAddr != off.YIAddr {
		t.Fatalf("got type %d for %v, want ACK for %v (%s)", ack.MessageType(), ack.YIAddr, off.YIAddr, res.Reason)
	}
	return ack, res
}

func TestEngine_DORA(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	ack, res := dora(t, e, macA, nil)
	if ack.YIAddr[3] < 100 || ack.YIAddr[3] > 110 {
		t.Fatalf("address %v outside the range", ack.YIAddr)
	}
	if got := binary.BigEndian.Uint32(ack.Options[optLeaseTime]); got != uint32(DefaultLeaseTime/time.Second) {
		t.Fatalf("lease %d s", got)
	}
	if binary.BigEndian.Uint32(ack.Options[optRenewalTime]) != 21600 || binary.BigEndian.Uint32(ack.Options[optRebindTime]) != 37800 {
		t.Fatal("T1/T2 must be 0.5 and 0.875 of the lease")
	}
	for _, c := range []uint8{optSubnetMask, optRouter, optDNS, optDomainName, optServerID, 42} {
		if _, ok := ack.Options[c]; !ok {
			t.Fatalf("option %d missing", c)
		}
	}
	if len(res.Ops) != 1 || res.Ops[0].Type != rowLease {
		t.Fatalf("ACK must write exactly one lease row, got %d ops", len(res.Ops))
	}
	if res.Dest.Port != clientPort || !res.Dest.Broadcast {
		t.Fatalf("reply to a client without an address must be broadcast, got %+v", res.Dest)
	}
}

func TestEngine_OfferWritesNothing(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	if r := e.Handle(req(Discover, macA, nil), office); len(r.Ops) != 0 {
		t.Fatal("an OFFER is not a commitment and must not write")
	}
}

func TestEngine_StableAddressAfterRelease(t *testing.T) {
	e, clk := newTestEngine(t, nil)
	ack, _ := dora(t, e, macA, nil)
	rel := req(Release, macA, map[uint8][]byte{optServerID: serverID})
	rel.CIAddr = ack.YIAddr
	if r := e.Handle(rel, office); len(r.Ops) != 1 || r.Reply != nil {
		t.Fatalf("release: %d ops, reply %v (%s)", len(r.Ops), r.Reply != nil, r.Reason)
	}
	clk.t = clk.t.Add(time.Hour)
	again, _ := dora(t, e, macA, nil)
	if again.YIAddr != ack.YIAddr {
		t.Fatalf("client got %v, want its previous %v", again.YIAddr, ack.YIAddr)
	}
}

func TestEngine_Reservations(t *testing.T) {
	tests := []struct {
		name  string
		mac   [6]byte
		opts  map[uint8][]byte
		want  [4]byte
		lease uint32
	}{
		{name: "by MAC with its own lease time", mac: macRes, want: [4]byte{10, 0, 10, 50}, lease: 86400},
		{name: "by client identifier", mac: macB, opts: map[uint8][]byte{optClientID: {0x01, 0xaa, 0xbb, 0xcc, 0, 0, 2}},
			want: [4]byte{10, 0, 10, 51}, lease: 43200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newTestEngine(t, nil)
			ack, _ := dora(t, e, tt.mac, tt.opts)
			if ack.YIAddr != tt.want {
				t.Fatalf("got %v, want %v", ack.YIAddr, tt.want)
			}
			if got := binary.BigEndian.Uint32(ack.Options[optLeaseTime]); got != tt.lease {
				t.Fatalf("lease %d, want %d", got, tt.lease)
			}
		})
	}
}

func TestEngine_ReservedAddressRefusedToOthers(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	r := e.Handle(req(Request, macA, map[uint8][]byte{optRequestedIP: ip4("10.0.10.50")}), office)
	if p := decodeReply(t, r); p.MessageType() != Nak {
		t.Fatalf("got %d, want NAK", p.MessageType())
	}
	off := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optRequestedIP: ip4("10.0.10.50")}), office))
	if off.YIAddr == [4]byte{10, 0, 10, 50} {
		t.Fatal("a reserved address was offered to another client")
	}
}

func TestEngine_RequestedAddressHonoured(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	off := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optRequestedIP: ip4("10.0.10.105")}), office))
	if off.YIAddr != [4]byte{10, 0, 10, 105} {
		t.Fatalf("got %v, want the requested 10.0.10.105", off.YIAddr)
	}
}

func TestEngine_Selecting(t *testing.T) {
	t.Run("another server chosen: silent, offer dropped", func(t *testing.T) {
		e, _ := newTestEngine(t, nil)
		off := decodeReply(t, e.Handle(req(Discover, macA, nil), office))
		r := e.Handle(req(Request, macA, map[uint8][]byte{optServerID: ip4("10.0.10.2"), optRequestedIP: off.YIAddr[:]}), office)
		if r.Reply != nil {
			t.Fatal("must stay silent")
		}
		other := decodeReply(t, e.Handle(req(Discover, macB, map[uint8][]byte{optRequestedIP: off.YIAddr[:]}), office))
		if other.YIAddr != off.YIAddr {
			t.Fatal("the dropped offer still blocks the address")
		}
	})
	t.Run("address not offered: NAK", func(t *testing.T) {
		e, _ := newTestEngine(t, nil)
		r := e.Handle(req(Request, macA, map[uint8][]byte{optServerID: serverID, optRequestedIP: ip4("10.0.10.107")}), office)
		if p := decodeReply(t, r); p.MessageType() != Nak {
			t.Fatalf("got %d, want NAK", p.MessageType())
		}
	})
}

func TestEngine_InitReboot(t *testing.T) {
	tests := []struct {
		name  string
		auth  bool
		setup func(t *testing.T, e *Engine)
		ip    string
		want  MessageType
	}{
		{name: "known lease: ACK", auth: true, setup: func(t *testing.T, e *Engine) {
			dora(t, e, macA, map[uint8][]byte{optRequestedIP: ip4("10.0.10.104")})
		}, ip: "10.0.10.104", want: Ack},
		{name: "wrong network: NAK", auth: true, ip: "192.168.1.5", want: Nak},
		{name: "unknown, authoritative, free: ACK", auth: true, ip: "10.0.10.103", want: Ack},
		{name: "unknown, not authoritative: silent", auth: false, ip: "10.0.10.103", want: 0},
		{name: "held by another client: NAK", auth: true, setup: func(t *testing.T, e *Engine) {
			dora(t, e, macB, map[uint8][]byte{optRequestedIP: ip4("10.0.10.106")})
		}, ip: "10.0.10.106", want: Nak},
		{name: "outside the range, authoritative: NAK", auth: true, ip: "10.0.10.20", want: Nak},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newTestEngine(t, func(c *Config) { c.Scopes[0].Authoritative = tt.auth })
			if tt.setup != nil {
				tt.setup(t, e)
			}
			r := e.Handle(req(Request, macA, map[uint8][]byte{optRequestedIP: ip4(tt.ip)}), office)
			if tt.want == 0 {
				if r.Reply != nil {
					t.Fatal("must stay silent")
				}
				return
			}
			if p := decodeReply(t, r); p.MessageType() != tt.want {
				t.Fatalf("got %d, want %d (%s)", p.MessageType(), tt.want, r.Reason)
			}
		})
	}
}

func TestEngine_RenewAndRebind(t *testing.T) {
	e, clk := newTestEngine(t, nil)
	ack, first := dora(t, e, macA, nil)
	clk.t = clk.t.Add(6 * time.Hour)
	renew := req(Request, macA, nil)
	renew.CIAddr = ack.YIAddr
	r := e.Handle(renew, office)
	p := decodeReply(t, r)
	if p.MessageType() != Ack || p.CIAddr != ack.YIAddr || p.YIAddr != ack.YIAddr {
		t.Fatalf("renew: type %d ciaddr %v yiaddr %v", p.MessageType(), p.CIAddr, p.YIAddr)
	}
	if r.Dest.IP != ack.YIAddr || r.Dest.Port != clientPort || r.Dest.Broadcast {
		t.Fatalf("renewal reply must be unicast to the client, got %+v", r.Dest)
	}
	l, err := decodeLease(r.Ops[len(r.Ops)-1].Body)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := decodeLease(first.Ops[0].Body)
	if l.Start != f.Start || l.Expiry <= f.Expiry {
		t.Fatal("a renewal keeps the start and moves the expiry")
	}
	rebind := req(Request, macA, map[uint8][]byte{optRelayAgent: {1, 3, 'p', '1', '2'}})
	rebind.CIAddr = ack.YIAddr
	rebind.GIAddr = [4]byte{10, 0, 10, 254}
	r = e.Handle(rebind, Inbound{})
	p = decodeReply(t, r)
	if r.Dest.IP != rebind.GIAddr || r.Dest.Port != serverPort {
		t.Fatalf("relayed reply must go to the relay, got %+v", r.Dest)
	}
	if !bytes.Equal(p.Options[optRelayAgent], rebind.Options[optRelayAgent]) {
		t.Fatal("option 82 must be echoed to the relay")
	}
}

func TestEngine_ScopeSelection(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	p := req(Discover, macA, nil)
	p.GIAddr = [4]byte{192, 168, 99, 1}
	if r := e.Handle(p, office); r.Reply != nil {
		t.Fatal("a relay from an unknown network must get no answer, also on a scope listener")
	}
	if r := e.Handle(req(Discover, macA, nil), Inbound{}); r.Reply != nil {
		t.Fatal("a direct packet without a scope must get no answer")
	}
}

func TestEngine_PoolExhausted(t *testing.T) {
	e, _ := newTestEngine(t, func(c *Config) { c.Scopes[0].RangeEnd = netip.MustParseAddr("10.0.10.101") })
	dora(t, e, macA, nil)
	dora(t, e, macB, nil)
	if r := e.Handle(req(Discover, [6]byte{1, 2, 3, 4, 5, 6}, nil), office); r.Reply != nil {
		t.Fatal("third client must get no offer from a pool of two")
	}
}

func TestEngine_OfferHold(t *testing.T) {
	e, clk := newTestEngine(t, func(c *Config) { c.Scopes[0].RangeEnd = netip.MustParseAddr("10.0.10.100") })
	decodeReply(t, e.Handle(req(Discover, macA, nil), office))
	if r := e.Handle(req(Discover, macB, nil), office); r.Reply != nil {
		t.Fatal("an address offered to A must not be offered to B while the offer holds")
	}
	clk.t = clk.t.Add(DefaultOfferHold + time.Second)
	if p := decodeReply(t, e.Handle(req(Discover, macB, nil), office)); p.YIAddr != [4]byte{10, 0, 10, 100} {
		t.Fatal("an expired offer must free the address")
	}
}

func TestEngine_Decline(t *testing.T) {
	e, clk := newTestEngine(t, func(c *Config) { c.Scopes[0].RangeEnd = netip.MustParseAddr("10.0.10.100") })
	ack, _ := dora(t, e, macA, nil)
	if r := e.Handle(req(Decline, macB, map[uint8][]byte{optRequestedIP: ack.YIAddr[:]}), office); len(r.Ops) != 0 {
		t.Fatal("a decline from a client that does not hold the address must be ignored")
	}
	r := e.Handle(req(Decline, macA, map[uint8][]byte{optRequestedIP: ack.YIAddr[:], optServerID: serverID}), office)
	if len(r.Ops) != 1 || r.Reply != nil {
		t.Fatalf("decline: %d ops (%s)", len(r.Ops), r.Reason)
	}
	if r := e.Handle(req(Discover, macB, nil), office); r.Reply != nil {
		t.Fatal("a declined address must be held back")
	}
	clk.t = clk.t.Add(DefaultDeclineHold + time.Second)
	if p := decodeReply(t, e.Handle(req(Discover, macB, nil), office)); p.YIAddr != ack.YIAddr {
		t.Fatal("the address must come back after the hold")
	}
}

func TestEngine_ReuseKeepsHistory(t *testing.T) {
	e, clk := newTestEngine(t, func(c *Config) { c.Scopes[0].RangeEnd = netip.MustParseAddr("10.0.10.100") })
	ack, _ := dora(t, e, macA, nil)
	rel := req(Release, macA, nil)
	rel.CIAddr = ack.YIAddr
	e.Handle(rel, office)
	clk.t = clk.t.Add(time.Minute)
	_, res := dora(t, e, macB, nil)
	var hist, lease int
	for _, op := range res.Ops {
		switch op.Type {
		case rowHistory:
			hist++
			h, err := decodeLease(op.Body)
			if err != nil || h.HWAddr[5] != macA[5] || h.EndReason != EndReused {
				t.Fatalf("history row must hold A's lease: %+v %v", h, err)
			}
		case rowLease:
			lease++
		}
	}
	if hist != 1 || lease != 1 {
		t.Fatalf("reuse wrote %d history and %d lease rows, want 1 and 1", hist, lease)
	}
}

func TestEngine_MoveWithinScopeReleasesOld(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	ack, _ := dora(t, e, macA, map[uint8][]byte{optRequestedIP: ip4("10.0.10.100")})
	r := e.Handle(req(Request, macA, map[uint8][]byte{optRequestedIP: ip4("10.0.10.102")}), office)
	if p := decodeReply(t, r); p.MessageType() != Ack {
		t.Fatalf("got %d (%s)", p.MessageType(), r.Reason)
	}
	var released bool
	for _, op := range r.Ops {
		if l, _ := decodeLease(op.Body); l.IP == ack.YIAddr && l.State == StateReleased {
			released = true
		}
	}
	if !released {
		t.Fatal("the old address must be written as released in the same batch")
	}
}

func TestEngine_LeaseTime(t *testing.T) {
	tests := []struct {
		name string
		hint uint32
		want uint32
	}{
		{name: "no hint", want: 43200},
		{name: "shorter hint granted", hint: 3600, want: 3600},
		{name: "hint below the minimum is raised", hint: 10, want: 300},
		{name: "longer hint is not granted", hint: 90000, want: 43200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newTestEngine(t, nil)
			var opts map[uint8][]byte
			if tt.hint > 0 {
				opts = map[uint8][]byte{optLeaseTime: be32Bytes(tt.hint)}
			}
			p := decodeReply(t, e.Handle(req(Discover, macA, opts), office))
			if got := binary.BigEndian.Uint32(p.Options[optLeaseTime]); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEngine_ParameterList(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	p := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optParamList: {optRouter, optSubnetMask}}), office))
	for _, c := range []uint8{optRouter, optSubnetMask, optMessageType, optServerID, optLeaseTime} {
		if _, ok := p.Options[c]; !ok {
			t.Fatalf("option %d missing", c)
		}
	}
	for _, c := range []uint8{optDNS, optDomainName, 42} {
		if _, ok := p.Options[c]; ok {
			t.Fatalf("option %d sent although not requested", c)
		}
	}
}

func TestEngine_ClientIDEchoed(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	id := []byte{0xff, 1, 2, 3, 4}
	p := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optClientID: id}), office))
	if !bytes.Equal(p.Options[optClientID], id) {
		t.Fatal("option 61 must be echoed (RFC 6842)")
	}
}

func TestEngine_SizeLimitDropsOptional(t *testing.T) {
	e, _ := newTestEngine(t, func(c *Config) {
		c.Scopes[0].Options = []ExtraOption{{Code: 43, Hex: string(bytes.Repeat([]byte("ab"), 400))}}
	})
	p := decodeReply(t, e.Handle(req(Discover, macA, nil), office))
	if _, ok := p.Options[43]; ok {
		t.Fatal("an option that does not fit 576 bytes must be dropped")
	}
	if p.MessageType() != Offer || p.Options[optServerID] == nil {
		t.Fatal("required options must stay")
	}
	big := decodeReply(t, e.Handle(req(Discover, macB, map[uint8][]byte{optMaxSize: {0x05, 0xdc}}), office))
	if len(big.Options[43]) != 400 {
		t.Fatal("with a 1500 byte limit the option fits")
	}
}

func TestEngine_Inform(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	in := req(Inform, macA, nil)
	in.CIAddr = [4]byte{10, 0, 10, 77}
	r := e.Handle(in, office)
	p := decodeReply(t, r)
	if p.MessageType() != Ack || p.YIAddr != zeroIP || p.Options[optLeaseTime] != nil {
		t.Fatal("INFORM gets an ACK without address and lease time (RFC 2131 4.3.5)")
	}
	if len(r.Ops) != 0 || r.Dest.IP != in.CIAddr {
		t.Fatal("INFORM writes nothing and answers the client's own address")
	}
}

func TestEngine_NakDestination(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	r := e.Handle(req(Request, macA, map[uint8][]byte{optRequestedIP: ip4("192.168.1.5")}), office)
	if !r.Dest.Broadcast {
		t.Fatal("a NAK without relay is broadcast")
	}
	p := req(Request, macA, map[uint8][]byte{optRequestedIP: ip4("192.168.1.5")})
	p.GIAddr = [4]byte{10, 0, 10, 254}
	r = e.Handle(p, Inbound{})
	n := decodeReply(t, r)
	if r.Dest.IP != p.GIAddr || n.Flags&flagBroadcast == 0 {
		t.Fatal("a relayed NAK goes to the relay with the broadcast flag set")
	}
}

func TestNewEngine_RestoresLeases(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	key := string(append([]byte{1}, macA[:]...))
	leases := []Lease{
		{Scope: "office", IP: [4]byte{10, 0, 10, 108}, ClientKey: key, State: StateActive, Expiry: clk.t.Add(time.Hour).UnixMilli()},
		{Scope: "gone", IP: [4]byte{10, 9, 9, 9}, ClientKey: key, State: StateActive, Expiry: clk.t.Add(time.Hour).UnixMilli()},
		{Scope: "office", IP: [4]byte{10, 0, 10, 109}, ClientKey: "x", State: StateDeclined, Expiry: clk.t.Add(time.Hour).UnixMilli()},
	}
	e, err := NewEngine(testConfig(t), leases, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if p := decodeReply(t, e.Handle(req(Discover, macA, nil), office)); p.YIAddr != [4]byte{10, 0, 10, 108} {
		t.Fatalf("restored client got %v, want its stored lease", p.YIAddr)
	}
	for i := 0; i < 9; i++ {
		mac := [6]byte{2, 0, 0, 0, 0, byte(i)}
		if p := decodeReply(t, e.Handle(req(Discover, mac, nil), office)); p.YIAddr == [4]byte{10, 0, 10, 109} {
			t.Fatal("a stored declined address was offered")
		}
	}
	if r := e.Handle(req(Discover, [6]byte{2, 0, 0, 0, 0, 99}, nil), office); r.Reply != nil {
		t.Fatal("after the 9 free addresses the pool must be empty: the declined one stays held")
	}
}

func TestCleanHostname(t *testing.T) {
	tests := map[string]string{
		"PC-01":                               "pc-01",
		"laptop.example.com":                  "laptop",
		"-bad_name!-":                         "badname",
		"":                                    "",
		string(bytes.Repeat([]byte("a"), 80)): string(bytes.Repeat([]byte("a"), 63)),
	}
	for in, want := range tests {
		if got := cleanHostname([]byte(in)); got != want {
			t.Errorf("cleanHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLastPerRow(t *testing.T) {
	a := dnsstore.Op{Type: rowLease, ID: dnsstore.ID{1}, Body: []byte("a1")}
	b := dnsstore.Op{Type: rowLease, ID: dnsstore.ID{2}, Body: []byte("b")}
	a2 := dnsstore.Op{Type: rowLease, ID: dnsstore.ID{1}, Body: []byte("a2")}
	got := lastPerRow([]dnsstore.Op{a, b, a2})
	if len(got) != 2 || string(got[0].Body) != "b" || string(got[1].Body) != "a2" {
		t.Fatalf("got %q", got)
	}
}

func BenchmarkEngine_DiscoverOffer(b *testing.B) {
	c, err := LoadConfig(bytes.NewReader([]byte(sampleConfig)))
	if err != nil {
		b.Fatal(err)
	}
	e, err := NewEngine(c, nil, time.Now)
	if err != nil {
		b.Fatal(err)
	}
	raw, err := Encode(req(Discover, macA, map[uint8][]byte{optParamList: {1, 3, 6, 15}}), maxPacket)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		p, err := Decode(raw)
		if err != nil {
			b.Fatal(err)
		}
		if r := e.Handle(p, office); r.Reply == nil {
			b.Fatal(r.Reason)
		}
	}
}

func probingEngine(t *testing.T, mutate func(s *Scope)) (*Engine, *fakeClock) {
	t.Helper()
	return newTestEngine(t, func(c *Config) {
		c.Scopes[0].Probe = ProbeICMP
		if mutate != nil {
			mutate(&c.Scopes[0])
		}
	})
}

func TestEngine_ProbeBeforeOffer(t *testing.T) {
	e, _ := probingEngine(t, nil)
	r := e.Handle(req(Discover, macA, nil), office)
	if r.Probe == nil || r.Reply != nil || len(r.Ops) != 0 {
		t.Fatalf("a fresh address must be probed first: %+v", r)
	}
	if r.Probe.Method != ProbeICMP || r.Probe.Scope != "office" {
		t.Fatalf("probe request %+v", r.Probe)
	}
	e.ProbeDone(*r.Probe, false, nil)
	off := decodeReply(t, e.Handle(req(Discover, macA, nil), office))
	if off.YIAddr != r.Probe.IP {
		t.Fatalf("after a clean probe the probed address is offered, got %v", off.YIAddr)
	}
}

func TestEngine_ProbeInUse(t *testing.T) {
	e, clk := probingEngine(t, nil)
	first := e.Handle(req(Discover, macA, nil), office).Probe
	e.ProbeDone(*first, true, nil)
	second := e.Handle(req(Discover, macA, nil), office).Probe
	if second == nil || second.IP == first.IP {
		t.Fatal("an address that answers must not be probed or offered again")
	}
	e.ProbeDone(*second, false, nil)
	if p := decodeReply(t, e.Handle(req(Discover, macA, nil), office)); p.YIAddr == first.IP {
		t.Fatal("the busy address was offered")
	}
	r := e.Handle(req(Discover, macB, map[uint8][]byte{optRequestedIP: first.IP[:]}), office)
	if r.Probe != nil && r.Probe.IP == first.IP {
		t.Fatal("the busy address must be held back for every client")
	}
	clk.t = clk.t.Add(DefaultProbeHold + time.Second)
	r = e.Handle(req(Discover, [6]byte{3, 0, 0, 0, 0, 1}, map[uint8][]byte{optRequestedIP: first.IP[:]}), office)
	if r.Probe == nil || r.Probe.IP != first.IP {
		t.Fatal("after the hold the address is checked again")
	}
}

func TestEngine_ProbeErrorServesAnyway(t *testing.T) {
	e, _ := probingEngine(t, nil)
	r := e.Handle(req(Discover, macA, nil), office)
	e.ProbeDone(*r.Probe, false, errors.New("no permission"))
	if p := decodeReply(t, e.Handle(req(Discover, macA, nil), office)); p.MessageType() != Offer {
		t.Fatal("a failed check must not stop serving")
	}
}

func TestEngine_ProbeErrorsAreCountedBetweenWarnings(t *testing.T) {
	e, clk := probingEngine(t, nil)
	sc := e.byName["office"]
	fail := func(mac [6]byte) {
		t.Helper()
		r := e.Handle(req(Discover, mac, nil), office)
		if r.Probe == nil {
			t.Fatal("no probe requested")
		}
		e.ProbeDone(*r.Probe, false, errors.New("no answer"))
	}
	fail(macA)
	if sc.probeFailed != 0 {
		t.Fatalf("the first failure is reported at once; counter %d", sc.probeFailed)
	}
	fail(macB)
	fail([6]byte{3, 0, 0, 0, 0, 1})
	if sc.probeFailed != 2 {
		t.Fatalf("failures between reports: %d, want 2", sc.probeFailed)
	}
	clk.t = clk.t.Add(probeWarnEvery)
	fail([6]byte{3, 0, 0, 0, 0, 2})
	if sc.probeFailed != 0 {
		t.Fatalf("counter not reset by the report: %d", sc.probeFailed)
	}
}

func TestEngine_ProbePendingHoldsAddress(t *testing.T) {
	e, _ := probingEngine(t, nil)
	a := e.Handle(req(Discover, macA, nil), office).Probe
	b := e.Handle(req(Discover, macB, map[uint8][]byte{optRequestedIP: a.IP[:]}), office).Probe
	if b == nil || b.IP == a.IP {
		t.Fatal("an address being probed for A must not be given to B")
	}
	e.ProbeCancel(*a)
	c := e.Handle(req(Discover, macB, map[uint8][]byte{optRequestedIP: a.IP[:]}), office).Probe
	if c == nil || c.IP != a.IP {
		t.Fatal("a cancelled probe frees the address")
	}
}

func TestEngine_NoProbe(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(s *Scope)
		mac    [6]byte
	}{
		{name: "probe off", mutate: func(s *Scope) { s.Probe = ProbeOff }, mac: macA},
		{name: "client exempt", mutate: func(s *Scope) { s.ProbeExempt = []string{"aa:bb:cc:00:00:a1"} }, mac: macA},
		{name: "reservation without its own probe", mac: macRes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := probingEngine(t, tt.mutate)
			if r := e.Handle(req(Discover, tt.mac, nil), office); r.Probe != nil || r.Reply == nil {
				t.Fatalf("expected an offer without a probe: %+v", r)
			}
		})
	}
}

func TestEngine_ReservationProbeOverride(t *testing.T) {
	e, _ := probingEngine(t, func(s *Scope) { s.Reservations[0].Probe = ProbeICMP })
	r := e.Handle(req(Discover, macRes, nil), office)
	if r.Probe == nil || r.Probe.IP != [4]byte{10, 0, 10, 50} {
		t.Fatal("a reservation that asks for a probe gets one")
	}
}

func TestEngine_OwnAddressNotProbed(t *testing.T) {
	e, clk := probingEngine(t, nil)
	r := e.Handle(req(Discover, macA, nil), office)
	e.ProbeDone(*r.Probe, false, nil)
	ack, _ := dora(t, e, macA, nil)
	clk.t = clk.t.Add(2 * DefaultProbeFresh)
	if res := e.Handle(req(Discover, macA, nil), office); res.Probe != nil {
		t.Fatalf("the client's own address %v must not be probed (it would answer itself)", ack.YIAddr)
	}
}

func TestEngine_ApplyRemote(t *testing.T) {
	e, clk := newTestEngine(t, nil)
	keyB := string(append([]byte{1}, macB[:]...))
	remote := Lease{Scope: "office", IP: [4]byte{10, 0, 10, 103}, ClientKey: keyB, State: StateActive,
		Start: clk.t.UnixMilli(), Expiry: clk.t.Add(time.Hour).UnixMilli()}
	off := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optRequestedIP: remote.IP[:]}), office))
	if off.YIAddr != remote.IP {
		t.Fatal("setup: A is offered .103")
	}
	e.ApplyRemote(remote, 12)
	if e.ReplRev(leaseRowID("office", remote.IP)) != 12 {
		t.Fatal("the replicated revision is remembered as the base of later writes")
	}
	if p := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optRequestedIP: remote.IP[:]}), office)); p.YIAddr == remote.IP {
		t.Fatal("the cluster's lease for B wins over A's offer")
	}
	if p := decodeReply(t, e.Handle(req(Discover, macB, nil), office)); p.YIAddr != remote.IP {
		t.Fatal("B is offered its cluster lease")
	}
	e.ApplyRemote(remote, 5)
	if e.ReplRev(leaseRowID("office", remote.IP)) != 12 {
		t.Fatal("an older revision never lowers the base")
	}
	e.ApplyRemote(Lease{Scope: "elsewhere", IP: [4]byte{1, 2, 3, 4}, State: StateActive}, 3)
}

func TestEngine_BroadcastOption(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	p := decodeReply(t, e.Handle(req(Discover, macA, map[uint8][]byte{optParamList: {optBroadcast}}), office))
	if got := p.Options[optBroadcast]; len(got) != 4 || got[3] != 255 {
		t.Fatalf("option 28 must be the subnet's broadcast address, got %v", got)
	}
	p = decodeReply(t, e.Handle(req(Discover, macB, map[uint8][]byte{optParamList: {optRouter}}), office))
	if len(p.Options[optBroadcast]) != 4 || len(p.Options[optSubnetMask]) != 4 {
		t.Fatal("mask and broadcast address are in every reply, asked for or not (as dnsmasq sends them)")
	}
}

func leaseOf(t *testing.T, res Result) Lease {
	t.Helper()
	for _, op := range res.Ops {
		if op.Type == rowLease {
			l, err := DecodeLease(op.Body)
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
	}
	t.Fatal("no lease row written")
	return Lease{}
}

func TestEngine_InfiniteLease(t *testing.T) {
	e, clk := newTestEngine(t, func(c *Config) { c.Scopes[0].LeaseTime = InfiniteLease })
	ack, res := dora(t, e, macA, nil)
	if got := binary.BigEndian.Uint32(ack.Options[optLeaseTime]); got != 0xffffffff {
		t.Fatalf("an infinite lease is sent as 0xffffffff (RFC 2132), got %d", got)
	}
	if _, t1 := ack.Options[optRenewalTime]; t1 {
		t.Fatal("no T1 for an infinite lease")
	}
	if _, t2 := ack.Options[optRebindTime]; t2 {
		t.Fatal("no T2 for an infinite lease")
	}
	l := leaseOf(t, res)
	if l.Expiry != NeverExpires || !l.Held(clk.now().AddDate(100, 0, 0).UnixMilli()) {
		t.Fatalf("an infinite lease never expires: expiry %d", l.Expiry)
	}
	ack, _ = dora(t, e, macB, map[uint8][]byte{optLeaseTime: be32Bytes(3600)})
	if got := binary.BigEndian.Uint32(ack.Options[optLeaseTime]); got != 3600 {
		t.Fatalf("a client asking for a shorter lease gets it: %d", got)
	}
}

func TestEngine_InfiniteReservation(t *testing.T) {
	e, _ := newTestEngine(t, func(c *Config) { c.Scopes[0].Reservations[0].LeaseTime = InfiniteLease })
	ack, _ := dora(t, e, macRes, nil)
	if got := binary.BigEndian.Uint32(ack.Options[optLeaseTime]); got != 0xffffffff || ack.YIAddr != [4]byte{10, 0, 10, 50} {
		t.Fatalf("the reservation gets its infinite lease: %d for %v", got, ack.YIAddr)
	}
	ack, _ = dora(t, e, macA, nil)
	if got := binary.BigEndian.Uint32(ack.Options[optLeaseTime]); got != uint32(DefaultLeaseTime/time.Second) {
		t.Fatalf("other clients keep the scope's lease: %d", got)
	}
}

func labScope(t *testing.T) Scope {
	t.Helper()
	s := testConfig(t).Scopes[0]
	s.Name, s.Subnet, s.ServerID = "lab", netip.MustParsePrefix("10.0.20.0/24"), netip.MustParseAddr("10.0.20.1")
	s.RangeStart, s.RangeEnd = netip.MustParseAddr("10.0.20.100"), netip.MustParseAddr("10.0.20.110")
	s.Routers, s.DNSServers, s.Reservations, s.Options, s.Exclude, s.ProbeExempt = nil, nil, nil, nil, nil, nil
	return s
}

func offerTo(t *testing.T, e *Engine, mac [6]byte, scope string) [4]byte {
	t.Helper()
	p := decodeReply(t, e.Handle(req(Discover, mac, nil), Inbound{Scope: scope}))
	return p.YIAddr
}

func TestEngine_ReconfigureKeepsUnchangedScopes(t *testing.T) {
	e, clk := newTestEngine(t, nil)
	ack, _ := dora(t, e, macA, nil)
	held := offerTo(t, e, macB, "office")
	stored := []Lease{{Scope: "lab", IP: [4]byte{10, 0, 20, 105}, ClientKey: "\x01\xaa\xbb\xcc\x00\x00\x99", State: StateActive,
		Start: clk.now().UnixMilli(), Expiry: clk.now().Add(time.Hour).UnixMilli()}}
	cfg := testConfig(t)
	cfg.Scopes = append(cfg.Scopes, labScope(t))
	if err := e.Reconfigure(cfg, stored); err != nil {
		t.Fatal(err)
	}
	if got := offerTo(t, e, macA, "office"); got != ack.YIAddr {
		t.Fatalf("an unchanged scope keeps its leases: %v, want %v", got, ack.YIAddr)
	}
	if got := offerTo(t, e, macB, "office"); got != held {
		t.Fatalf("an unchanged scope keeps its offers: %v, want %v", got, held)
	}
	if got := offerTo(t, e, [6]byte{0xaa, 0xbb, 0xcc, 0, 0, 0x99}, "lab"); got != [4]byte{10, 0, 20, 105} {
		t.Fatalf("an added scope takes its stored leases: %v", got)
	}

	changed := testConfig(t)
	changed.Scopes = append(changed.Scopes, labScope(t))
	changed.Scopes[0].LeaseTime = Duration(2 * time.Hour)
	if err := e.Reconfigure(changed, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(e.byName["office"].offers); n != 0 {
		t.Fatalf("a changed scope drops its offers: %d left", n)
	}
	if got := offerTo(t, e, macA, "office"); got != ack.YIAddr {
		t.Fatalf("a changed scope keeps its leases: %v", got)
	}

	bad := testConfig(t)
	bad.Scopes[0].RangeEnd = netip.MustParseAddr("10.9.9.9")
	if err := e.Reconfigure(bad, nil); err == nil {
		t.Fatal("an invalid configuration is refused")
	}
	if got := offerTo(t, e, macA, "office"); got != ack.YIAddr {
		t.Fatal("a refused configuration changes nothing")
	}

	only := &Config{Scopes: []Scope{labScope(t)}}
	if err := e.Reconfigure(only, nil); err != nil {
		t.Fatal(err)
	}
	if r := e.Handle(req(Discover, macA, nil), office); r.Reply != nil {
		t.Fatal("a removed scope is not answered")
	}
}

func TestObserverEngineLogsNoWarnings(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	for _, observer := range []bool{false, true} {
		out.Reset()
		e, _ := newTestEngine(t, func(c *Config) { c.Scopes[0].RangeEnd = c.Scopes[0].RangeStart })
		e.Observer = observer
		dora(t, e, macA, nil)
		if r := e.Handle(req(Discover, macB, nil), office); r.Reply != nil {
			t.Fatal("the pool of one address must be exhausted")
		}
		if got := strings.Contains(out.String(), "[DHCPD:NO_OFFER]"); got == observer {
			t.Errorf("observer=%v: NO_OFFER logged=%v", observer, got)
		}
	}
}

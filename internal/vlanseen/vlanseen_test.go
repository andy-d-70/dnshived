package vlanseen

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func eth(tag int, et uint16, payload []byte) []byte {
	f := make([]byte, 12)
	copy(f, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0x5e, 0, 0, 1})
	if tag > 0 {
		f = binary.BigEndian.AppendUint16(f, etherVLAN)
		f = binary.BigEndian.AppendUint16(f, uint16(tag))
	}
	f = binary.BigEndian.AppendUint16(f, et)
	return append(f, payload...)
}

func arp(sender string) []byte {
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:], 1)
	binary.BigEndian.PutUint16(p[2:], etherIPv4)
	p[4], p[5] = 6, 4
	binary.BigEndian.PutUint16(p[6:], 1)
	a := netip.MustParseAddr(sender).As4()
	copy(p[14:], a[:])
	return p
}

func dhcpReply(server, offered, mask, router string, kind byte, sport uint16) []byte {
	b := make([]byte, 240)
	b[0] = 2
	copy(b[16:], addrBytes(offered))
	binary.BigEndian.PutUint32(b[236:], dhcpMagic)
	b = append(b, 53, 1, kind)
	if server != "" {
		b = append(b, 54, 4)
		b = append(b, addrBytes(server)...)
	}
	if mask != "" {
		b = append(b, 1, 4)
		b = append(b, addrBytes(mask)...)
	}
	if router != "" {
		b = append(b, 3, 4)
		b = append(b, addrBytes(router)...)
	}
	b = append(b, 255)
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], 68)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(b)))
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	src := server
	if src == "" {
		src = "10.9.9.1"
	}
	copy(ip[12:], addrBytes(src))
	copy(ip[16:], []byte{255, 255, 255, 255})
	return append(append(ip, udp...), b...)
}

func addrBytes(s string) []byte { a := netip.MustParseAddr(s).As4(); return a[:] }

func TestDecodeARPAndDHCP(t *testing.T) {
	ev, ok := Decode(eth(0, etherARP, arp("10.20.30.5")), 30)
	if !ok || ev.VLAN != 30 || ev.Source.String() != "10.20.30.5" {
		t.Fatalf("aux tag: %+v %v", ev, ok)
	}
	ev, ok = Decode(eth(41, etherARP, arp("10.20.41.7")), 0)
	if !ok || ev.VLAN != 41 || ev.Source.String() != "10.20.41.7" {
		t.Fatalf("inline tag: %+v %v", ev, ok)
	}
	if _, ok := Decode(eth(0, etherARP, arp("10.20.30.5")), 0); ok {
		t.Fatal("an untagged frame has no VLAN")
	}
	if ev, ok := Decode(eth(0, etherARP, arp("0.0.0.0")), 50); !ok || ev.Source.IsValid() {
		t.Fatalf("a probe from 0.0.0.0 tells nothing about the network: %+v", ev)
	}
	ev, ok = Decode(eth(0, etherIPv4, dhcpReply("10.20.30.1", "10.20.30.77", "255.255.255.0", "10.20.30.254", 2, 67)), 30)
	if !ok || ev.Offer == nil || ev.Offer.Server.String() != "10.20.30.1" || ev.Offer.Offered.String() != "10.20.30.77" ||
		ev.Offer.Mask.String() != "255.255.255.0" || ev.Offer.Router.String() != "10.20.30.254" {
		t.Fatalf("offer: %+v %v", ev, ok)
	}
	if _, ok := Decode(eth(0, etherIPv4, dhcpReply("10.20.30.1", "10.20.30.77", "", "", 6, 67)), 30); ok {
		t.Fatal("a NAK is not an offer")
	}
	if _, ok := Decode(eth(0, etherIPv4, dhcpReply("10.20.30.1", "10.20.30.77", "", "", 2, 1234)), 30); ok {
		t.Fatal("only replies from port 67 count")
	}
	if ev, ok := Decode(eth(0, etherIPv4, dhcpReply("", "10.9.9.50", "", "", 5, 67)), 9); !ok || ev.Offer.Server.String() != "10.9.9.1" {
		t.Fatalf("a server without an identifier is the source address: %+v", ev)
	}
}

func TestDecodeSurvivesDamage(t *testing.T) {
	good := eth(0, etherIPv4, dhcpReply("10.20.30.1", "10.20.30.77", "255.255.255.0", "10.20.30.254", 2, 67))
	for n := 0; n <= len(good); n++ {
		Decode(good[:n], 30)
	}
	bad := append([]byte(nil), good...)
	for i := 14; i < len(bad); i++ {
		saved := bad[i]
		bad[i] = 0xff
		Decode(bad, 30)
		bad[i] = saved
	}
	for _, vlan := range []int{-1, 0, 4095, 70000} {
		if _, ok := Decode(good, vlan); ok {
			t.Errorf("vlan %d accepted", vlan)
		}
	}
}

func TestAggregatorSubnetsAndLimits(t *testing.T) {
	a := NewAggregator()
	clock := time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return clock }
	a.Observe("trunk1", Event{VLAN: 30, Source: netip.MustParseAddr("10.20.30.5")})
	a.Observe("trunk1", Event{VLAN: 30, Source: netip.MustParseAddr("10.20.30.6")})
	a.Observe("trunk1", Event{VLAN: 30, Source: netip.MustParseAddr("10.20.31.9")})
	a.Observe("trunk1", Event{VLAN: 40, Offer: &Offer{Server: netip.MustParseAddr("10.20.40.1"), Offered: netip.MustParseAddr("10.20.40.77"),
		Mask: netip.MustParseAddr("255.255.255.0")}})
	for i := 0; i < 100; i++ {
		a.Observe("trunk1", Event{VLAN: 50, Offer: &Offer{Server: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}})
	}
	for i := 0; i < 2000; i++ {
		a.Observe("trunk1", Event{VLAN: 60, Source: netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})})
	}
	snap := a.Snapshot()
	if len(snap) != 4 || snap[0].VLAN != 30 || snap[0].Frames != 3 || snap[0].Subnets[0].CIDR != "10.20.30.0/24" || snap[0].Subnets[0].Hosts != 2 || snap[0].Subnets[0].Source != "arp" {
		t.Fatalf("%+v", snap[0])
	}
	if s := snap[1]; s.VLAN != 40 || len(s.Servers) != 1 || s.Subnets[0].CIDR != "10.20.40.0/24" || s.Subnets[0].Source != "dhcp" {
		t.Fatalf("%+v", s)
	}
	if len(snap[2].Servers) != maxServers {
		t.Fatalf("servers not capped: %d", len(snap[2].Servers))
	}
	if n := 0; len(a.vlans[60].sources) > maxSources {
		t.Fatalf("sources not capped %d", n)
	}
	clock = clock.Add(8 * 24 * time.Hour)
	if got := a.Snapshot(); len(got) != 0 {
		t.Fatalf("stale entries kept: %d", len(got))
	}
}

// run interprets the classic BPF subset the filter uses.
func run(prog []bpfInsn, pkt []byte) uint32 {
	var acc, x uint32
	ld := func(off uint32, n int) (uint32, bool) {
		if int(off)+n > len(pkt) {
			return 0, false
		}
		if n == 1 {
			return uint32(pkt[off]), true
		}
		return uint32(binary.BigEndian.Uint16(pkt[off:])), true
	}
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		var ok = true
		switch in.Code {
		case opLdH:
			acc, ok = ld(in.K, 2)
		case opLdB:
			acc, ok = ld(in.K, 1)
		case opLdhX:
			acc, ok = ld(x+in.K, 2)
		case opLdxM:
			var v uint32
			v, ok = ld(in.K, 1)
			x = (v & 0xf) * 4
		case opJeq:
			if acc == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opJset:
			if acc&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opRet:
			return in.K
		default:
			panic("opcode")
		}
		if !ok {
			return 0
		}
	}
	return 0
}

func TestFilterKeepsOnlyARPAndDHCPReplies(t *testing.T) {
	prog := filterProgram()
	arpF, offer := arp("10.20.30.5"), dhcpReply("10.20.30.1", "10.20.30.77", "255.255.255.0", "", 2, 67)
	cases := map[string]struct {
		frame []byte
		want  bool
	}{
		"arp untagged":      {eth(0, etherARP, arpF), true},
		"arp tagged":        {eth(30, etherARP, arpF), true},
		"offer untagged":    {eth(0, etherIPv4, offer), true},
		"offer tagged":      {eth(30, etherIPv4, offer), true},
		"client port 68":    {eth(0, etherIPv4, dhcpReply("10.20.30.1", "10.20.30.77", "", "", 2, 68)), false},
		"tagged client":     {eth(30, etherIPv4, dhcpReply("10.20.30.1", "10.20.30.77", "", "", 2, 68)), false},
		"ipv6":              {eth(0, 0x86dd, make([]byte, 60)), false},
		"tcp":               {eth(0, etherIPv4, append([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2}, make([]byte, 40)...)), false},
		"fragment":          {eth(0, etherIPv4, append([]byte{0x45, 0, 0, 0, 0, 0, 0, 8, 64, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 67}, make([]byte, 40)...)), false},
		"too short":         {[]byte{1, 2, 3}, false},
		"short tagged ipv4": {eth(30, etherIPv4, []byte{0x45}), false},
	}
	for name, c := range cases {
		if got := run(prog, c.frame) != 0; got != c.want {
			t.Errorf("%s: kept=%v want %v", name, got, c.want)
		}
	}
}

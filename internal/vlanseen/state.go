package vlanseen

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	maxServers = 16
	maxSources = 512
	staleAfter = 7 * 24 * time.Hour
)

// Server is a DHCP server seen answering on a VLAN.
type Server struct {
	IP      string `json:"ip"`
	Offered string `json:"offered,omitempty"`
	Mask    string `json:"mask,omitempty"`
	Router  string `json:"router,omitempty"`
	Last    int64  `json:"last"`
}

// Subnet is a network the traffic of a VLAN points to: exact when a DHCP server named its mask, else a /24 guess
// from the addresses seen.
type Subnet struct {
	CIDR   string `json:"cidr"`
	Hosts  int    `json:"hosts"`
	Source string `json:"source"`
}

// Seen is what was observed on one VLAN.
type Seen struct {
	VLAN      int      `json:"vlan"`
	Interface string   `json:"interface"`
	First     int64    `json:"first"`
	Last      int64    `json:"last"`
	Frames    uint64   `json:"frames"`
	Servers   []Server `json:"servers,omitempty"`
	Subnets   []Subnet `json:"subnets,omitempty"`
}

type vlanState struct {
	iface       string
	first, last time.Time
	frames      uint64
	servers     map[netip.Addr]*Server
	sources     map[netip.Addr]uint32
}

// Aggregator collects the events of all frames. It is safe for concurrent use.
type Aggregator struct {
	mu    sync.Mutex
	now   func() time.Time
	vlans map[int]*vlanState
}

func NewAggregator() *Aggregator { return &Aggregator{now: time.Now, vlans: map[int]*vlanState{}} }

// Observe records one event seen on iface.
func (a *Aggregator) Observe(iface string, ev Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	st := a.vlans[ev.VLAN]
	if st == nil {
		st = &vlanState{iface: iface, first: now, servers: map[netip.Addr]*Server{}, sources: map[netip.Addr]uint32{}}
		a.vlans[ev.VLAN] = st
	}
	st.last, st.frames = now, st.frames+1
	if ev.Source.IsValid() {
		if _, known := st.sources[ev.Source]; known || len(st.sources) < maxSources {
			st.sources[ev.Source]++
		}
	}
	if o := ev.Offer; o != nil && o.Server.IsValid() {
		s := st.servers[o.Server]
		if s == nil {
			if len(st.servers) >= maxServers {
				return
			}
			s = &Server{IP: o.Server.String()}
			st.servers[o.Server] = s
		}
		s.Last = now.Unix()
		s.Offered, s.Mask, s.Router = optAddr(o.Offered), optAddr(o.Mask), optAddr(o.Router)
	}
}

func optAddr(a netip.Addr) string {
	if !usable(a) {
		return ""
	}
	return a.String()
}

// Snapshot lists the VLANs seen, lowest id first; those silent for a week are dropped.
func (a *Aggregator) Snapshot() []Seen {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	var out []Seen
	for id, st := range a.vlans {
		if now.Sub(st.last) > staleAfter {
			delete(a.vlans, id)
			continue
		}
		s := Seen{VLAN: id, Interface: st.iface, First: st.first.Unix(), Last: st.last.Unix(), Frames: st.frames}
		for _, srv := range st.servers {
			s.Servers = append(s.Servers, *srv)
		}
		slices.SortFunc(s.Servers, func(x, y Server) int { return compareStr(x.IP, y.IP) })
		s.Subnets = subnetsOf(st)
		out = append(out, s)
	}
	slices.SortFunc(out, func(x, y Seen) int { return x.VLAN - y.VLAN })
	return out
}

func compareStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func subnetsOf(st *vlanState) []Subnet {
	var out []Subnet
	have := map[string]bool{}
	for _, srv := range st.servers {
		off, e1 := netip.ParseAddr(srv.Offered)
		mask, e2 := netip.ParseAddr(srv.Mask)
		if e1 != nil || e2 != nil {
			continue
		}
		bits, ok := maskBits(mask)
		if !ok {
			continue
		}
		p := netip.PrefixFrom(off, bits).Masked().String()
		if !have[p] {
			have[p] = true
			out = append(out, Subnet{CIDR: p, Hosts: countIn(st, netip.PrefixFrom(off, bits).Masked()), Source: "dhcp"})
		}
	}
	if len(out) > 0 {
		return out
	}
	groups := map[netip.Prefix]int{}
	for a := range st.sources {
		groups[netip.PrefixFrom(a, 24).Masked()]++
	}
	for p, n := range groups {
		out = append(out, Subnet{CIDR: p.String(), Hosts: n, Source: "arp"})
	}
	slices.SortFunc(out, func(x, y Subnet) int {
		if x.Hosts != y.Hosts {
			return y.Hosts - x.Hosts
		}
		return compareStr(x.CIDR, y.CIDR)
	})
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

func countIn(st *vlanState, p netip.Prefix) int {
	n := 0
	for a := range st.sources {
		if p.Contains(a) {
			n++
		}
	}
	return n
}

// maskBits is the prefix length of a contiguous netmask.
func maskBits(m netip.Addr) (int, bool) {
	b := m.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for v&0x80000000 != 0 {
		n++
		v <<= 1
	}
	return n, v == 0 && n >= 8 && n <= 30
}

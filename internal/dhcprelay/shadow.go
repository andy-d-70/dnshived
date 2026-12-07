// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/dhcpserver"
)

const (
	maxShadowPending = 4096
	shadowWait       = 10 * time.Second
	shadowSamples    = 16
	shadowWarnEvery  = 10 * time.Minute
)

// shadowServing computes, for scopes the central server still answers, the answer the relay's own server would
// give. It sends nothing and keeps no store; it learns every decision of the central server.
type shadowServing struct {
	mu      sync.Mutex
	eng     *dhcpserver.Engine
	scopes  atomic.Pointer[map[string]bool]
	sig     string
	pending map[shadowKey]*shadowPending
	have    uint64
}

func (sh *shadowServing) covers(scope string) bool {
	m := sh.scopes.Load()
	return m != nil && (*m)[scope]
}

func scopeSet(c *dhcpserver.Config) *map[string]bool {
	m := make(map[string]bool, len(c.Scopes))
	for _, s := range c.Scopes {
		m[s.Name] = true
	}
	return &m
}

type shadowKey struct {
	scope string
	xid   uint32
	mac   [16]byte
}

type shadowPending struct {
	at     time.Time
	ci     *clientInterface
	req    dhcpserver.MessageType
	client string
	hw     []byte
	known  bool
	ours   *dhcpserver.Packet
	why    string
}

// applyShadow starts, replaces or stops shadowing to match cfg.
func (r *Relay) applyShadow(cfg Config) {
	sc := cfg.shadowConfig()
	sig := ""
	if sc != nil {
		b, _ := json.Marshal(sc)
		sig = string(b)
	}
	cur := r.shadow.Load()
	if cur != nil {
		cur.mu.Lock()
		same := cur.sig == sig
		cur.mu.Unlock()
		if same {
			return
		}
	}
	if sc == nil {
		r.shadow.Store(nil)
		return
	}
	if cur != nil && cur.reconfigure(sc, sig) == nil {
		log.Printf("[RELAY] [SHADOW] now comparing %d scope(s); unchanged scopes kept what they learned", len(sc.Scopes))
		return
	}
	eng, err := dhcpserver.NewEngine(sc, nil, time.Now)
	if err != nil {
		log.Printf("[RELAY] [SHADOW] WARNING shadow configuration refused (%v); no comparison with the central server", err)
		r.shadow.Store(nil)
		return
	}
	eng.Observer = true
	sh := &shadowServing{eng: eng, sig: sig, pending: map[shadowKey]*shadowPending{}}
	sh.scopes.Store(scopeSet(sc))
	r.shadow.Store(sh)
	log.Printf("[RELAY] [SHADOW] comparing %d scope(s) with the central server", len(sc.Scopes))
}

// reconfigure applies a new shadow configuration to the running engine. An added scope has learned nothing yet,
// so the shadow asks the cluster for every lease row again (have back to 0; re-sent rows change nothing).
func (sh *shadowServing) reconfigure(sc *dhcpserver.Config, sig string) error {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	old := sh.scopes.Load()
	if err := sh.eng.Reconfigure(sc, nil); err != nil {
		return err
	}
	next := scopeSet(sc)
	for name := range *next {
		if old == nil || !(*old)[name] {
			sh.have = 0
			break
		}
	}
	for k := range sh.pending {
		if !(*next)[k.scope] {
			delete(sh.pending, k)
		}
	}
	sh.scopes.Store(next)
	sh.sig = sig
	return nil
}

// shadowDecode copies a request of a shadowed scope before the relay changes the packet for forwarding; nil
// for other scopes.
func (r *Relay) shadowDecode(ci *clientInterface, packet []byte) *dhcpserver.Packet {
	sh := r.shadow.Load()
	if sh == nil || !sh.covers(ci.scope) {
		return nil
	}
	p, err := dhcpserver.Decode(packet)
	if err != nil {
		return nil
	}
	return p
}

// shadowRequest computes the own server's answer to a request the relay has forwarded to the central server.
func (r *Relay) shadowRequest(ci *clientInterface, p *dhcpserver.Packet, now time.Time) {
	sh := r.shadow.Load()
	if p == nil || sh == nil || !sh.covers(ci.scope) {
		return
	}
	in := dhcpserver.Inbound{Scope: ci.scope}
	mt := p.MessageType()
	sh.mu.Lock()
	known := sh.eng.ClientKnown(p, in)
	res := sh.eng.Handle(p, in)
	if mt != dhcpserver.Discover && mt != dhcpserver.Request && mt != dhcpserver.Inform {
		sh.mu.Unlock()
		return
	}
	pend := &shadowPending{at: now, ci: ci, req: mt, client: p.ClientKey(), hw: slices.Clone(p.HWAddr()), known: known, why: res.Reason}
	if res.Reply != nil {
		pend.ours, _ = dhcpserver.Decode(res.Reply)
	}
	full := len(sh.pending) >= maxShadowPending
	if !full {
		sh.pending[shadowKey{ci.scope, p.XID, p.CHAddr}] = pend
	}
	sh.mu.Unlock()
	ci.shadow.request(full)
}

// shadowCancel withdraws the comparison of a request that never reached the central server.
func (r *Relay) shadowCancel(ci *clientInterface, p *dhcpserver.Packet) {
	sh := r.shadow.Load()
	if p == nil || sh == nil {
		return
	}
	sh.mu.Lock()
	delete(sh.pending, shadowKey{ci.scope, p.XID, p.CHAddr})
	sh.mu.Unlock()
}

// shadowReply compares the central server's reply, as the client receives it, with the own server's answer
// and lets the shadow learn the central server's decision.
func (r *Relay) shadowReply(ci *clientInterface, packet []byte, now time.Time) {
	sh := r.shadow.Load()
	if sh == nil || !sh.covers(ci.scope) {
		return
	}
	d, err := dhcpserver.Decode(packet)
	if err != nil {
		return
	}
	key := shadowKey{ci.scope, d.XID, d.CHAddr}
	sh.mu.Lock()
	pend, ok := sh.pending[key]
	if !ok {
		sh.mu.Unlock()
		return
	}
	delete(sh.pending, key)
	sh.learn(ci.scope, pend, d, now)
	sh.mu.Unlock()
	ci.shadow.record(compareShadow(pend, d), now, ci)
}

// learn makes the shadow follow the central server: its ACK becomes the lease; a lease the shadow granted
// differently is released. Caller holds sh.mu.
func (sh *shadowServing) learn(scope string, pend *shadowPending, d *dhcpserver.Packet, now time.Time) {
	ms := now.UnixMilli()
	central := d != nil && d.MessageType() == dhcpserver.Ack && d.YIAddr != [4]byte{}
	if pend.ours != nil && pend.ours.MessageType() == dhcpserver.Ack && pend.ours.YIAddr != [4]byte{} &&
		(!central || pend.ours.YIAddr != d.YIAddr) {
		sh.eng.ApplyRemote(dhcpserver.Lease{Scope: scope, IP: pend.ours.YIAddr, ClientKey: pend.client, HWAddr: pend.hw,
			Start: ms, Expiry: ms, State: dhcpserver.StateReleased}, 0)
	}
	if d != nil && d.MessageType() == dhcpserver.Offer && d.YIAddr != [4]byte{} {
		sh.eng.LearnOffer(scope, pend.client, d.YIAddr)
		return
	}
	if !central || pend.req != dhcpserver.Request {
		return
	}
	l := dhcpserver.Lease{Scope: scope, IP: d.YIAddr, ClientKey: pend.client, HWAddr: pend.hw, Start: ms, State: dhcpserver.StateActive}
	secs := uint32(0)
	if v := d.Options[51]; len(v) == 4 {
		secs = binary.BigEndian.Uint32(v)
	}
	l.LeaseSecs = secs
	if secs == ^uint32(0) {
		l.Expiry = dhcpserver.NeverExpires
	} else {
		l.Expiry = ms + int64(secs)*1000
	}
	sh.eng.ApplyRemote(l, 0)
}

// sweep ends comparisons the central server never answered.
func (r *Relay) sweepShadow(now time.Time) {
	sh := r.shadow.Load()
	if sh == nil {
		return
	}
	var silent []*shadowPending
	sh.mu.Lock()
	for k, p := range sh.pending {
		if now.Sub(p.at) < shadowWait {
			continue
		}
		delete(sh.pending, k)
		sh.learn(k.scope, p, nil, now)
		silent = append(silent, p)
	}
	sh.mu.Unlock()
	for _, p := range silent {
		p.ci.shadow.record(compareShadow(p, nil), now, p.ci)
	}
}

// shadowOutcome is one comparison: kind "" = both agree; info is an allowed difference.
type shadowOutcome struct {
	kind   string
	info   bool
	codes  []uint8
	detail string
	mac    string
	xid    uint32
}

func typeName(p *dhcpserver.Packet) string {
	if p == nil {
		return "nothing"
	}
	switch p.MessageType() {
	case dhcpserver.Offer:
		return "OFFER"
	case dhcpserver.Ack:
		return "ACK"
	case dhcpserver.Nak:
		return "NAK"
	}
	return fmt.Sprintf("type %d", p.MessageType())
}

func compareShadow(pend *shadowPending, d *dhcpserver.Packet) shadowOutcome {
	o := shadowOutcome{mac: net.HardwareAddr(pend.hw).String()}
	if d != nil {
		o.xid = d.XID
	} else if pend.ours != nil {
		o.xid = pend.ours.XID
	}
	ours := pend.ours
	if (d == nil) != (ours == nil) || (d != nil && d.MessageType() != ours.MessageType()) {
		o.kind, o.detail = "type", fmt.Sprintf("central %s, own %s (%s)", typeName(d), typeName(ours), pend.why)
		return o
	}
	if d == nil {
		return o
	}
	if d.YIAddr != ours.YIAddr {
		o.detail = fmt.Sprintf("central %s %s, own %s", typeName(d), net.IP(d.YIAddr[:]), net.IP(ours.YIAddr[:]))
		if pend.known || pend.req == dhcpserver.Request {
			o.kind = "address"
			return o
		}
		o.kind, o.info = "allocation", true
	}
	if codes := diffOptions(d, ours); len(codes) > 0 {
		o.kind, o.info, o.codes = "options", false, codes
		parts := make([]string, len(codes))
		for i, c := range codes {
			parts[i] = fmt.Sprintf("%d (central %x, own %x)", c, d.Options[c], ours.Options[c])
		}
		o.detail = "options " + strings.Join(parts, ", ")
	}
	return o
}

// diffOptions lists the option codes whose values differ; message type and relay agent information are not
// compared, a domain search list is compared by its names.
func diffOptions(a, b *dhcpserver.Packet) []uint8 {
	codes := map[uint8]bool{}
	for c := range a.Options {
		codes[c] = true
	}
	for c := range b.Options {
		codes[c] = true
	}
	var out []uint8
	for _, c := range slices.Sorted(maps.Keys(codes)) {
		if c == 53 || c == 82 {
			continue
		}
		av, aok := a.Options[c]
		bv, bok := b.Options[c]
		if aok != bok {
			out = append(out, c)
			continue
		}
		if c == 119 {
			an, aerr := searchNames(av)
			bn, berr := searchNames(bv)
			if aerr == nil && berr == nil && slices.Equal(an, bn) {
				continue
			}
		}
		if !bytes.Equal(av, bv) {
			out = append(out, c)
		}
	}
	return out
}

// searchNames decodes an RFC 1035 name list with compression pointers (RFC 3397), lower case.
func searchNames(b []byte) ([]string, error) {
	var names []string
	for i := 0; i < len(b); {
		var labels []string
		j, jumps, end := i, 0, -1
		for {
			if j >= len(b) {
				return nil, fmt.Errorf("truncated")
			}
			n := int(b[j])
			switch {
			case n == 0:
				if end < 0 {
					end = j + 1
				}
			case n&0xc0 == 0xc0:
				if j+1 >= len(b) || jumps > 32 {
					return nil, fmt.Errorf("bad pointer")
				}
				if end < 0 {
					end = j + 2
				}
				j = int(binary.BigEndian.Uint16(b[j:j+2]) & 0x3fff)
				jumps++
				continue
			default:
				if j+1+n > len(b) {
					return nil, fmt.Errorf("truncated label")
				}
				labels = append(labels, strings.ToLower(string(b[j+1:j+1+n])))
				j += 1 + n
				continue
			}
			break
		}
		names = append(names, strings.Join(labels, "."))
		i = end
	}
	return names, nil
}

// shadowStats counts one VLAN's comparisons.
type shadowStats struct {
	mu       sync.Mutex
	requests uint64
	overflow uint64
	compared uint64
	matched  uint64
	kinds    map[string]uint64
	optCodes map[uint8]uint64
	samples  []ShadowSample
	lastWarn time.Time
	streak   uint64
	lastDiff time.Time
}

// ShadowSample is one recent difference.
type ShadowSample struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	MAC    string    `json:"mac"`
	XID    uint32    `json:"xid"`
	Detail string    `json:"detail"`
}

// ShadowSnapshot is a VLAN's comparison state for the relay status. Allocation differences (another free
// address for a new client) are counted apart and do not count as differences.
type ShadowSnapshot struct {
	Requests    uint64            `json:"requests"`
	Compared    uint64            `json:"compared"`
	Matched     uint64            `json:"matched"`
	Differences map[string]uint64 `json:"differences,omitempty"`
	Options     map[string]uint64 `json:"options,omitempty"`
	Overflow    uint64            `json:"overflow,omitempty"`
	Samples     []ShadowSample    `json:"samples,omitempty"`
	// Streak counts the agreeing comparisons since the last difference.
	Streak         uint64     `json:"streak"`
	LastDifference *time.Time `json:"last_difference,omitempty"`
}

func (s *shadowStats) request(overflow bool) {
	s.mu.Lock()
	s.requests++
	if overflow {
		s.overflow++
	}
	s.mu.Unlock()
}

func (s *shadowStats) record(o shadowOutcome, now time.Time, ci *clientInterface) {
	s.mu.Lock()
	s.compared++
	if o.kind == "" || o.info {
		s.matched++
		s.streak++
	} else {
		s.streak, s.lastDiff = 0, now
	}
	if o.kind != "" {
		if s.kinds == nil {
			s.kinds = map[string]uint64{}
		}
		s.kinds[o.kind]++
	}
	for _, c := range o.codes {
		if s.optCodes == nil {
			s.optCodes = map[uint8]uint64{}
		}
		s.optCodes[c]++
	}
	warn := false
	if o.kind != "" && !o.info {
		s.samples = append(s.samples, ShadowSample{At: now, Kind: o.kind, MAC: o.mac, XID: o.xid, Detail: o.detail})
		if len(s.samples) > shadowSamples {
			s.samples = s.samples[len(s.samples)-shadowSamples:]
		}
		if now.Sub(s.lastWarn) >= shadowWarnEvery {
			s.lastWarn, warn = now, true
		}
	}
	s.mu.Unlock()
	if warn {
		log.Printf("[RELAY] [SHADOW] WARNING scope %s on %s: the own DHCP server would answer differently from the central server (%s: %s, client %s); details in the relay status",
			ci.scope, ci.name, o.kind, o.detail, o.mac)
	}
}

func (s *shadowStats) snapshot() *ShadowSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requests == 0 && s.compared == 0 {
		return nil
	}
	snap := &ShadowSnapshot{Requests: s.requests, Compared: s.compared, Matched: s.matched, Overflow: s.overflow,
		Samples: slices.Clone(s.samples), Streak: s.streak}
	if !s.lastDiff.IsZero() {
		t := s.lastDiff
		snap.LastDifference = &t
	}
	if len(s.kinds) > 0 {
		snap.Differences = maps.Clone(s.kinds)
	}
	if len(s.optCodes) > 0 {
		snap.Options = map[string]uint64{}
		codes := slices.Collect(maps.Keys(s.optCodes))
		sort.Slice(codes, func(i, j int) bool { return codes[i] < codes[j] })
		for _, c := range codes {
			snap.Options[fmt.Sprint(c)] = s.optCodes[c]
		}
	}
	return snap
}

// syncShadow applies cluster lease rows to the shadow. Rows are taken; the shadow's revision advances only
// when the rows start where it stands (no gap).
func (sh *shadowServing) syncShadow(in dhcpserver.ExchangeIn) uint64 {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	for _, row := range in.Rows {
		l, err := dhcpserver.DecodeLease(row.Body)
		if err != nil || dhcpserver.LeaseRowID(l.Scope, l.IP) != row.ID {
			continue
		}
		sh.eng.ApplyRemote(l, row.Rev)
	}
	if in.After <= sh.have && in.Head > sh.have {
		sh.have = in.Head
	}
	return sh.have
}

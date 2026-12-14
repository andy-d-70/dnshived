// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/fnv"
	"net"
	"reflect"
	"slices"
	"strings"
	"time"

	"dnshived/internal/dnsstore"
	"dnshived/internal/loglevel"
)

const (
	DefaultOfferHold   = 30 * time.Second
	DefaultDeclineHold = 10 * time.Minute
	DefaultProbeFresh  = time.Minute
	DefaultProbeHold   = 10 * time.Minute
	probePending       = 5 * time.Second
	probeWarnEvery     = 10 * time.Minute
	clientPort         = 68
	serverPort         = 67
)

var zeroIP [4]byte

// Inbound says where a packet arrived: Scope names the scope of a listener bound to one interface;
// it is empty on a listener for relayed packets, where giaddr selects the scope.
type Inbound struct {
	Scope string
}

// Dest is where a reply goes.
type Dest struct {
	IP        [4]byte
	Port      int
	Broadcast bool
}

// Result is the outcome of one request: the encoded reply (nil = stay silent), its destination, the
// lease writes that must be durable before the reply is sent, and a short reason for logs and tests.
type Result struct {
	Reply  []byte
	Dest   Dest
	Ops    []dnsstore.Op
	Probe  *ProbeRequest
	Reason string
	// Type is the reply's message type, 0 without one. Exhausted: no address was free.
	Type      MessageType
	Exhausted bool
}

type offer struct {
	key   string
	until int64
}

type scope struct {
	counters           scopeCounters
	noOfferLogged      time.Time
	capLogged          time.Time
	fullUntil          int64 // the pool had no free address: do not search it again before this
	cfg                Scope
	network, bcast     uint32
	start, end         uint32
	mask               [4]byte
	bcastBytes         [4]byte
	serverID           [4]byte
	excluded           map[uint32]bool
	resByIP            map[uint32]*Reservation
	resByKey           map[string]*Reservation
	leases             map[uint32]*Lease
	byClient           map[string]uint32
	byHW               map[string][]uint32 // addresses last seen at a hardware address
	declines           map[string]declineCount
	offers             map[uint32]offer
	offerByKey         map[string]uint32
	routers, dns       []byte
	extra              map[uint8][]byte
	cond               []condOption // least specific first
	leaseT, minT, maxT time.Duration
	probe              string
	exempt             map[string]bool
	verified, busy     map[uint32]int64
	probing            map[uint32]offer
	probeWarned        int64
	probeFailed        int // failed address checks since the last warning
}

// Engine decides every reply and keeps the lease table in memory. It is not safe for concurrent use:
// one goroutine (the server loop) owns it.
type Engine struct {
	scopes []*scope
	byName map[string]*scope
	now    func() time.Time
	// Observer marks an engine that serves nobody, so its warnings would report outages that are not there.
	Observer    bool
	OfferHold   time.Duration
	DeclineHold time.Duration
	ProbeFresh  time.Duration
	ProbeHold   time.Duration
	replRev     map[dnsstore.ID]uint64
}

// NewEngine builds the engine from a configuration and the leases loaded from the store. Leases of
// scopes that are no longer configured stay in the store untouched and are not used.
func NewEngine(cfg *Config, leases []Lease, now func() time.Time) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	e := &Engine{byName: map[string]*scope{}, now: now, replRev: map[dnsstore.ID]uint64{}, OfferHold: DefaultOfferHold, DeclineHold: DefaultDeclineHold,
		ProbeFresh: DefaultProbeFresh, ProbeHold: DefaultProbeHold}
	for _, c := range cfg.Scopes {
		sc, err := newScope(c)
		if err != nil {
			return nil, err
		}
		e.scopes = append(e.scopes, sc)
		e.byName[c.Name] = sc
	}
	for i := range leases {
		l := leases[i]
		if sc := e.byName[l.Scope]; sc != nil {
			sc.addLease(&l)
		}
	}
	return e, nil
}

func (sc *scope) addLease(l *Lease) {
	ip := be32(l.IP)
	sc.leases[ip] = l
	sc.indexDevice(ip, l)
	if cur, ok := sc.byClient[l.ClientKey]; !ok || sc.leases[cur].Expiry < l.Expiry {
		if l.State != StateDeclined {
			sc.byClient[l.ClientKey] = ip
		}
	}
}

// Reconfigure takes a new configuration without touching unchanged scopes: their leases, offers and probe
// state stay. A changed scope keeps its leases inside its subnet and drops its offers; an added scope takes its
// leases from stored (the store's lease table); a removed scope is dropped (its leases stay in the store).
func (e *Engine) Reconfigure(cfg *Config, stored []Lease) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	scopes := make([]*scope, 0, len(cfg.Scopes))
	byName := make(map[string]*scope, len(cfg.Scopes))
	var added map[string]*scope
	for _, c := range cfg.Scopes {
		old := e.byName[c.Name]
		if old != nil && reflect.DeepEqual(old.cfg, c) {
			scopes = append(scopes, old)
			byName[c.Name] = old
			continue
		}
		sc, err := newScope(c)
		if err != nil {
			return err
		}
		if old != nil {
			sc.counters = old.counters
			for ip, l := range old.leases {
				if ip > sc.network && ip < sc.bcast {
					sc.addLease(l)
				}
			}
			for ip, until := range old.verified {
				sc.verified[ip] = until
			}
			for ip, until := range old.busy {
				sc.busy[ip] = until
			}
		} else {
			if added == nil {
				added = map[string]*scope{}
			}
			added[c.Name] = sc
		}
		scopes = append(scopes, sc)
		byName[c.Name] = sc
	}
	for i := range stored {
		if sc := added[stored[i].Scope]; sc != nil {
			l := stored[i]
			sc.addLease(&l)
		}
	}
	e.scopes, e.byName = scopes, byName
	return nil
}

func newScope(c Scope) (*scope, error) {
	network, bcast := subnetBounds(c.Subnet)
	sc := &scope{
		cfg: c, network: network, bcast: bcast, start: u32(c.RangeStart), end: u32(c.RangeEnd),
		mask: fromU32(^uint32(0) << (32 - c.Subnet.Bits())), bcastBytes: fromU32(bcast), serverID: c.ServerID.As4(),
		excluded: map[uint32]bool{network: true, bcast: true, u32(c.ServerID): true},
		resByIP:  map[uint32]*Reservation{}, resByKey: map[string]*Reservation{},
		leases: map[uint32]*Lease{}, byClient: map[string]uint32{}, byHW: map[string][]uint32{}, declines: map[string]declineCount{},
		offers: map[uint32]offer{}, offerByKey: map[string]uint32{}, extra: map[uint8][]byte{},
		leaseT: time.Duration(c.LeaseTime), minT: time.Duration(c.MinLease), maxT: time.Duration(c.MaxLease),
		probe: c.Probe, exempt: map[string]bool{}, verified: map[uint32]int64{}, busy: map[uint32]int64{},
		probing: map[uint32]offer{},
	}
	if sc.probe == ProbeAuto {
		sc.probe = ProbeICMP
		if c.Interface != "" {
			sc.probe = ProbeBoth
		}
	}
	for _, k := range c.ProbeExempt {
		if mk, ok := clientMatchKey(k); ok {
			sc.exempt[mk] = true
		}
	}
	for _, a := range c.Routers {
		sc.excluded[u32(a)] = true
		b := a.As4()
		sc.routers = append(sc.routers, b[:]...)
	}
	for _, a := range c.DNSServers {
		b := a.As4()
		sc.dns = append(sc.dns, b[:]...)
	}
	for _, a := range c.Exclude {
		sc.excluded[u32(a)] = true
	}
	for i := range c.Reservations {
		r := &sc.cfg.Reservations[i]
		sc.resByIP[u32(r.IP)] = r
		if r.MAC != "" {
			sc.resByKey["m"+r.MAC] = r
		}
		if r.ClientID != "" {
			sc.resByKey["c"+r.ClientID] = r
		}
	}
	for _, o := range c.Options {
		v, err := hex.DecodeString(o.Hex)
		if err != nil {
			return nil, err
		}
		if o.conditional() {
			sc.cond = append(sc.cond, condOption{o, v})
		} else {
			sc.extra[o.Code] = v
		}
	}
	slices.SortStableFunc(sc.cond, func(a, b condOption) int { return a.conditions() - b.conditions() })
	return sc, nil
}

// Handle decides the reply to one decoded request.
func (e *Engine) Handle(p *Packet, in Inbound) Result {
	if p.Op != opBootRequest {
		return Result{Reason: "not a request"}
	}
	sc := e.scopeFor(p, in)
	if sc == nil {
		return Result{Reason: "no scope for this network"}
	}
	res := e.decide(sc, p)
	sc.counters.count(p.MessageType(), res)
	return res
}

func (e *Engine) decide(sc *scope, p *Packet) Result {
	now := e.now()
	switch p.MessageType() {
	case Discover:
		return e.discover(sc, p, now)
	case Request:
		return e.request(sc, p, now)
	case Decline:
		return e.decline(sc, p, now)
	case Release:
		return e.release(sc, p, now)
	case Inform:
		return e.inform(sc, p)
	default:
		return Result{Reason: "unsupported message type"}
	}
}

func (e *Engine) scopeFor(p *Packet, in Inbound) *scope {
	if p.GIAddr != zeroIP {
		gi := be32(p.GIAddr)
		for _, sc := range e.scopes {
			if gi&be32(sc.mask) == sc.network {
				return sc
			}
		}
		return nil
	}
	return e.byName[in.Scope]
}

const noOfferLogEvery = 30 * time.Second

func (e *Engine) warnf(format string, args ...any) {
	if !e.Observer {
		loglevel.Warnf(format, args...)
	}
}

func (e *Engine) discover(sc *scope, p *Packet, now time.Time) Result {
	key := p.ClientKey()
	if sc.overCap(p, key, now.UnixMilli()) {
		return e.refuseDevice(sc, p)
	}
	ip, why := e.pick(sc, p, key, now)
	if ip == 0 {
		if now.Sub(sc.noOfferLogged) >= noOfferLogEvery {
			sc.noOfferLogged = now
			e.warnf("[DHCPD:NO_OFFER] scope %s client %s: %s", sc.cfg.Name, hwString(p), why)
		}
		return Result{Reason: why, Exhausted: true}
	}
	if req := sc.probeFor(p, key, ip, now.UnixMilli()); req != nil {
		sc.probing[ip] = offer{key: key, until: now.Add(probePending).UnixMilli()}
		return Result{Probe: req, Reason: "probing " + netipString(ip)}
	}
	if prev, ok := sc.offerByKey[key]; ok && prev != ip {
		delete(sc.offers, prev)
	}
	sc.offers[ip] = offer{key: key, until: now.Add(e.holdFor(sc)).UnixMilli()}
	sc.offerByKey[key] = ip
	return e.build(sc, p, Offer, ip, sc.leaseSecs(p), "offer")
}

// crowdedOfferHold is how long an offer is kept while half the pool is held by offers nobody has taken: a flood of
// made-up clients then blocks addresses only briefly, while a real client asks within a second or two.
const crowdedOfferHold = 5 * time.Second

func (e *Engine) holdFor(sc *scope) time.Duration {
	if len(sc.offers) > max(16, int(sc.end-sc.start+1)/2) {
		return min(e.OfferHold, crowdedOfferHold)
	}
	return e.OfferHold
}

func (e *Engine) pick(sc *scope, p *Packet, key string, now time.Time) (uint32, string) {
	ms := now.UnixMilli()
	if r := sc.reservationFor(p); r != nil {
		ip := u32(r.IP)
		if !sc.free(ip, key, ms) {
			return 0, "reserved address is held by another client"
		}
		return ip, ""
	}
	if ip, ok := sc.byClient[key]; ok && sc.mayKeep(ip, key, ms) && sc.dynamicFree(ip, key, ms) {
		return ip, ""
	}
	if ip, ok := sc.offerByKey[key]; ok && sc.mayKeep(ip, key, ms) && sc.dynamicFree(ip, key, ms) {
		return ip, ""
	}
	if req, ok := p.addrOption(optRequestedIP); ok && sc.mayKeep(u32(req), key, ms) && sc.dynamicFree(u32(req), key, ms) {
		return u32(req), ""
	}
	size := sc.end - sc.start + 1
	h := fnv.New32a()
	h.Write([]byte(key))
	first := h.Sum32() % size
	if ms >= sc.fullUntil {
		for i := uint32(0); i < size; i++ {
			ip := sc.start + (first+i)%size
			if sc.mine(ip) && sc.dynamicFree(ip, key, ms) {
				return ip, ""
			}
		}
		sc.fullUntil = ms + fullPoolRecheck.Milliseconds()
	}
	if sc.cfg.Parts > 1 {
		return 0, "no free address in this core's part of the pool (leases are not shared right now)"
	}
	return 0, "address pool exhausted"
}

func (e *Engine) request(sc *scope, p *Packet, now time.Time) Result {
	key := p.ClientKey()
	sid, hasSID := p.addrOption(optServerID)
	req, hasReq := p.addrOption(optRequestedIP)
	switch {
	case hasSID:
		if sid.As4() != sc.serverID {
			if ip, ok := sc.offerByKey[key]; ok {
				delete(sc.offers, ip)
				delete(sc.offerByKey, key)
			}
			return Result{Reason: "client selected another server"}
		}
		if !hasReq || p.CIAddr != zeroIP {
			return Result{Reason: "malformed request in selecting state"}
		}
		return e.selecting(sc, p, key, u32(req), now)
	case hasReq && p.CIAddr == zeroIP:
		return e.confirm(sc, p, key, u32(req), now)
	case p.CIAddr != zeroIP:
		return e.confirm(sc, p, key, be32(p.CIAddr), now)
	default:
		return Result{Reason: "malformed request"}
	}
}

func (e *Engine) selecting(sc *scope, p *Packet, key string, ip uint32, now time.Time) Result {
	ms := now.UnixMilli()
	if r := sc.reservationFor(p); r != nil {
		if u32(r.IP) != ip || !sc.free(ip, key, ms) {
			return e.nak(sc, p, "client has a reservation for another address")
		}
		return e.ack(sc, p, key, ip, now)
	}
	o, offered := sc.offers[ip]
	owns := sc.leases[ip] != nil && sc.leases[ip].ClientKey == key
	if !(offered && o.key == key) && !(owns && sc.mayKeep(ip, key, ms)) {
		return e.nak(sc, p, "address was not offered to this client")
	}
	if !sc.dynamicFree(ip, key, ms) {
		return e.nak(sc, p, "address is no longer available")
	}
	return e.ack(sc, p, key, ip, now)
}

// confirm answers INIT-REBOOT, RENEWING and REBINDING (RFC 2131 4.3.2).
func (e *Engine) confirm(sc *scope, p *Packet, key string, ip uint32, now time.Time) Result {
	ms := now.UnixMilli()
	if ip&be32(sc.mask) != sc.network {
		return e.nak(sc, p, "address is not on this network")
	}
	if r := sc.reservationFor(p); r != nil && u32(r.IP) != ip {
		return e.nak(sc, p, "client has a reservation for another address")
	}
	if r := sc.resByIP[ip]; r != nil && !reservationMatches(r, p) {
		return e.nak(sc, p, "address is reserved for another client")
	}
	l := sc.leases[ip]
	if l != nil && l.ClientKey != key && held(l, ms) {
		return e.nak(sc, p, "address is in use by another client")
	}
	if l != nil && l.State == StateDeclined && l.Expiry > ms {
		return e.nak(sc, p, "address was declined")
	}
	if sc.resByIP[ip] == nil && ip >= sc.start && ip <= sc.end && !sc.mayKeep(ip, key, ms) {
		return Result{Reason: "address belongs to another core's part of the pool: silent"}
	}
	known := l != nil && l.ClientKey == key
	if !known {
		if !sc.cfg.Authoritative {
			return Result{Reason: "unknown lease and not authoritative: silent"}
		}
		reserved := sc.resByIP[ip] != nil
		if !reserved && !sc.dynamicFree(ip, key, ms) {
			return e.nak(sc, p, "address is not available")
		}
	}
	return e.ack(sc, p, key, ip, now)
}

func (e *Engine) refuseDevice(sc *scope, p *Packet) Result {
	const why = "this device holds as many addresses as one device may"
	if now := e.now(); now.Sub(sc.capLogged) >= noOfferLogEvery {
		sc.capLogged = now
		e.warnf("[DHCPD:DEVICE_LIMIT] scope %s client %s: %s (%d)", sc.cfg.Name, hwString(p), why, maxPerDevice)
	}
	return Result{Reason: why}
}

func (e *Engine) ack(sc *scope, p *Packet, key string, ip uint32, now time.Time) Result {
	ms := now.UnixMilli()
	if sc.overCap(p, key, ms) {
		return e.refuseDevice(sc, p)
	}
	secs := sc.leaseSecs(p)
	var ops []dnsstore.Op
	old := sc.leases[ip]
	start := ms
	if old != nil && old.ClientKey != key {
		hist := *old
		hist.Ended, hist.EndReason = ms, EndReused
		ops = append(ops, putHistory(&hist))
	} else if old != nil && old.State == StateActive {
		start = old.Start
	}
	if prevIP, ok := sc.byClient[key]; ok && prevIP != ip {
		if prev := sc.leases[prevIP]; prev != nil && prev.ClientKey == key && prev.State == StateActive {
			rel := *prev
			rel.State, rel.Expiry = StateReleased, ms
			sc.leases[prevIP] = &rel
			ops = append(ops, putLease(&rel))
		}
	}
	nl := &Lease{
		Scope: sc.cfg.Name, IP: fromU32(ip), ClientKey: key, HWAddr: append([]byte(nil), p.HWAddr()...),
		Hostname: cleanHostname(p.Options[optHostname]), Start: start,
		Expiry: expiryOf(ms, secs), State: StateActive, LeaseSecs: secs,
	}
	sc.leases[ip] = nl
	sc.indexDevice(ip, nl)
	sc.byClient[key] = ip
	delete(sc.offers, ip)
	delete(sc.offerByKey, key)
	ops = append(ops, putLease(nl))
	r := e.build(sc, p, Ack, ip, secs, "ack")
	r.Ops = ops
	return r
}

func (e *Engine) decline(sc *scope, p *Packet, now time.Time) Result {
	if sid, ok := p.addrOption(optServerID); ok && sid.As4() != sc.serverID {
		return Result{Reason: "decline for another server"}
	}
	req, ok := p.addrOption(optRequestedIP)
	if !ok {
		return Result{Reason: "decline without an address"}
	}
	key, ip := p.ClientKey(), u32(req)
	l := sc.leases[ip]
	if l == nil || l.ClientKey != key {
		return Result{Reason: "decline for an address this client does not hold"}
	}
	nl := *l
	n, hold := sc.countDecline(string(p.HWAddr()), now.UnixMilli(), e.DeclineHold), e.DeclineHold
	if n > declinesPerHold {
		hold = min(hold, excessDeclineHold)
	}
	nl.State, nl.Expiry = StateDeclined, now.Add(hold).UnixMilli()
	sc.leases[ip] = &nl
	delete(sc.byClient, key)
	if n <= declinesPerHold+1 {
		e.warnf("[DHCPD:DECLINE] scope %s: client %s reports %s in use by another device; held back for %s",
			sc.cfg.Name, hwString(p), req, hold)
	}
	return Result{Ops: []dnsstore.Op{putLease(&nl)}, Reason: "declined"}
}

func (e *Engine) release(sc *scope, p *Packet, now time.Time) Result {
	if sid, ok := p.addrOption(optServerID); ok && sid.As4() != sc.serverID {
		return Result{Reason: "release for another server"}
	}
	ip := be32(p.CIAddr)
	l := sc.leases[ip]
	if l == nil || l.ClientKey != p.ClientKey() || l.State != StateActive {
		return Result{Reason: "release for an address this client does not hold"}
	}
	nl := *l
	nl.State, nl.Expiry = StateReleased, now.UnixMilli()
	sc.leases[ip] = &nl
	sc.fullUntil = 0
	return Result{Ops: []dnsstore.Op{putLease(&nl)}, Reason: "released"}
}

func (e *Engine) inform(sc *scope, p *Packet) Result {
	if p.CIAddr == zeroIP {
		return Result{Reason: "inform without ciaddr"}
	}
	return e.build(sc, p, Ack, 0, 0, "inform")
}

func (e *Engine) nak(sc *scope, p *Packet, why string) Result {
	r := &Packet{Op: opBootReply, HType: p.HType, HLen: p.HLen, XID: p.XID, Flags: p.Flags, GIAddr: p.GIAddr,
		CHAddr: p.CHAddr, Options: map[uint8][]byte{}}
	if p.GIAddr != zeroIP {
		r.Flags |= flagBroadcast
	}
	r.setOption(optMessageType, []byte{byte(Nak)})
	r.setOption(optServerID, sc.serverID[:])
	r.setOption(optMessage, []byte(why))
	echoRequired(p, r)
	b, err := Encode(r, p.maxReply())
	if err != nil {
		delete(r.Options, optMessage)
		delete(r.Options, optRelayAgent)
		if b, err = Encode(r, p.maxReply()); err != nil {
			return Result{Reason: "nak does not fit: " + why}
		}
	}
	return Result{Reply: b, Dest: destFor(p, Nak), Reason: "nak: " + why, Type: Nak}
}

// build assembles an OFFER or ACK. Options the client did not list in option 55 are left out, except
// the ones RFC 2131 requires; optional options are dropped from the end when the reply is too large.
func (e *Engine) build(sc *scope, p *Packet, mt MessageType, yiaddr, secs uint32, why string) Result {
	r := &Packet{Op: opBootReply, HType: p.HType, HLen: p.HLen, XID: p.XID, Flags: p.Flags, GIAddr: p.GIAddr,
		CHAddr: p.CHAddr, Options: map[uint8][]byte{}}
	if mt == Ack {
		r.CIAddr = p.CIAddr
	}
	if yiaddr != 0 {
		r.YIAddr = fromU32(yiaddr)
	}
	r.setOption(optMessageType, []byte{byte(mt)})
	r.setOption(optServerID, sc.serverID[:])
	if secs > 0 {
		r.setOption(optLeaseTime, be32Bytes(secs))
	}
	if secs > 0 && secs != infiniteSecs {
		r.setOption(optRenewalTime, be32Bytes(secs/2))
		r.setOption(optRebindTime, be32Bytes(uint32(uint64(secs)*7/8)))
	}
	echoRequired(p, r)
	r.setOption(optSubnetMask, sc.mask[:])
	r.setOption(optBroadcast, sc.bcastBytes[:])
	optional := map[uint8][]byte{}
	if len(sc.routers) > 0 {
		optional[optRouter] = sc.routers
	}
	if len(sc.dns) > 0 {
		optional[optDNS] = sc.dns
	}
	if sc.cfg.Domain != "" {
		optional[optDomainName] = []byte(sc.cfg.Domain)
	}
	for c, v := range sc.extra {
		optional[c] = v
	}
	sc.applyConditional(p, optional)
	// dnsmasq lets the configuration override these two, which every reply carries.
	for _, c := range []uint8{optSubnetMask, optBroadcast} {
		if v, ok := optional[c]; ok {
			r.setOption(c, v)
			delete(optional, c)
		}
	}
	order := optionalOrder(p.Options[optParamList], optional)
	for _, c := range order {
		r.setOption(c, optional[c])
	}
	r.order = order
	limit := p.maxReply()
	for {
		b, err := Encode(r, limit)
		if err == nil {
			return Result{Reply: b, Dest: destFor(p, mt), Reason: why, Type: mt}
		}
		// Option 82 that does not fit is left out rather than the reply (RFC 3046 2.2).
		if errors.Is(err, ErrReplySize) && len(order) == 0 && r.Options[optRelayAgent] != nil {
			delete(r.Options, optRelayAgent)
			continue
		}
		if !errors.Is(err, ErrReplySize) || len(order) == 0 {
			return Result{Reason: "reply does not fit the client's size limit"}
		}
		delete(r.Options, order[len(order)-1])
		order = order[:len(order)-1]
	}
}

type condOption struct {
	ExtraOption
	value []byte
}

// applyConditional lays the options that depend on the client over the others.
func (sc *scope) applyConditional(p *Packet, optional map[uint8][]byte) {
	if len(sc.cond) == 0 {
		return
	}
	class := p.Options[optVendorClass]
	known := sc.reservationFor(p) != nil
	for _, o := range sc.cond {
		if o.VendorClass != "" && !bytes.Contains(class, []byte(o.VendorClass)) || o.Known != "" && (o.Known == "yes") != known {
			continue
		}
		if o.Suppress {
			delete(optional, o.Code)
			continue
		}
		optional[o.Code] = o.value
		if o.VendorClass != "" {
			// PXE firmware takes vendor options only from a server that names the class.
			optional[optVendorClass] = class
		}
	}
}

// optionalOrder lists the optional options to send: the client's option 55 order, or every one when the
// client sent no list.
func optionalOrder(prl []byte, optional map[uint8][]byte) []uint8 {
	if len(prl) == 0 {
		return optionOrder(optional)
	}
	var out []uint8
	seen := map[uint8]bool{}
	for _, c := range prl {
		if _, ok := optional[c]; ok && !seen[c] {
			out = append(out, c)
			seen[c] = true
		}
	}
	return out
}

// echoRequired copies option 61 (RFC 6842) and, on relayed packets, option 82 (RFC 3046) into the reply.
func echoRequired(p, r *Packet) {
	if v, ok := p.Options[optClientID]; ok {
		r.setOption(optClientID, v)
	}
	if v, ok := p.Options[optRelayAgent]; ok && p.GIAddr != zeroIP {
		r.setOption(optRelayAgent, v)
	}
}

// destFor applies RFC 2131 4.1; without giaddr and ciaddr the reply is broadcast (unicast to yiaddr would
// need an ARP entry the server cannot add without privileges).
func destFor(p *Packet, mt MessageType) Dest {
	switch {
	case p.GIAddr != zeroIP:
		return Dest{IP: p.GIAddr, Port: serverPort}
	case mt == Nak:
		return Dest{IP: [4]byte{255, 255, 255, 255}, Port: clientPort, Broadcast: true}
	case p.CIAddr != zeroIP:
		return Dest{IP: p.CIAddr, Port: clientPort}
	default:
		return Dest{IP: [4]byte{255, 255, 255, 255}, Port: clientPort, Broadcast: true}
	}
}

func (sc *scope) reservationFor(p *Packet) *Reservation {
	if id := p.Options[optClientID]; len(id) > 0 {
		if r := sc.resByKey["c"+hex.EncodeToString(id)]; r != nil {
			return r
		}
	}
	if p.HType == 1 && p.HLen == 6 {
		return sc.resByKey["m"+net.HardwareAddr(p.HWAddr()).String()]
	}
	return nil
}

func reservationMatches(r *Reservation, p *Packet) bool {
	if id := p.Options[optClientID]; len(id) > 0 && r.ClientID != "" && r.ClientID == hex.EncodeToString(id) {
		return true
	}
	return r.MAC != "" && p.HType == 1 && p.HLen == 6 && r.MAC == net.HardwareAddr(p.HWAddr()).String()
}

// mine says whether this core may give ip to someone new.
func (sc *scope) mine(ip uint32) bool {
	return sc.cfg.Parts < 2 || int((ip-sc.start)%uint32(sc.cfg.Parts)) == sc.cfg.Part
}

// mayKeep also allows the client's own unexpired lease in another core's part.
func (sc *scope) mayKeep(ip uint32, key string, ms int64) bool {
	l := sc.leases[ip]
	return sc.mine(ip) || l != nil && l.ClientKey == key && held(l, ms)
}

// free reports whether key may take ip now: no other client holds it, it is not declined, and it is not
// offered to someone else.
func (sc *scope) free(ip uint32, key string, ms int64) bool {
	if sc.busy[ip] > ms {
		return false
	}
	if o, ok := sc.probing[ip]; ok && o.key != key && o.until > ms {
		return false
	}
	if l := sc.leases[ip]; l != nil {
		if l.State == StateDeclined && l.Expiry > ms {
			return false
		}
		if l.ClientKey != key && held(l, ms) {
			return false
		}
	}
	if o, ok := sc.offers[ip]; ok && o.key != key && o.until > ms {
		return false
	}
	return true
}

// dynamicFree adds the pool rules: inside the range, not excluded, not reserved.
func (sc *scope) dynamicFree(ip uint32, key string, ms int64) bool {
	return ip >= sc.start && ip <= sc.end && !sc.excluded[ip] && sc.resByIP[ip] == nil && sc.free(ip, key, ms)
}

// probeFor says whether ip must be checked before it is offered to this client, and how.
func (sc *scope) probeFor(p *Packet, key string, ip uint32, ms int64) *ProbeRequest {
	method := sc.probe
	if r := sc.reservationFor(p); r != nil {
		method = r.Probe
		if method == ProbeAuto {
			return nil
		}
	}
	if method == ProbeOff || sc.exemptFor(p) || sc.verified[ip] > ms {
		return nil
	}
	if l := sc.leases[ip]; l != nil && l.ClientKey == key {
		return nil
	}
	return &ProbeRequest{Scope: sc.cfg.Name, IP: fromU32(ip), Iface: sc.cfg.Interface, Method: method}
}

func (sc *scope) exemptFor(p *Packet) bool {
	if id := p.Options[optClientID]; len(id) > 0 && sc.exempt["c"+hex.EncodeToString(id)] {
		return true
	}
	return p.HType == 1 && p.HLen == 6 && sc.exempt["m"+net.HardwareAddr(p.HWAddr()).String()]
}

// ProbeDone records a probe result. An address that answers is held back; a failed probe counts as free so a
// broken check never stops serving.
func (e *Engine) ProbeDone(req ProbeRequest, inUse bool, err error) {
	sc := e.byName[req.Scope]
	if sc == nil {
		return
	}
	ip, ms := be32(req.IP), e.now().UnixMilli()
	delete(sc.probing, ip)
	switch {
	case err != nil:
		sc.verified[ip] = ms + e.ProbeFresh.Milliseconds()
		sc.probeFailed++
		if ms-sc.probeWarned >= probeWarnEvery.Milliseconds() {
			e.warnf("[DHCPD:PROBE] scope %s: %s check of %s failed (%v); offering without the check (%d failed check(s) since the last report, reported at most every %s)",
				req.Scope, req.Method, netipString(ip), err, sc.probeFailed, probeWarnEvery)
			sc.probeWarned, sc.probeFailed = ms, 0
		}
	case inUse:
		delete(sc.verified, ip)
		sc.busy[ip] = ms + e.ProbeHold.Milliseconds()
		e.warnf("[DHCPD:PROBE] scope %s: %s answers on the network without a lease; held back for %s", req.Scope, netipString(ip), e.ProbeHold)
	default:
		sc.verified[ip] = ms + e.ProbeFresh.Milliseconds()
	}
}

// ProbeCancel forgets a probe that was never started, so the address is not held for the client.
func (e *Engine) ProbeCancel(req ProbeRequest) {
	if sc := e.byName[req.Scope]; sc != nil {
		delete(sc.probing, be32(req.IP))
	}
}

// ReplRev is the replicated revision of a row the engine last saw (0 = none): the base of a write.
// LearnOffer records that another server offered ip to the client with key in scope, as if this engine had made
// the offer: the client's own offer elsewhere and another client's offer of ip are dropped (shadow use).
func (e *Engine) LearnOffer(scope, key string, ip [4]byte) {
	sc := e.byName[scope]
	if sc == nil {
		return
	}
	u := be32(ip)
	if prev, ok := sc.offerByKey[key]; ok {
		delete(sc.offers, prev)
	}
	if o, ok := sc.offers[u]; ok && o.key != key {
		delete(sc.offerByKey, o.key)
	}
	sc.offers[u] = offer{key: key, until: e.now().Add(e.OfferHold).UnixMilli()}
	sc.offerByKey[key] = u
}

// ClientKnown reports whether the client of p has a lease (in any state) or a reservation in its scope.
func (e *Engine) ClientKnown(p *Packet, in Inbound) bool {
	sc := e.scopeFor(p, in)
	if sc == nil {
		return false
	}
	if _, ok := sc.byClient[p.ClientKey()]; ok {
		return true
	}
	return sc.reservationFor(p) != nil
}

func (e *Engine) ReplRev(id dnsstore.ID) uint64 { return e.replRev[id] }

// ApplyRemote takes a lease the cluster committed (from another core or confirmed from this one) into the
// in-memory table. Leases of scopes not configured here only update the revision.
func (e *Engine) ApplyRemote(l Lease, rev uint64) {
	id := leaseRowID(l.Scope, l.IP)
	if rev > e.replRev[id] {
		e.replRev[id] = rev
	}
	sc := e.byName[l.Scope]
	if sc == nil {
		return
	}
	ip := be32(l.IP)
	if prev := sc.leases[ip]; prev != nil && prev.ClientKey != l.ClientKey && sc.byClient[prev.ClientKey] == ip {
		delete(sc.byClient, prev.ClientKey)
	}
	nl := l
	sc.leases[ip] = &nl
	sc.indexDevice(ip, &nl)
	if nl.State != StateActive {
		sc.fullUntil = 0
	}
	if l.State != StateDeclined {
		cur, ok := sc.byClient[l.ClientKey]
		if !ok || cur == ip || sc.leases[cur] == nil || sc.leases[cur].Expiry <= l.Expiry {
			sc.byClient[l.ClientKey] = ip
		}
	}
	if o, ok := sc.offers[ip]; ok && o.key != l.ClientKey {
		delete(sc.offers, ip)
		delete(sc.offerByKey, o.key)
	}
}

func netipString(ip uint32) string {
	b := fromU32(ip)
	return net.IP(b[:]).String()
}

const (
	infiniteSecs = ^uint32(0)
	// NeverExpires is the expiry of an infinite lease; the lease row format stores numbers up to 2^62.
	NeverExpires = int64(1) << 62
)

func expiryOf(ms int64, secs uint32) int64 {
	if secs == infiniteSecs {
		return NeverExpires
	}
	return ms + int64(secs)*1000
}

func held(l *Lease, ms int64) bool { return l.State == StateActive && l.Expiry > ms }

// leaseSecs: reservation lease time, else the scope's; a shorter time the client asks for (option 51) is
// granted; the result is kept within the scope's limits.
func (sc *scope) leaseSecs(p *Packet) uint32 {
	d := sc.leaseT
	if r := sc.reservationFor(p); r != nil && r.LeaseTime != 0 {
		d = time.Duration(r.LeaseTime)
	}
	if v := p.Options[optLeaseTime]; len(v) == 4 {
		if hint := time.Duration(binary.BigEndian.Uint32(v)) * time.Second; hint > 0 && hint < d {
			d = hint
		}
	}
	if d == time.Duration(InfiniteLease) {
		return infiniteSecs
	}
	d = min(max(d, sc.minT), sc.maxT)
	return uint32(d / time.Second)
}

func cleanHostname(v []byte) string {
	label, _, _ := strings.Cut(strings.ToLower(string(v)), ".")
	var b strings.Builder
	for _, c := range []byte(label) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
			b.WriteByte(c)
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > maxHostname {
		s = strings.TrimRight(s[:maxHostname], "-")
	}
	return s
}

func hwString(p *Packet) string {
	if p.HType == 1 && p.HLen == 6 {
		return net.HardwareAddr(p.HWAddr()).String()
	}
	return hex.EncodeToString(p.HWAddr())
}

func be32(b [4]byte) uint32 { return binary.BigEndian.Uint32(b[:]) }

func be32Bytes(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

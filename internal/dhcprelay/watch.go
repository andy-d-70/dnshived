// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/dhcpserver"
)

const (
	defaultWatchGrace  = 4 * time.Second
	defaultWatchMisses = 2
	maxWatched         = 1024
	answerWindow       = 10 * time.Second
	forgetAfter        = 30 * time.Second
	dhcpClientPortNum  = 68
)

type watchKey struct {
	xid    uint32
	chaddr [16]byte
}

type watchTx struct {
	seen     time.Time
	missed   bool
	answered bool
}

type heardAnswer struct {
	from [4]byte
	at   time.Time
}

// watchResult says what one heard answer means.
type watchResult struct {
	rogue     bool
	dual      bool
	late      bool
	recovered bool
	serverID  net.IP
	other     [4]byte
}

// watcher follows, on one VLAN, the requests a standby core hears and the answers it hears from others.
// All methods are safe for concurrent use.
type watcher struct {
	mu      sync.Mutex
	grace   time.Duration
	misses  int
	txs     map[watchKey]*watchTx
	answers map[watchKey]heardAnswer
	streak  int
	alarmed bool
	// the last answer from a server outside the cluster
	foreignID net.IP
	foreignAt time.Time

	listening atomic.Bool
	tracked   atomic.Int64
	answered  atomic.Int64
	missed    atomic.Int64
	late      atomic.Int64
	rogue     atomic.Int64
	dual      atomic.Int64
	overflow  atomic.Int64
	alarms    atomic.Int64
}

// WatchSnapshot is the early-warning state of one VLAN in the relay status.
type WatchSnapshot struct {
	Listening bool  `json:"listening"`
	Tracked   int64 `json:"tracked"`
	Answered  int64 `json:"answered"`
	Missed    int64 `json:"missed"`
	Late      int64 `json:"late"`
	Rogue     int64 `json:"rogue"`
	Dual      int64 `json:"dual"`
	Overflow  int64 `json:"overflow"`
	Alarms    int64 `json:"alarms"`
	Alarm     bool  `json:"alarm"`
	// ForeignServer is the server identifier of the last answer from outside the cluster.
	ForeignServer  string `json:"foreign_server,omitempty"`
	ForeignAgeSecs int64  `json:"foreign_age_secs,omitempty"`
	Scope          string `json:"scope,omitempty"`
}

func newWatcher(grace time.Duration, misses int) *watcher {
	w := &watcher{txs: map[watchKey]*watchTx{}, answers: map[watchKey]heardAnswer{}}
	w.setParams(grace, misses)
	return w
}

func (w *watcher) setParams(grace time.Duration, misses int) {
	if grace <= 0 {
		grace = defaultWatchGrace
	}
	if misses <= 0 {
		misses = defaultWatchMisses
	}
	w.mu.Lock()
	w.grace, w.misses = grace, misses
	w.mu.Unlock()
}

func keyOf(p *dhcpserver.Packet) watchKey {
	return watchKey{xid: p.XID, chaddr: p.CHAddr}
}

// request records a request that expects a broadcast answer (DISCOVER, or REQUEST without ciaddr).
// A retransmission with the same xid is the same transaction.
func (w *watcher) request(p *dhcpserver.Packet, now time.Time) {
	if p.Op != 1 || p.CIAddr != ([4]byte{}) {
		return
	}
	if mt := p.MessageType(); mt != dhcpserver.Discover && mt != dhcpserver.Request {
		return
	}
	k := keyOf(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.txs[k]; ok {
		return
	}
	if len(w.txs) >= maxWatched {
		w.overflow.Add(1)
		return
	}
	w.txs[k] = &watchTx{seen: now}
	w.tracked.Add(1)
}

// reply evaluates one heard answer. An answer whose server identifier is not the scope's is a rogue answer and
// is not credited; two different senders answering one transaction within the window is a dual answer.
func (w *watcher) reply(p *dhcpserver.Packet, from [4]byte, scopeID net.IP, now time.Time) watchResult {
	var res watchResult
	if p.Op != 2 {
		return res
	}
	switch p.MessageType() {
	case dhcpserver.Offer, dhcpserver.Ack, dhcpserver.Nak:
	default:
		return res
	}
	if sid := p.Options[54]; len(sid) == 4 && !net.IP(sid).Equal(scopeID) {
		w.rogue.Add(1)
		res.rogue, res.serverID = true, net.IP(append([]byte(nil), sid...))
		w.mu.Lock()
		w.foreignID, w.foreignAt = res.serverID, now
		w.mu.Unlock()
		return res
	}
	k := keyOf(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if a, ok := w.answers[k]; ok && now.Sub(a.at) < answerWindow {
		if a.from != from {
			w.dual.Add(1)
			res.dual, res.other = true, a.from
		}
	} else if len(w.answers) < maxWatched {
		w.answers[k] = heardAnswer{from: from, at: now}
	}
	if tx := w.txs[k]; tx != nil && !tx.answered {
		tx.answered = true
		w.answered.Add(1)
		if tx.missed {
			w.late.Add(1)
			res.late = true
		}
	}
	if w.alarmed {
		res.recovered = true
	}
	w.streak, w.alarmed = 0, false
	return res
}

// sweep marks requests without an answer after the grace time as missed and reports a new alarm once the
// number of misses in a row reaches the threshold.
func (w *watcher) sweep(now time.Time) (alarm bool, streak int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, tx := range w.txs {
		age := now.Sub(tx.seen)
		if !tx.answered && !tx.missed && age >= w.grace {
			tx.missed = true
			w.missed.Add(1)
			w.streak++
		}
		if age > forgetAfter || (tx.answered && age >= w.grace) {
			delete(w.txs, k)
		}
	}
	for k, a := range w.answers {
		if now.Sub(a.at) >= answerWindow {
			delete(w.answers, k)
		}
	}
	if w.streak >= w.misses && !w.alarmed {
		w.alarmed = true
		w.alarms.Add(1)
		return true, w.streak
	}
	return false, w.streak
}

func (w *watcher) snapshot() *WatchSnapshot {
	w.mu.Lock()
	alarm := w.alarmed
	id, at := w.foreignID, w.foreignAt
	w.mu.Unlock()
	snap := &WatchSnapshot{
		Listening: w.listening.Load(), Tracked: w.tracked.Load(), Answered: w.answered.Load(),
		Missed: w.missed.Load(), Late: w.late.Load(), Rogue: w.rogue.Load(), Dual: w.dual.Load(),
		Overflow: w.overflow.Load(), Alarms: w.alarms.Load(), Alarm: alarm,
	}
	if id != nil {
		snap.ForeignServer, snap.ForeignAgeSecs = id.String(), int64(time.Since(at)/time.Second)
	}
	return snap
}

// startHear opens the passive :68 listener of one VLAN. Without it the VLAN is not watched; DHCP itself is not
// affected.
func (r *Relay) startHear(cif *clientInterface) {
	conn, err := bindClientUDPPort(cif.name, dhcpClientPortNum)
	if err != nil {
		log.Printf("[RELAY] [WATCH] WARNING cannot listen for DHCP answers on %s: %v; early warning off for this VLAN", cif.name, err)
		return
	}
	cif.hear = conn
	cif.watch.listening.Store(true)
	cif.wg.Add(1)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer cif.wg.Done()
		r.handleHeard(cif)
	}()
}

func (r *Relay) handleHeard(cif *clientInterface) {
	defer cif.watch.listening.Store(false)
	buf := make([]byte, maxPacketLen)
	for {
		n, from, err := cif.hear.ReadFromUDP(buf)
		if err != nil {
			if r.closing.Load() || cif.removing.Load() {
				return
			}
			r.logThrottled(throttleKey{"watch_read_error", cif.name}, "read DHCP answers on %s: %v", cif.name, err)
			continue
		}
		if !cif.watchActive.Load() || from == nil || from.IP.To4() == nil {
			continue
		}
		p, err := dhcpserver.Decode(buf[:n])
		if err != nil {
			continue
		}
		r.reportHeard(cif, cif.watch.reply(p, [4]byte(from.IP.To4()), cif.effectiveServerIdentifier(), time.Now()), from.IP)
	}
}

func (r *Relay) reportHeard(cif *clientInterface, res watchResult, from net.IP) {
	switch {
	case res.rogue:
		r.logThrottled(throttleKey{"watch_rogue", cif.name}, "[WATCH] WARNING a DHCP server outside the cluster answered on %s (scope %s): server id %s from %s",
			cif.name, cif.scope, res.serverID, from)
	case res.dual:
		r.logThrottled(throttleKey{"watch_dual", cif.name}, "[WATCH] WARNING two servers answered the same request on %s (scope %s): %s and %s",
			cif.name, cif.scope, net.IP(res.other[:]), from)
	}
	if res.recovered {
		log.Printf("[RELAY] [WATCH] scope %s on %s: answers are seen again", cif.scope, cif.name)
	}
}

// watchRequest records a request heard while this core does not serve the scope.
func (r *Relay) watchRequest(cif *clientInterface, packet []byte, now time.Time) {
	if cif.watch == nil || !cif.watchActive.Load() || !cif.watch.listening.Load() {
		return
	}
	p, err := dhcpserver.Decode(packet)
	if err != nil {
		return
	}
	cif.watch.request(p, now)
}

func (r *Relay) sweepWatches(now time.Time) {
	r.cifMu.Lock()
	cifs := append([]*clientInterface(nil), r.clientIfaces...)
	r.cifMu.Unlock()
	for _, cif := range cifs {
		if cif.watch == nil {
			continue
		}
		if alarm, streak := cif.watch.sweep(now); alarm {
			log.Printf("[RELAY] [WATCH] WARNING scope %s on %s: %d requests in a row got no answer within %s; the serving core does not seem to answer",
				cif.scope, cif.name, streak, cif.watch.graceTime())
		}
	}
}

func (w *watcher) graceTime() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.grace
}

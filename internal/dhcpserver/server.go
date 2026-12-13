// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/dnsstore"
	"dnshived/internal/loglevel"
)

const (
	defaultDrain     = 64
	inQueue          = 256
	maxProbes        = 32
	maxProbeAttempts = 3
)

// Listener is one socket. Scope names the scope of an interface-bound socket; empty means relayed
// packets only (the scope comes from giaddr).
type Listener struct {
	Conn  net.PacketConn
	Scope string
}

// Stats are cumulative counters, safe to read at any time.
type Stats struct {
	Received   atomic.Uint64
	Malformed  atomic.Uint64
	Replies    atomic.Uint64
	SendErrors atomic.Uint64
	Commits    atomic.Uint64
	Overflow   atomic.Uint64
	Probes     atomic.Uint64
	ProbeDrops atomic.Uint64
}

// Server reads requests, decides them with the Engine, makes the lease writes durable and only then sends
// the replies. Several requests share one store commit. A failed commit stops the server: it never answers
// from a lease table that is ahead of the disk.
type Server struct {
	eng       *Engine
	store     *LeaseStore
	listeners []Listener
	now       func() time.Time
	in        chan inbound
	events    chan probeEvent
	probeSem  chan struct{}
	probeWG   sync.WaitGroup
	Drain     int
	Stats     Stats
	// Prober checks addresses before they are offered; nil means no checks.
	Prober Prober

	exch    chan exchangeReq
	reconf  chan reconfReq
	stats   chan chan map[string]ScopeStats
	outbox  map[dnsstore.ID]OutboxOp
	held    map[dnsstore.ID]RemoteRow
	haveRev uint64
}

// RemoteRow is a lease row the cluster committed, with its replicated revision.
type RemoteRow struct {
	ID   dnsstore.ID `json:"id"`
	Rev  uint64      `json:"rev"`
	Body []byte      `json:"body"`
}

// ExchangeIn is one sync round from the cluster: the outcome of the writes it was given last time and the
// rows committed since the revision this server reported.
type ExchangeIn struct {
	Accepted  []dnsstore.ID `json:"accepted,omitempty"`
	Conflicts []dnsstore.ID `json:"conflicts,omitempty"`
	Rows      []RemoteRow   `json:"rows,omitempty"`
	Head      uint64        `json:"head"`
	// After is the revision Rows start after (0 from older daemons: from the beginning).
	After uint64 `json:"after,omitempty"`
}

// ExchangeOut is what the server hands back: its unconfirmed writes and the revision it holds.
type ExchangeOut struct {
	Outbox []OutboxOp `json:"outbox,omitempty"`
	Have   uint64     `json:"have"`
}

type exchangeReq struct {
	in    ExchangeIn
	reply chan exchangeResult
}

type reconfReq struct {
	cfg   *Config
	reply chan error
}

type exchangeResult struct {
	out ExchangeOut
	err error
}

// inbound is one request: from a listener (l >= 0) or submitted in-process (l < 0, scope and reply set).
type inbound struct {
	b       []byte
	from    net.Addr
	l       int
	scope   string
	reply   func([]byte, Dest)
	attempt int
	share   *QueueShare
}

// QueueShare caps how many requests of one source (a VLAN) may wait in the server's input queue at once, so a
// flood from one source cannot crowd out the others. Safe for concurrent use.
type QueueShare struct {
	limit int32
	n     atomic.Int32
}

const minQueueShare = 16

// NewQueueShare returns the share for one of sources sources: max(16, queue size / sources).
func NewQueueShare(sources int) *QueueShare {
	return &QueueShare{limit: int32(max(minQueueShare, inQueue/max(sources, 1)))}
}

// Queued is the number of this source's requests waiting in the queue.
func (q *QueueShare) Queued() int { return int(q.n.Load()) }

func (in inbound) dequeued() {
	if in.share != nil {
		in.share.n.Add(-1)
	}
}

type probeEvent struct {
	in    inbound
	req   ProbeRequest
	inUse bool
	err   error
}

type outbound struct {
	l     int
	b     []byte
	to    net.Addr
	reply func([]byte, Dest)
	dest  Dest
}

// NewServer takes ownership of the listeners' connections and closes them when Run returns.
func NewServer(eng *Engine, store *LeaseStore, listeners []Listener, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	return &Server{eng: eng, store: store, listeners: listeners, now: now, in: make(chan inbound, inQueue),
		events: make(chan probeEvent, maxProbes), probeSem: make(chan struct{}, maxProbes), Drain: defaultDrain,
		exch: make(chan exchangeReq), reconf: make(chan reconfReq), stats: make(chan chan map[string]ScopeStats), outbox: map[dnsstore.ID]OutboxOp{}, held: map[dnsstore.ID]RemoteRow{}}
}

// ScopeStats asks the running server for every scope's counters and pool use.
func (s *Server) ScopeStats(ctx context.Context) (map[string]ScopeStats, error) {
	reply := make(chan map[string]ScopeStats, 1)
	select {
	case s.stats <- reply:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case st := <-reply:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Totals are the server's counters over all scopes.
type Totals struct {
	Received   uint64 `json:"received"`
	Malformed  uint64 `json:"malformed"`
	Replies    uint64 `json:"replies"`
	SendErrors uint64 `json:"send_errors"`
	Commits    uint64 `json:"commits"`
	Overflow   uint64 `json:"overflow"`
	Probes     uint64 `json:"probes"`
	ProbeDrops uint64 `json:"probe_drops"`
}

func (s *Server) Totals() Totals {
	return Totals{s.Stats.Received.Load(), s.Stats.Malformed.Load(), s.Stats.Replies.Load(), s.Stats.SendErrors.Load(),
		s.Stats.Commits.Load(), s.Stats.Overflow.Load(), s.Stats.Probes.Load(), s.Stats.ProbeDrops.Load()}
}

// Reconfigure applies a new configuration inside the server loop (see Engine.Reconfigure); unchanged scopes keep
// their state. Added scopes take their leases from the store.
func (s *Server) Reconfigure(ctx context.Context, cfg *Config) error {
	req := reconfReq{cfg: cfg, reply: make(chan error, 1)}
	select {
	case s.reconf <- req:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-req.reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Exchange runs one sync round inside the server loop and waits for its result.
func (s *Server) Exchange(ctx context.Context, in ExchangeIn) (ExchangeOut, error) {
	req := exchangeReq{in: in, reply: make(chan exchangeResult, 1)}
	select {
	case s.exch <- req:
	case <-ctx.Done():
		return ExchangeOut{}, ctx.Err()
	}
	select {
	case r := <-req.reply:
		return r.out, r.err
	case <-ctx.Done():
		return ExchangeOut{}, ctx.Err()
	}
}

// Submit hands one request to the server from inside the process (the relay). reply gets the encoded reply
// and its destination after the lease writes are durable. It never blocks; false means the queue is full.
func (s *Server) Submit(packet []byte, scope string, reply func([]byte, Dest)) bool {
	return s.SubmitShared(packet, scope, nil, reply)
}

// SubmitShared is Submit with the request counted against share (nil = no share) until the server takes it
// off the queue; false when the share or the queue is full.
func (s *Server) SubmitShared(packet []byte, scope string, share *QueueShare, reply func([]byte, Dest)) bool {
	s.Stats.Received.Add(1)
	if share != nil && share.n.Add(1) > share.limit {
		share.n.Add(-1)
		s.Stats.Overflow.Add(1)
		return false
	}
	select {
	case s.in <- inbound{b: slices.Clone(packet), l: -1, scope: scope, reply: reply, share: share}:
		return true
	default:
		if share != nil {
			share.n.Add(-1)
		}
		s.Stats.Overflow.Add(1)
		return false
	}
}

// Run serves until ctx is cancelled (nil error) or a lease commit fails (that error).
func (s *Server) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pending, err := s.store.Outbox()
	if err != nil {
		for _, l := range s.listeners {
			_ = l.Conn.Close()
		}
		return fmt.Errorf("lease outbox cannot be read, the server does not start: %w", err)
	}
	for _, op := range pending {
		s.outbox[op.ID] = op
	}
	var wg sync.WaitGroup
	for i := range s.listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.read(ctx, i)
		}()
	}
	err = s.loop(ctx)
	cancel()
	for _, l := range s.listeners {
		_ = l.Conn.Close()
	}
	wg.Wait()
	s.probeWG.Wait()
	return err
}

func (s *Server) read(ctx context.Context, idx int) {
	conn := s.listeners[idx].Conn
	buf := make([]byte, maxPacket+1)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				loglevel.Warnf("[DHCPD:LISTENER] listener %d stopped: %v", idx, err)
			}
			return
		}
		s.Stats.Received.Add(1)
		if n > maxPacket {
			s.Stats.Malformed.Add(1)
			continue
		}
		select {
		case s.in <- inbound{b: slices.Clone(buf[:n]), from: from, l: idx}:
		case <-ctx.Done():
			return
		default:
			s.Stats.Overflow.Add(1)
		}
	}
}

func (s *Server) loop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case reply := <-s.stats:
			reply <- s.eng.ScopeStats()
		case req := <-s.reconf:
			leases, err := s.store.Leases()
			if err == nil {
				err = s.eng.Reconfigure(req.cfg, leases)
			}
			req.reply <- err
		case req := <-s.exch:
			out, err := s.exchange(req.in)
			req.reply <- exchangeResult{out: out, err: err}
			if err != nil {
				return err
			}
		case ev := <-s.events:
			s.eng.ProbeDone(ev.req, ev.inUse, ev.err)
			ev.in.attempt++
			if err := s.process(ctx, []inbound{ev.in}); err != nil {
				return err
			}
		case first := <-s.in:
			first.dequeued()
			batch := []inbound{first}
		drain:
			for len(batch) < s.Drain {
				select {
				case p := <-s.in:
					p.dequeued()
					batch = append(batch, p)
				default:
					break drain
				}
			}
			if err := s.process(ctx, batch); err != nil {
				return err
			}
		}
	}
}

// handle keeps one bad request from ending the server for every scope.
func (s *Server) handle(p *Packet, in Inbound) (res Result, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			loglevel.Warnf("[DHCPD:FAULT] scope %s: request of %s dropped: %v\n%s", in.Scope, hwString(p), r, debug.Stack())
		}
	}()
	return s.eng.Handle(p, in), true
}

func (s *Server) process(ctx context.Context, batch []inbound) error {
	var ops []dnsstore.Op
	var outs []outbound
	for i := 0; i < len(batch); i++ {
		in := batch[i]
		p, err := Decode(in.b)
		if err != nil {
			s.Stats.Malformed.Add(1)
			continue
		}
		scope := in.scope
		if in.l >= 0 {
			scope = s.listeners[in.l].Scope
		}
		res, ok := s.handle(p, Inbound{Scope: scope})
		if !ok {
			s.Stats.Malformed.Add(1)
			continue
		}
		loglevel.Debugf("[DHCPD:DECIDE] xid %08x %s: %s", p.XID, hwString(p), res.Reason)
		if res.Probe != nil {
			if in.attempt >= maxProbeAttempts {
				s.Stats.ProbeDrops.Add(1)
				continue
			}
			if s.Prober == nil {
				s.eng.ProbeDone(*res.Probe, false, nil)
				in.attempt++
				batch = append(batch, in)
				continue
			}
			s.startProbe(ctx, in, *res.Probe)
			continue
		}
		ops = append(ops, res.Ops...)
		if res.Reply != nil {
			outs = append(outs, outbound{l: in.l, b: res.Reply, to: udpDest(res.Dest), reply: in.reply, dest: res.Dest})
		}
	}
	if len(ops) > 0 {
		ops = lastPerRow(ops)
		pend := s.markOutbox(ops)
		if _, err := s.store.Commit(append(ops, pend.markers...), s.now()); err != nil {
			return fmt.Errorf("lease commit failed, the server stops answering: %w", err)
		}
		for _, op := range pend.ops {
			s.outbox[op.ID] = op
		}
		s.Stats.Commits.Add(1)
	}
	for _, o := range outs {
		if o.reply != nil {
			o.reply(o.b, o.dest)
			s.Stats.Replies.Add(1)
			continue
		}
		if _, err := s.listeners[o.l].Conn.WriteTo(o.b, o.to); err != nil {
			s.Stats.SendErrors.Add(1)
			loglevel.Warnf("[DHCPD:SEND] reply to %v failed: %v", o.to, err)
			continue
		}
		s.Stats.Replies.Add(1)
	}
	return nil
}

// startProbe runs one probe in its own goroutine; when all probe slots are busy the request is dropped
// (the client sends it again).
func (s *Server) startProbe(ctx context.Context, in inbound, req ProbeRequest) {
	select {
	case s.probeSem <- struct{}{}:
	default:
		s.Stats.ProbeDrops.Add(1)
		s.eng.ProbeCancel(req)
		return
	}
	s.Stats.Probes.Add(1)
	s.probeWG.Add(1)
	go func() {
		defer s.probeWG.Done()
		defer func() { <-s.probeSem }()
		inUse, err := s.Prober.Probe(ctx, req.Method, req.Iface, req.IP)
		select {
		case s.events <- probeEvent{in: in, req: req, inUse: inUse, err: err}:
		case <-ctx.Done():
		}
	}()
}

type pendingWrites struct {
	markers []dnsstore.Op
	ops     []OutboxOp
}

// markOutbox builds, for every lease and history write, the outbox marker that goes into the same commit.
func (s *Server) markOutbox(ops []dnsstore.Op) pendingWrites {
	var p pendingWrites
	for _, op := range ops {
		if op.Kind != dnsstore.OpPut || (op.Type != rowLease && op.Type != rowHistory) {
			continue
		}
		base := s.eng.ReplRev(op.ID)
		p.markers = append(p.markers, putMarker(op.Type, op.ID, base))
		p.ops = append(p.ops, OutboxOp{Type: op.Type, ID: op.ID, Body: op.Body, Base: base})
	}
	return p
}

const maxOutboxPerRound = 500

// exchange applies one sync round: confirmed writes lose their markers, refused ones too and the held cluster
// row takes their place, new cluster rows go into the engine and the local store, unless a local write of the
// same row is still unconfirmed (then they wait for its outcome).
func (s *Server) exchange(in ExchangeIn) (ExchangeOut, error) {
	var ops []dnsstore.Op
	for _, id := range in.Accepted {
		if _, ok := s.outbox[id]; ok {
			delete(s.outbox, id)
			ops = append(ops, delMarker(id))
		}
		delete(s.held, id)
	}
	for _, id := range in.Conflicts {
		if op, ok := s.outbox[id]; ok {
			delete(s.outbox, id)
			ops = append(ops, delMarker(id))
			loglevel.Warnf("[DHCPD:CONFLICT] the cluster refused a local lease write (row %x): another client holds that address; the cluster's lease is taken over", op.ID[:4])
		}
		if row, ok := s.held[id]; ok {
			delete(s.held, id)
			ops = append(ops, s.applyRemote(row)...)
		}
	}
	for _, row := range in.Rows {
		if _, pending := s.outbox[row.ID]; pending {
			s.held[row.ID] = row
			continue
		}
		ops = append(ops, s.applyRemote(row)...)
	}
	if in.Head > s.haveRev {
		s.haveRev = in.Head
	}
	if len(ops) > 0 {
		if _, err := s.store.Commit(ops, s.now()); err != nil {
			return ExchangeOut{}, fmt.Errorf("lease store write failed during sync, the server stops answering: %w", err)
		}
	}
	out := ExchangeOut{Have: s.haveRev}
	for _, op := range s.outbox {
		if len(out.Outbox) >= maxOutboxPerRound {
			break
		}
		out.Outbox = append(out.Outbox, op)
	}
	return out, nil
}

// applyRemote takes one cluster row into the engine and returns the write that mirrors it locally (none when
// the local store already holds the same body or the row is not a valid lease).
func (s *Server) applyRemote(row RemoteRow) []dnsstore.Op {
	l, err := decodeLease(row.Body)
	if err != nil || leaseRowID(l.Scope, l.IP) != row.ID {
		loglevel.Warnf("[DHCPD:SYNC] ignored an unreadable cluster lease row %x: %v", row.ID[:4], err)
		return nil
	}
	s.eng.ApplyRemote(l, row.Rev)
	if cur, ok := s.store.rowBody(rowLease, row.ID); ok && bytes.Equal(cur, row.Body) {
		return nil
	}
	return []dnsstore.Op{{Kind: dnsstore.OpPut, Type: rowLease, ID: row.ID, Body: append([]byte(nil), row.Body...)}}
}

// lastPerRow keeps only the last write of each row, in the order of those last writes.
func lastPerRow(ops []dnsstore.Op) []dnsstore.Op {
	type rowKey struct {
		typ uint8
		id  dnsstore.ID
	}
	last := make(map[rowKey]int, len(ops))
	for i, op := range ops {
		last[rowKey{op.Type, op.ID}] = i
	}
	if len(last) == len(ops) {
		return ops
	}
	out := make([]dnsstore.Op, 0, len(last))
	for i, op := range ops {
		if last[rowKey{op.Type, op.ID}] == i {
			out = append(out, op)
		}
	}
	return out
}

func udpDest(d Dest) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(d.IP[0], d.IP[1], d.IP[2], d.IP[3]), Port: d.Port}
}

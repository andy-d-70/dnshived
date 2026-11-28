// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"dnshived/internal/addrprobe"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore/vfs"
)

const DefaultServeDir = "/var/lib/dnshived-relay"

// localServing is the DHCP server for the scopes this relay answers itself. It is replaced as a whole when
// the set of served scopes changes; the lease store outlives it.
type localServing struct {
	srv    *dhcpserver.Server
	scopes map[string]bool
	shares map[string]*dhcpserver.QueueShare
	sig    string
	cancel context.CancelFunc
	done   chan struct{}
}

// applyLocal starts, replaces or stops local serving to match cfg. Any failure leaves the scopes forwarding
// to the central server, which still has them.
func (r *Relay) applyLocal(cfg Config) {
	serve := cfg.serveConfig()
	sig := ""
	if serve != nil {
		b, _ := json.Marshal(serve)
		sig = string(b)
	}
	cur := r.local.Load()
	if cur != nil && cur.sig == sig {
		return
	}
	r.stopLocal()
	if serve == nil {
		return
	}
	if err := r.openLeaseStore(cfg.ServeDir); err != nil {
		log.Printf("[RELAY] [LOCAL] WARNING lease store unavailable (%v); the scopes keep forwarding to the central server", err)
		return
	}
	leases, err := r.leaseStore.Leases()
	if err != nil {
		log.Printf("[RELAY] [LOCAL] WARNING lease store cannot be read completely (%v); the scopes keep forwarding", err)
		return
	}
	eng, err := dhcpserver.NewEngine(serve, leases, time.Now)
	if err != nil {
		log.Printf("[RELAY] [LOCAL] WARNING local DHCP configuration refused (%v); the scopes keep forwarding", err)
		return
	}
	srv := dhcpserver.NewServer(eng, r.leaseStore, nil, time.Now)
	srv.Prober = dhcpserver.NetProber{Privileged: addrprobe.Client{Path: addrprobe.DefaultSocket}}
	ctx, cancel := context.WithCancel(context.Background())
	ls := &localServing{srv: srv, scopes: map[string]bool{}, shares: map[string]*dhcpserver.QueueShare{}, sig: sig,
		cancel: cancel, done: make(chan struct{})}
	for _, s := range serve.Scopes {
		ls.scopes[s.Name] = true
		ls.shares[s.Name] = dhcpserver.NewQueueShare(len(serve.Scopes))
	}
	r.local.Store(ls)
	go func() {
		defer close(ls.done)
		if err := srv.Run(ctx); err != nil {
			log.Printf("[RELAY] [LOCAL] WARNING local DHCP server stopped (%v); the scopes fall back to forwarding", err)
			r.local.CompareAndSwap(ls, nil)
		}
	}()
	log.Printf("[RELAY] [LOCAL] answering %d scope(s) locally, %d leases loaded", len(ls.scopes), len(leases))
}

func (r *Relay) stopLocal() {
	cur := r.local.Swap(nil)
	if cur == nil {
		return
	}
	cur.cancel()
	<-cur.done
}

func (r *Relay) openLeaseStore(dir string) error {
	if r.leaseStore != nil {
		return nil
	}
	if dir == "" {
		dir = DefaultServeDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	keys, err := dhcpserver.LoadOrCreateKey(filepath.Join(dir, "leases.key"))
	if err != nil {
		return err
	}
	st, err := dhcpserver.OpenLeaseStore(filepath.Join(dir, "leases"), vfs.OS{}, keys)
	if err != nil {
		return err
	}
	r.leaseStore = st
	return nil
}

func (r *Relay) closeLeaseStore() {
	if r.leaseStore != nil {
		_ = r.leaseStore.Close()
		r.leaseStore = nil
	}
}

// serveLocally hands a request of a locally served scope to the server. It reports false when the scope is
// not served here, so the caller forwards as before.
func (r *Relay) serveLocally(ci *clientInterface, packet []byte, now time.Time) bool {
	ls := r.local.Load()
	if ls == nil || !ls.scopes[ci.scope] {
		return false
	}
	if crate := int(r.clientRateLimit.Load()); crate > 0 {
		if ci.clients.allow(now, extractCHAddr(packet), crate, int(r.clientRateBurst.Load())) == clientLimited {
			r.metrics.requestsDropped.Add(1)
			r.metrics.requestsClientLimit.Add(1)
			ci.stats.drop(dropClientLimited)
			return true
		}
	}
	if !ls.srv.SubmitShared(packet, ci.scope, ls.shares[ci.scope], func(b []byte, d dhcpserver.Dest) { r.deliverLocal(ci, b, d) }) {
		r.metrics.requestsDropped.Add(1)
		r.metrics.requestsPendingFull.Add(1)
		ci.stats.drop(dropPendingFull)
		r.logThrottled(throttleKey{"local_queue_full", ci.name}, "WARNING local DHCP server queue full for scope %s; dropping request on %s", ci.scope, ci.name)
		return true
	}
	r.metrics.requestsForwarded.Add(1)
	ci.stats.requestsForwarded.Add(1)
	return true
}

// deliverLocal sends a reply of the local server on the scope's VLAN, after checking the gate again.
func (r *Relay) deliverLocal(ci *clientInterface, b []byte, d dhcpserver.Dest) {
	r.metrics.repliesSeen.Add(1)
	ci.stats.repliesSeen.Add(1)
	if !r.gates.allows(ci.gate, time.Now()) {
		r.metrics.repliesDropped.Add(1)
		r.metrics.gateClosedReplies.Add(1)
		ci.stats.drop(dropGateClosed)
		return
	}
	dst := &net.UDPAddr{IP: net.IPv4(d.IP[0], d.IP[1], d.IP[2], d.IP[3]), Port: d.Port}
	if _, err := ci.conn.WriteToUDP(b, dst); err != nil {
		r.metrics.repliesDropped.Add(1)
		ci.stats.drop(dropDownstreamWrite)
		r.logThrottled(throttleKey{"downstream_write_error", ci.name}, "local reply to %s via %s: %v", dst, ci.name, err)
		return
	}
	r.metrics.repliesForwarded.Add(1)
	ci.stats.repliesForwarded.Add(1)
}

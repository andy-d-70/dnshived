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

// localServing is the DHCP server for the scopes this relay answers itself. A change of the served scopes is
// applied to the running server (unchanged scopes keep their state); the lease store outlives it.
type localServing struct {
	run    *localRun
	scopes map[string]bool
	shares map[string]*dhcpserver.QueueShare
	sig    string
}

type localRun struct {
	srv    *dhcpserver.Server
	cancel context.CancelFunc
	done   chan struct{}
}

const localReconfigureWait = 5 * time.Second

func newLocalServing(run *localRun, serve *dhcpserver.Config, sig string) *localServing {
	ls := &localServing{run: run, scopes: map[string]bool{}, shares: map[string]*dhcpserver.QueueShare{}, sig: sig}
	for _, s := range serve.Scopes {
		ls.scopes[s.Name] = true
		ls.shares[s.Name] = dhcpserver.NewQueueShare(len(serve.Scopes))
	}
	return ls
}

// applyLocal starts, reconfigures or stops local serving to match cfg. Any failure leaves the scopes forwarding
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
	if serve == nil {
		r.stopLocal()
		return
	}
	if cur != nil {
		ctx, cancel := context.WithTimeout(context.Background(), localReconfigureWait)
		err := cur.run.srv.Reconfigure(ctx, serve)
		cancel()
		if err == nil {
			r.local.Store(newLocalServing(cur.run, serve, sig))
			log.Printf("[RELAY] [LOCAL] now answering %d scope(s) locally; unchanged scopes kept their state", len(serve.Scopes))
			return
		}
		log.Printf("[RELAY] [LOCAL] WARNING reconfiguring the local DHCP server failed (%v); starting it anew", err)
		r.stopLocal()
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
	run := &localRun{srv: srv, cancel: cancel, done: make(chan struct{})}
	r.local.Store(newLocalServing(run, serve, sig))
	go func() {
		defer close(run.done)
		if err := srv.Run(ctx); err != nil {
			log.Printf("[RELAY] [LOCAL] WARNING local DHCP server stopped (%v); the scopes fall back to forwarding", err)
			for {
				cur := r.local.Load()
				if cur == nil || cur.run != run || r.local.CompareAndSwap(cur, nil) {
					break
				}
			}
		}
	}()
	log.Printf("[RELAY] [LOCAL] answering %d scope(s) locally, %d leases loaded", len(serve.Scopes), len(leases))
}

func (r *Relay) stopLocal() {
	cur := r.local.Swap(nil)
	if cur == nil {
		return
	}
	cur.run.cancel()
	<-cur.run.done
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
	if rec := st.Recovery(); rec.Repaired() {
		log.Printf("[RELAY] [LOCAL] WARNING lease store %s: the end of the log was damaged (power loss or crash) and was cut: %s", dir, rec)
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
	if !ls.run.srv.SubmitShared(packet, ci.scope, ls.shares[ci.scope], func(b []byte, d dhcpserver.Dest) { r.deliverLocal(ci, b, d) }) {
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

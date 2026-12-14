// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// serverSpec is one upstream entry in dnsmasq's server= syntax.
type serverSpec struct {
	domains []string     // lower case, no trailing dot; nil = every name; "" = names without a dot
	others  bool         // the domains use the servers for every name
	addr    *net.UDPAddr // nil = the domains are answered here only
	source  string       // local address or interface to send from
}

func parseServer(s string) (serverSpec, error) {
	var out serverSpec
	rest := strings.TrimSpace(s)
	bad := func(why string) (serverSpec, error) { return serverSpec{}, fmt.Errorf("upstream %q: %s", s, why) }
	if strings.HasPrefix(rest, "/") {
		parts := strings.Split(rest[1:], "/")
		if len(parts) < 2 {
			return bad("a domain is not closed with /")
		}
		for _, d := range parts[:len(parts)-1] {
			out.domains = append(out.domains, strings.ToLower(strings.Trim(d, ".")))
		}
		switch rest = parts[len(parts)-1]; rest {
		case "":
			return out, nil
		case "#":
			out.others = true
			return out, nil
		}
	}
	rest, out.source, _ = strings.Cut(rest, "@")
	host, port := rest, "53"
	if h, p, ok := strings.Cut(rest, "#"); ok {
		host, port = strings.Trim(h, "[]"), p
	} else if h, p, err := net.SplitHostPort(rest); err == nil {
		host, port = h, p
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return bad("not an IP address")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return bad("not a port")
	}
	out.addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(n)))
	return out, nil
}

func parseUpstreams(list []string) ([]serverSpec, error) {
	out := make([]serverSpec, 0, len(list))
	for _, s := range list {
		spec, err := parseServer(s)
		if err != nil {
			return nil, err
		}
		out = append(out, spec)
	}
	return out, nil
}

// sourceDialer binds outgoing sockets to a local address or an interface.
func sourceDialer(network, source string) *net.Dialer {
	d := &net.Dialer{}
	if source == "" {
		return d
	}
	if ip := net.ParseIP(source); ip != nil {
		if strings.HasPrefix(network, "tcp") {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: ip}
		}
		return d
	}
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), source) }); err != nil {
			return err
		}
		return serr
	}
	return d
}

// routes says which servers get a name. defaults serve every name without an entry of its own.
type routes struct {
	defaults []*upstreamPool
	domains  map[string][]*upstreamPool // an empty list means: answer here, never forward
}

var activeRoutes atomic.Pointer[routes]

// match returns the servers for qname (lower case, no trailing dot): the longest listed domain wins.
func (r *routes) match(qname string) []*upstreamPool {
	if len(r.domains) == 0 {
		return r.defaults
	}
	if !strings.Contains(qname, ".") {
		if p, ok := r.domains[""]; ok {
			return p
		}
	}
	for d := qname; d != ""; {
		if p, ok := r.domains[d]; ok {
			return p
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return r.defaults
}

func upstreamsFor(qname string) []*upstreamPool {
	r := activeRoutes.Load()
	if r == nil {
		return pools()
	}
	return r.match(strings.TrimSuffix(qname, "."))
}

// applyUpstreams makes the pools match the configuration: a pool whose server is unchanged is kept, new
// ones are opened first, the lists are swapped in one step and the pools that are no longer wanted are closed.
func applyUpstreams(parent context.Context, c *Config) error {
	want, err := parseUpstreams(c.Upstreams)
	if err != nil {
		return err
	}
	old := allPools()
	have := make(map[string]*upstreamPool, len(old))
	for _, p := range old {
		have[p.key()] = p
	}
	used := make(map[string]*upstreamPool)
	var created []*upstreamPool
	next := &routes{domains: map[string][]*upstreamPool{}}
	var others []string
	for _, spec := range want {
		var pool *upstreamPool
		if spec.addr != nil {
			key := poolKey(spec.addr, spec.source)
			switch {
			case used[key] != nil:
				pool = used[key]
			case have[key] != nil:
				pool = have[key]
			default:
				pool, err = newUpstreamPool(spec.addr, spec.source, parent)
				if err != nil {
					for _, n := range created {
						n.close()
					}
					return fmt.Errorf("upstream %s: %w", spec.addr, err)
				}
				created = append(created, pool)
			}
			used[key] = pool
		}
		if spec.domains == nil {
			next.defaults = append(next.defaults, pool)
			continue
		}
		if spec.others {
			others = append(others, spec.domains...)
			continue
		}
		for _, d := range spec.domains {
			if pool != nil {
				next.domains[d] = append(next.domains[d], pool)
			} else if _, ok := next.domains[d]; !ok {
				next.domains[d] = nil
			}
		}
	}
	for _, d := range others {
		next.domains[d] = next.defaults
	}
	upstreamPools.Store(&next.defaults)
	if len(next.domains) == 0 {
		activeRoutes.Store(nil)
	} else {
		activeRoutes.Store(next)
	}
	every := make([]*upstreamPool, 0, len(used))
	for _, p := range used {
		every = append(every, p)
	}
	everyPool.Store(&every)
	list := append([]string{}, c.Upstreams...)
	// An answer of a server that is no longer asked must not be served from the cache, as dnsmasq emptied it.
	if prev := appliedUpstreams.Swap(&list); prev != nil && !slices.Equal(*prev, list) {
		logger.Printf("[CACHE] the DNS servers changed: flushed %d entries", cacheFlushAll())
	}
	rebind := fmt.Sprint(c.RebindProtection, c.RebindAllow)
	if prev := appliedRebind.Swap(&rebind); prev != nil && *prev != rebind {
		logger.Printf("[CACHE] the rebinding protection changed: flushed %d entries", cacheFlushAll())
	}
	for _, p := range old {
		if used[p.key()] != p {
			p.close()
		}
	}
	return nil
}

var everyPool atomic.Pointer[[]*upstreamPool]

var appliedRebind atomic.Pointer[string]

// appliedUpstreams is the configured list the pools were last built from; the daemon reads it from the stats file.
var appliedUpstreams atomic.Pointer[[]string]

// allPools are the pools of every server, default and per domain.
func allPools() []*upstreamPool {
	if p := everyPool.Load(); p != nil {
		return *p
	}
	return nil
}

func poolKey(addr *net.UDPAddr, source string) string { return addr.String() + "@" + source }

func (p *upstreamPool) key() string { return poolKey(p.addr, p.source) }

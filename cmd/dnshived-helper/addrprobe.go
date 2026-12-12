// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"sync"
	"time"

	"dnshived/internal/addrprobe"
	"dnshived/internal/unixsock"
)

// The probe socket is separate from the main helper socket: the relay may use it, and it accepts nothing but
// an address probe on the relay's own networks.
const (
	probeSocketUser  = "dnshived-relay"
	probeMaxConns    = 32
	probeRate        = 50
	probeBurst       = 100
	probeConnTimeout = addrprobe.MaxWait + time.Second
	relayConfigPath  = "/etc/dnshived/relay.json"
	maxRelayConfig   = 16 << 20
)

var probeIfacePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// startProbeSocket opens the probe socket for root and the relay user; without that user there is nothing to
// serve and no socket is opened.
func startProbeSocket(path string) *unixsock.Server {
	u, err := user.Lookup(probeSocketUser)
	if err != nil {
		log.Printf("[HELPER:PROBE] user %s not found; probe socket not opened", probeSocketUser)
		return nil
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		log.Printf("[HELPER:PROBE] user %s has no numeric ids; probe socket not opened", probeSocketUser)
		return nil
	}
	srv, err := unixsock.Listen(path, 0o660, unixsock.Limits{
		MaxConns: probeMaxConns, Deadline: probeConnTimeout, MaxRequest: addrprobe.MaxPacket,
		DrainTimeout: probeConnTimeout, AllowUIDs: []uint32{0, uint32(uid)},
	})
	if err != nil {
		log.Printf("[HELPER:PROBE] WARNING probe socket %s: %v; the relay serves without address checks", path, err)
		return nil
	}
	if err := os.Chown(path, 0, int(gid)); err != nil {
		log.Printf("[HELPER:PROBE] WARNING chown %s: %v; probe socket closed", path, err)
		srv.Close()
		return nil
	}
	lim := &probeLimiter{tokens: probeBurst, last: time.Now()}
	relayIfaces := &relayInterfaces{path: relayConfigPath}
	nets := func(iface string) (*net.Interface, []netip.Prefix, error) {
		if !relayIfaces.has(iface) {
			return nil, nil, errors.New("not one of the relay's client interfaces")
		}
		return interfaceNets(iface)
	}
	go srv.Serve(func(conn net.Conn) { handleProbeConn(conn, lim, nets) }, func(peer unixsock.Peer, err error) {
		log.Printf("[HELPER:PROBE] DENY %s: %v", peer, err)
	})
	log.Printf("[HELPER:PROBE] listening on %s for root and %s", path, probeSocketUser)
	return srv
}

// relayInterfaces is the set of client interfaces in the relay's configuration, re-read when the file changes.
type relayInterfaces struct {
	path  string
	mu    sync.Mutex
	mtime time.Time
	size  int64
	names map[string]bool
}

func (r *relayInterfaces) has(iface string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := os.Stat(r.path)
	if err != nil {
		r.names = nil
		return false
	}
	if r.names == nil || !st.ModTime().Equal(r.mtime) || st.Size() != r.size {
		r.names = readRelayInterfaces(r.path)
		r.mtime, r.size = st.ModTime(), st.Size()
	}
	return r.names[iface]
}

func readRelayInterfaces(path string) map[string]bool {
	f, err := os.Open(path)
	if err != nil {
		return map[string]bool{}
	}
	defer f.Close()
	var cfg struct {
		ClientInterfaces []struct {
			Name string `json:"name"`
		} `json:"client_interfaces"`
	}
	names := map[string]bool{}
	if err := json.NewDecoder(io.LimitReader(f, maxRelayConfig)).Decode(&cfg); err != nil {
		log.Printf("[HELPER:PROBE] WARNING %s unreadable (%v); no interface is allowed for probes", path, err)
		return names
	}
	for _, ci := range cfg.ClientInterfaces {
		names[ci.Name] = true
	}
	return names
}

type probeLimiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (l *probeLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tokens = min(probeBurst, l.tokens+now.Sub(l.last).Seconds()*probeRate)
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// netsFunc returns a relay client interface and its IPv4 networks.
type netsFunc func(iface string) (*net.Interface, []netip.Prefix, error)

func handleProbeConn(conn net.Conn, lim *probeLimiter, nets netsFunc) {
	defer conn.Close()
	var req addrprobe.Request
	dec := json.NewDecoder(io.LimitReader(conn, addrprobe.MaxPacket))
	dec.DisallowUnknownFields()
	var rep addrprobe.Reply
	if err := dec.Decode(&req); err != nil {
		rep.Error = "invalid request"
	} else if now := time.Now(); !lim.allow(now) {
		rep.Error = "rate limited"
	} else {
		rep = probeAddress(req, now, nets, probeRunner)
	}
	_ = json.NewEncoder(conn).Encode(rep)
}

type probeRun func(ctx context.Context, method string, ifi *net.Interface, ip [4]byte) (bool, error)

var probeRunner probeRun = func(ctx context.Context, method string, ifi *net.Interface, ip [4]byte) (bool, error) {
	if method == addrprobe.MethodARP {
		return addrprobe.ARPOn(ctx, ifi, ip)
	}
	return addrprobe.RawICMP(ctx, ip)
}

// probeAddress checks the request and runs the probe. The address must be a host address inside one of the
// interface's own IPv4 networks and not one of the interface's own addresses. The wait counts from received,
// so the checks before the probe do not make the answer late.
func probeAddress(req addrprobe.Request, received time.Time, nets netsFunc, run probeRun) addrprobe.Reply {
	if req.Command != addrprobe.Command {
		return addrprobe.Reply{Error: "unknown command"}
	}
	if req.Method != addrprobe.MethodARP && req.Method != addrprobe.MethodICMP {
		return addrprobe.Reply{Error: "method must be arp or icmp"}
	}
	wait := min(max(time.Duration(req.TimeoutMS)*time.Millisecond, addrprobe.MinWait), addrprobe.MaxWait)
	ctx, cancel := context.WithDeadline(context.Background(), received.Add(wait))
	defer cancel()
	ifi, ip, err := checkProbeTarget(req.Iface, req.IP, nets)
	if err != nil {
		return addrprobe.Reply{Error: err.Error()}
	}
	inUse, err := run(ctx, req.Method, ifi, ip.As4())
	if err != nil {
		return addrprobe.Reply{Error: err.Error()}
	}
	return addrprobe.Reply{OK: true, InUse: inUse}
}

func checkProbeTarget(iface, addr string, nets netsFunc) (*net.Interface, netip.Addr, error) {
	if !probeIfacePattern.MatchString(iface) {
		return nil, netip.Addr{}, errors.New("invalid interface name")
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() {
		return nil, netip.Addr{}, errors.New("address must be IPv4")
	}
	ifi, prefixes, err := nets(iface)
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("interface %s: %w", iface, err)
	}
	for _, p := range prefixes {
		if ip == p.Addr() {
			return nil, netip.Addr{}, errors.New("address is the interface's own")
		}
	}
	for _, p := range prefixes {
		n := p.Masked()
		if !n.Contains(ip) || p.Bits() > 30 {
			continue
		}
		last := broadcastOf(n)
		if ip == n.Addr() || ip == last {
			return nil, netip.Addr{}, errors.New("address is the network or broadcast address")
		}
		return ifi, ip, nil
	}
	return nil, netip.Addr{}, errors.New("address is not on the interface's networks")
}

func broadcastOf(n netip.Prefix) netip.Addr {
	b := n.Addr().As4()
	host := uint32(1)<<(32-n.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func interfaceNets(iface string) (*net.Interface, []netip.Prefix, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().Is4() {
				out = append(out, p)
			}
		}
	}
	return ifi, out, nil
}

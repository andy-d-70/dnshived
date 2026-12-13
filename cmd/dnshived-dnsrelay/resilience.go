package main

import (
	"errors"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxForwardsPerClient = 100
	maxTCPTotal          = 4096
	silentAfter          = 8
	probeEvery           = 5 * time.Second
)

var (
	errUpstreamTimeout = errors.New("timeout")

	forwardWG   sync.WaitGroup
	forwardMu   sync.Mutex
	forwardByIP = map[[16]byte]int{}

	forwardLimitedTotal atomic.Uint64
	forwardShards       = newForwardShards()
)

// Buckets of their own: cached and local answers never touch them.
func newForwardShards() (s [256]*rateShard) {
	for i := range s {
		s[i] = newRateShard()
	}
	return s
}

// forwardAllowed charges one query for the resolver to its client.
func forwardAllowed(ip net.IP) bool {
	rate, burst := conf().ForwardRateLimit, conf().ForwardRateBurst
	v4 := ip.To4()
	if rate <= 0 || v4 == nil {
		return true
	}
	return forwardShards[v4[0]^v4[1]^v4[2]^v4[3]].allow(v4, rate, burst, "host")
}

// paceForward makes a TCP client wait for its resolver allowance instead of dropping the query.
func paceForward(ip net.IP, deadline time.Time) bool {
	for !forwardAllowed(ip) {
		if time.Now().After(deadline) {
			forwardLimitedTotal.Add(1)
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// acquireForward takes one of the overall and one of the client's slots for a query waiting at the resolver.
func acquireForward(ip net.IP) (release func(), ok bool) {
	var key [16]byte
	copy(key[:], ip.To16())
	forwardMu.Lock()
	if forwardByIP[key] >= maxForwardsPerClient {
		forwardMu.Unlock()
		logThrottled("forward_client_limit", "[RATELIMIT] %s has %d queries waiting at the resolver; further ones are dropped", ip, maxForwardsPerClient)
		return nil, false
	}
	forwardByIP[key]++
	forwardMu.Unlock()
	done := func() {
		forwardMu.Lock()
		defer forwardMu.Unlock()
		if forwardByIP[key]--; forwardByIP[key] <= 0 {
			delete(forwardByIP, key)
		}
	}
	if !acquireOutstanding() {
		done()
		return nil, false
	}
	return func() { releaseOutstanding(); done() }, true
}

// orderedPools puts resolvers that stopped answering last, retries one first now and then, and never skips all.
func orderedPools(now time.Time, servers []*upstreamPool) []*upstreamPool {
	list := slices.Clone(servers)
	rank := make(map[*upstreamPool]int, len(list))
	for _, p := range list {
		if p.silent.Load() < silentAfter && p.isHealthy() {
			continue
		}
		last := p.lastProbe.Load()
		if now.UnixNano()-last >= int64(probeEvery) && p.lastProbe.CompareAndSwap(last, now.UnixNano()) {
			continue
		}
		rank[p] = 1
	}
	slices.SortStableFunc(list, func(a, b *upstreamPool) int { return rank[a] - rank[b] })
	return list
}

// paceQuery makes a TCP client wait for its rate limit instead of dropping the query.
func paceQuery(ip net.IP, acl *resolvedACL, deadline time.Time) bool {
	if acl == nil || ip == nil || acl.rateLimit <= 0 {
		return true
	}
	for !isAllowed(ip, acl.rateLimit, acl.rateBurst, acl.rateLimitScope) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// recoverQuery keeps one bad query from ending the service for every client.
func recoverQuery() {
	if r := recover(); r != nil {
		droppedTotal.Add(1)
		logThrottled("query_panic", "[PANIC] query dropped: %v\n%s", r, debug.Stack())
	}
}

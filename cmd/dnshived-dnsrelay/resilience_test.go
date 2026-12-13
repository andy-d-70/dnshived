package main

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func testQuery(id uint16, label string) []byte {
	q := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, byte(len(label))}
	q = append(q, label...)
	return append(q, 0, 0, 1, 0, 1)
}

func listenLocal(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatalf("ListenUDP %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func usePool(t *testing.T, addr *net.UDPAddr) *upstreamPool {
	t.Helper()
	p, err := newUpstreamPool(addr, "", 4, context.Background())
	if err != nil {
		t.Fatalf("newUpstreamPool: %v", err)
	}
	old := upstreamPools.Load()
	upstreamPools.Store(&[]*upstreamPool{p})
	t.Cleanup(func() { forwardWG.Wait(); upstreamPools.Store(old); p.close() })
	return p
}

func TestSlowResolverDoesNotStallTheCaller(t *testing.T) {
	silent := listenLocal(t, "127.0.0.1")
	usePool(t, silent.LocalAddr().(*net.UDPAddr))
	setCfg(t, func(c *Config) { c.Timeout = Duration(time.Second) })
	srv, cli := listenLocal(t, "127.0.0.1"), listenLocal(t, "127.0.0.1")
	from := cli.LocalAddr().(*net.UDPAddr)

	start := time.Now()
	for i := 0; i < 3*maxForwardsPerClient; i++ {
		processUDPQuery(srv, testQuery(uint16(i), "slow"), from, nil)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("300 queries to a silent resolver held the caller for %v", d)
	}
	forwardMu.Lock()
	waiting := forwardByIP[[16]byte(from.IP.To16())]
	forwardMu.Unlock()
	if waiting != maxForwardsPerClient {
		t.Errorf("client has %d queries waiting, want the cap %d", waiting, maxForwardsPerClient)
	}
	other := &net.UDPAddr{IP: net.ParseIP("127.0.0.9"), Port: 9}
	release, ok := acquireForward(other.IP)
	if !ok {
		t.Fatal("another client must still get a slot")
	}
	release()
}

func TestTimeoutsDoNotSwitchForwardingOff(t *testing.T) {
	silent := listenLocal(t, "127.0.0.1")
	p := usePool(t, silent.LocalAddr().(*net.UDPAddr))
	for i := 0; i < 20; i++ {
		if _, _, err := p.query(testQuery(uint16(i), "dead"), time.Millisecond); err == nil {
			t.Fatal("expected a timeout")
		}
	}
	if !p.isHealthy() {
		t.Error("timeouts must not mark the sockets dead")
	}
	if got := orderedPools(time.Now(), pools()); len(got) != 1 {
		t.Errorf("the only resolver must still be tried, got %d", len(got))
	}
}

func TestSocketSurvivesRefusedResolver(t *testing.T) {
	gone := listenLocal(t, "127.0.0.1")
	addr := gone.LocalAddr().(*net.UDPAddr)
	gone.Close()
	p := usePool(t, addr)
	for i := 0; i < 30; i++ {
		_, _, _ = p.query(testQuery(uint16(i), "a"), 20*time.Millisecond)
	}

	back, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Skipf("port taken meanwhile: %v", err)
	}
	defer back.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := back.ReadFromUDP(buf)
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(buf[2:], 0x8180)
			_, _ = back.WriteToUDP(buf[:n], from)
		}
	}()
	if _, _, err := p.query(testQuery(7, "a"), time.Second); err != nil {
		t.Fatalf("forwarding did not recover after the resolver came back: %v", err)
	}
}

func TestSilentResolverIsTriedAfterTheAnsweringOne(t *testing.T) {
	a, b := &upstreamPool{}, &upstreamPool{}
	for _, p := range []*upstreamPool{a, b} {
		c := &upstreamClient{}
		c.healthy.Store(true)
		p.clients = []*upstreamClient{c}
	}
	a.silent.Store(silentAfter)
	old := upstreamPools.Load()
	upstreamPools.Store(&[]*upstreamPool{a, b})
	defer upstreamPools.Store(old)
	now := time.Now()
	if got := orderedPools(now, pools()); got[0] != a {
		t.Error("a silent resolver gets one probe first")
	}
	if got := orderedPools(now, pools()); got[0] != b || got[1] != a {
		t.Error("between probes the answering resolver comes first and none is dropped")
	}
}

func TestFloodingClientDoesNotUseUpTheNetworkAllowance(t *testing.T) {
	srv := listenLocal(t, "127.0.0.1")
	sock := &addrSocket{udpConn: srv, ifIndex: 9999}
	sock.ifInfo.Store(&ifaceInfo{name: "test", acl: &resolvedACL{rateLimit: 1, rateBurst: 5,
		interfaceRateLimit: 1, interfaceRateBurst: 20, rateLimitScope: "host"}})
	old := jobs
	jobs = make(chan udpJob, 256)
	udpReaderWG.Add(1)
	done := make(chan struct{})
	go func() { udpReadLoopForSocket(sock); close(done) }()
	t.Cleanup(func() { srv.Close(); <-done; jobs = old })

	flood, quiet := listenLocal(t, "127.0.0.2"), listenLocal(t, "127.0.0.3")
	to := srv.LocalAddr().(*net.UDPAddr)
	for i := 0; i < 100; i++ {
		_, _ = flood.WriteToUDP(testQuery(uint16(i), "f"), to)
	}
	_, _ = quiet.WriteToUDP(testQuery(1, "q"), to)
	deadline := time.After(2 * time.Second)
	for {
		select {
		case j := <-jobs:
			if j.client.IP.Equal(net.ParseIP("127.0.0.3")) {
				return
			}
		case <-deadline:
			t.Fatal("the quiet client's query was dropped")
		}
	}
}

func TestRecoverQuery(t *testing.T) {
	func() {
		defer recoverQuery()
		panic("boom")
	}()
}

func TestForwardLimitCountsOnlyTheResolver(t *testing.T) {
	silent := listenLocal(t, "127.0.0.1")
	usePool(t, silent.LocalAddr().(*net.UDPAddr))
	setCfg(t, func(c *Config) {
		c.Timeout = Duration(50 * time.Millisecond)
		c.ForwardRateLimit, c.ForwardRateBurst = 1, 3
	})
	srv := listenLocal(t, "127.0.0.1")
	from := &net.UDPAddr{IP: net.ParseIP("127.0.0.7"), Port: 9}

	before := forwardLimitedTotal.Load()
	for i := range 5 {
		processUDPQuery(srv, testQuery(uint16(i), "uncached"), from, nil)
	}
	if got := forwardLimitedTotal.Load() - before; got != 2 {
		t.Errorf("limited %d of 5 queries, want 2 beyond the burst of 3", got)
	}
	if !forwardAllowed(net.ParseIP("127.0.0.8")) {
		t.Error("another client has its own allowance")
	}

	cached := testQuery(7, "cached")
	resp := append([]byte(nil), cached...)
	resp[2] |= 0x80
	raw, _ := parseRawQName(cached)
	cacheSet(cacheKey{qnameRaw: string(raw), qtype: 1, qclass: 1}, resp, 60)
	before = forwardLimitedTotal.Load()
	for range 20 {
		processUDPQuery(srv, cached, from, nil)
	}
	if got := forwardLimitedTotal.Load() - before; got != 0 {
		t.Errorf("cached answers must not be limited, %d were", got)
	}
}

func TestForwardLimitDefaults(t *testing.T) {
	tests := []struct {
		name        string
		json        string
		rate, burst int
	}{
		{"unset", `{"upstreams":["127.0.0.1"]}`, 100, 500},
		{"own value", `{"upstreams":["127.0.0.1"],"forward_rate_limit": 40}`, 40, 200},
		{"off", `{"upstreams":["127.0.0.1"],"forward_rate_limit": -1}`, -1, -5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := parseConfig([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			if c.ForwardRateLimit != tt.rate || c.ForwardRateBurst != tt.burst {
				t.Errorf("got %d/%d, want %d/%d", c.ForwardRateLimit, c.ForwardRateBurst, tt.rate, tt.burst)
			}
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func localScope() *dhcpserver.Scope {
	return &dhcpserver.Scope{
		Subnet: netip.MustParsePrefix("192.168.10.0/24"), ServerID: netip.MustParseAddr("192.168.10.1"),
		RangeStart: netip.MustParseAddr("192.168.10.100"), RangeEnd: netip.MustParseAddr("192.168.10.110"),
		Routers: []netip.Addr{netip.MustParseAddr("192.168.10.254")}, Probe: dhcpserver.ProbeOff,
	}
}

func newLocalRelay(t *testing.T, serveDir string, serve *dhcpserver.Scope) (*Relay, *fakeUDPConn, *clientInterface, Config) {
	t.Helper()
	silenceLog(t)
	cfg := Config{
		ServerAddr: "127.0.0.21:67",
		ServeDir:   serveDir,
		ClientInterfaces: []ClientInterfaceConfig{
			{Name: "ens19.42", GIAddr: "192.168.10.22", ServerIdentifier: "192.168.10.1", Scope: "office", Serve: serve},
		},
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	serverConn := newFakeUDPConn()
	r.setServerConn(serverConn)
	openTestGates(r)
	ci := r.clientIfaces[0]
	ci.conn = newFakeUDPConn()
	ci.reply = newFakeUDPConn()
	t.Cleanup(func() { r.stopLocal(); r.closeLeaseStore() })
	return r, serverConn, ci, cfg
}

func clientPacket(t *testing.T, mt dhcpserver.MessageType, opts map[uint8][]byte) []byte {
	t.Helper()
	p := &dhcpserver.Packet{Op: 1, HType: 1, HLen: 6, XID: 0xabcd, Options: map[uint8][]byte{53: {byte(mt)}}}
	copy(p.CHAddr[:], []byte{0xaa, 0xbb, 0xcc, 0, 0, 7})
	for c, v := range opts {
		p.Options[c] = v
	}
	b, err := dhcpserver.Encode(p, 1500)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitWrite(t *testing.T, c *fakeUDPConn, n int) fakeWrite {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		got := len(c.writes)
		c.mu.Unlock()
		if got >= n {
			w, _ := c.lastWrite()
			return w
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no reply %d on the VLAN socket", n)
	return fakeWrite{}
}

func TestRelay_LocalServing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "serve")
	r, serverConn, ci, cfg := newLocalRelay(t, dir, localScope())
	r.applyLocal(cfg)
	if r.local.Load() == nil {
		t.Fatal("local serving did not start")
	}
	if r.local.Load().shares[ci.scope] == nil {
		t.Fatal("every locally served scope gets its own share of the server queue")
	}
	from := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), from)
	w := waitWrite(t, ci.conn.(*fakeUDPConn), 1)
	off, err := dhcpserver.Decode(w.data)
	if err != nil || off.MessageType() != dhcpserver.Offer {
		t.Fatalf("offer: %v type %d", err, off.MessageType())
	}
	if net.IP(off.Options[54]).String() != "192.168.10.1" || !w.addr.IP.Equal(net.IPv4bcast) {
		t.Fatalf("server id %v to %v: the VIP answers, broadcast to a client without an address", net.IP(off.Options[54]), w.addr)
	}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Request, map[uint8][]byte{54: {192, 168, 10, 1}, 50: off.YIAddr[:]}), from)
	w = waitWrite(t, ci.conn.(*fakeUDPConn), 2)
	ack, _ := dhcpserver.Decode(w.data)
	if ack.MessageType() != dhcpserver.Ack || ack.YIAddr != off.YIAddr {
		t.Fatalf("ack type %d for %v", ack.MessageType(), ack.YIAddr)
	}
	leases, err := r.leaseStore.Leases()
	if err != nil || len(leases) != 1 {
		t.Fatalf("lease store: %v %v", leases, err)
	}
	if _, forwarded := serverConn.lastWrite(); forwarded {
		t.Fatal("a locally served scope must not be forwarded to the central server")
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("serve dir must be owner-only: %v %v", st.Mode().Perm(), err)
	}
}

func TestRelay_LocalServingFallsBackToForwarding(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, serverConn, ci, cfg := newLocalRelay(t, blocker, localScope())
	r.applyLocal(cfg)
	if r.local.Load() != nil {
		t.Fatal("without a usable lease store local serving must not start")
	}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	if _, ok := serverConn.lastWrite(); !ok {
		t.Fatal("the scope must keep forwarding to the central server")
	}
}

func TestRelay_LocalReplyRechecksGate(t *testing.T) {
	r, _, ci, cfg := newLocalRelay(t, filepath.Join(t.TempDir(), "serve"), localScope())
	r.applyLocal(cfg)
	r.gates.revoke(ci.gate.name, "test", time.Now())
	r.deliverLocal(ci, []byte("reply"), dhcpserver.Dest{IP: [4]byte{255, 255, 255, 255}, Port: 68})
	if _, ok := ci.conn.(*fakeUDPConn).lastWrite(); ok {
		t.Fatal("a reply must not leave once the gate is closed")
	}
}

func TestRelay_LocalServingFollowsConfig(t *testing.T) {
	r, serverConn, ci, cfg := newLocalRelay(t, filepath.Join(t.TempDir(), "serve"), localScope())
	r.applyLocal(cfg)
	first := r.local.Load()
	r.applyLocal(cfg)
	if r.local.Load() != first {
		t.Fatal("an unchanged serve set must not restart the server")
	}
	cfg.ClientInterfaces[0].Serve = nil
	r.applyLocal(cfg)
	if r.local.Load() != nil {
		t.Fatal("removing the switch stops local serving")
	}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	if _, ok := serverConn.lastWrite(); !ok {
		t.Fatal("after the switch is removed the scope forwards again")
	}
}

func TestConfig_ServeValidated(t *testing.T) {
	bad := localScope()
	bad.RangeEnd = netip.MustParseAddr("10.0.0.1")
	cfg := Config{ServerAddr: "127.0.0.21:67", ClientInterfaces: []ClientInterfaceConfig{
		{Name: "ens19.42", GIAddr: "192.168.10.22", Scope: "office", Serve: bad},
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("an invalid serve scope must be refused")
	}
}

func syncCall(t *testing.T, path string, in dhcpserver.ExchangeIn) LeaseSyncReply {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(conn).Encode(LeaseSyncRequest{Command: "sync", In: in}); err != nil {
		t.Fatal(err)
	}
	var resp LeaseSyncReply
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRelay_LeaseSyncSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the socket admits root and the dnshived user only")
	}
	dir := t.TempDir()
	r, _, ci, cfg := newLocalRelay(t, filepath.Join(dir, "serve"), localScope())
	cfg.LeaseSocket = filepath.Join(dir, "run", "leases.sock")
	r.applyLeaseSocket(cfg)
	t.Cleanup(func() {
		if r.leaseSock != nil {
			r.leaseSock.Close()
		}
	})
	if resp := syncCall(t, cfg.LeaseSocket, dhcpserver.ExchangeIn{}); !resp.OK || resp.Active {
		t.Fatalf("without local serving the relay answers inactive: %+v", resp)
	}
	r.applyLocal(cfg)
	from := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), from)
	off, _ := dhcpserver.Decode(waitWrite(t, ci.conn.(*fakeUDPConn), 1).data)
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Request, map[uint8][]byte{54: {192, 168, 10, 1}, 50: off.YIAddr[:]}), from)
	waitWrite(t, ci.conn.(*fakeUDPConn), 2)
	resp := syncCall(t, cfg.LeaseSocket, dhcpserver.ExchangeIn{Head: 3})
	if !resp.OK || !resp.Active || len(resp.Out.Outbox) != 1 || resp.Out.Have != 3 {
		t.Fatalf("the local lease must be offered to the cluster: %+v", resp)
	}
	resp = syncCall(t, cfg.LeaseSocket, dhcpserver.ExchangeIn{Accepted: []dnsstore.ID{resp.Out.Outbox[0].ID}, Head: 4})
	if len(resp.Out.Outbox) != 0 || resp.Out.Have != 4 {
		t.Fatalf("after the ack nothing is pending: %+v", resp)
	}
}

func secondScope() *dhcpserver.Scope {
	s := localScope()
	s.Subnet, s.ServerID = netip.MustParsePrefix("192.168.20.0/24"), netip.MustParseAddr("192.168.20.1")
	s.RangeStart, s.RangeEnd = netip.MustParseAddr("192.168.20.100"), netip.MustParseAddr("192.168.20.110")
	s.Routers = []netip.Addr{netip.MustParseAddr("192.168.20.254")}
	return s
}

func TestRelay_LocalServingAddsScopeWithoutRestart(t *testing.T) {
	r, _, ci, cfg := newLocalRelay(t, filepath.Join(t.TempDir(), "serve"), localScope())
	r.applyLocal(cfg)
	first := r.local.Load()
	from := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Discover, nil), from)
	off, _ := dhcpserver.Decode(waitWrite(t, ci.conn.(*fakeUDPConn), 1).data)
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Request, map[uint8][]byte{54: {192, 168, 10, 1}, 50: off.YIAddr[:]}), from)
	waitWrite(t, ci.conn.(*fakeUDPConn), 2)

	cfg.ClientInterfaces = append(cfg.ClientInterfaces, ClientInterfaceConfig{Name: "ens19.43", GIAddr: "192.168.20.22", ServerIdentifier: "192.168.20.1", Scope: "lab", Serve: secondScope()})
	r.applyLocal(cfg)
	now := r.local.Load()
	if now == nil || now.run != first.run || !now.scopes["lab"] || !now.scopes["office"] {
		t.Fatalf("adding a scope reconfigures the running server: %+v", now)
	}
	r.handleClientRequest(ci, clientPacket(t, dhcpserver.Request, map[uint8][]byte{50: off.YIAddr[:]}), from)
	ack, _ := dhcpserver.Decode(waitWrite(t, ci.conn.(*fakeUDPConn), 3).data)
	if ack.MessageType() != dhcpserver.Ack || ack.YIAddr != off.YIAddr {
		t.Fatalf("the existing client keeps its address across the change: type %d %v", ack.MessageType(), ack.YIAddr)
	}
}

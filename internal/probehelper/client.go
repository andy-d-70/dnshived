// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package probehelper

import (
	"dnshived/internal/addrprobe"
	"dnshived/internal/vlanseen"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// Request matches dnshived-probe-helper's expected input.
type Request struct {
	Command string `json:"command"`
	Content []byte `json:"content,omitempty"`
	Parent  string `json:"parent,omitempty"`
	VLANID  int    `json:"vlan_id,omitempty"`
	Addr    string `json:"addr,omitempty"`
	// Unit/Lines (journal-tail only).
	Unit  string `json:"unit,omitempty"`
	Lines int    `json:"lines,omitempty"`
	// Addrs (arp-check only).
	Addrs   []string `json:"addrs,omitempty"`
	Network string   `json:"network,omitempty"`
	// MAC and Params (dhcp-discover only).
	MAC    string `json:"mac,omitempty"`
	Params []byte `json:"params,omitempty"`
}

// Response matches dnshived-probe-helper's output.
type Response struct {
	OK           bool     `json:"ok"`
	Error        string   `json:"error,omitempty"`
	Throttled    bool     `json:"throttled,omitempty"`
	JournalLines []string `json:"journal_lines,omitempty"`
	// VLANsSeen answers vlans-seen.
	VLANsSeen []vlanseen.Seen  `json:"vlans_seen,omitempty"`
	InUse     []string         `json:"in_use,omitempty"`
	Offers    []DHCPOffer      `json:"offers,omitempty"`
	Hosts     []addrprobe.Host `json:"hosts,omitempty"`
}

// DHCPOffer is one server's answer to dhcp-discover.
type DHCPOffer struct {
	Server  string           `json:"server"`
	Offered string           `json:"offered"`
	Options map[uint8][]byte `json:"options"`
}

// Client communicates with dnshived-probe-helper over a Unix socket.
type Client struct {
	socketPath string
	timeout    time.Duration
}

// NewClient creates a probehelper client.
func NewClient(socketPath string) *Client {
	return &Client{socketPath: socketPath, timeout: 5 * time.Second}
}

// RestartSelf restarts dnshived-probe.service itself, on an operator's
// explicit request.
func (c *Client) RestartSelf() (throttled bool, err error) {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return false, fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.timeout))

	if err := json.NewEncoder(conn).Encode(Request{Command: "restart-self"}); err != nil {
		return false, fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return false, fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return false, fmt.Errorf("probehelper: %s", resp.Error)
	}
	return resp.Throttled, nil
}

// GetJournalTail returns the last `lines` journal lines for one of this
// probe host's own units (dnshived-probe.service,
// dnshived-probe-helper.service).
func (c *Client) GetJournalTail(unit string, lines int) ([]string, error) {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return nil, fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.timeout))

	if err := json.NewEncoder(conn).Encode(Request{Command: "journal-tail", Unit: unit, Lines: lines}); err != nil {
		return nil, fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("probehelper: %s", resp.Error)
	}
	return resp.JournalLines, nil
}

// WriteConfig writes content to the probe helper's one hardcoded target,
// /etc/dnshived/probe.json.
func (c *Client) WriteConfig(content []byte) error {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.timeout))

	if err := json.NewEncoder(conn).Encode(Request{Command: "write-config", Content: content}); err != nil {
		return fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("probehelper: %s", resp.Error)
	}
	return nil
}

// StopCoreDaemons stops+disables dnshived.service/dnshived-helper.service
// on this same host.
func (c *Client) StopCoreDaemons() error {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.timeout))

	if err := json.NewEncoder(conn).Encode(Request{Command: "stop-core-daemons"}); err != nil {
		return fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("probehelper: %s", resp.Error)
	}
	return nil
}

// CreateInterface creates a VLAN sub-interface (parent.vlanID) and assigns
// it addr (CIDR).
func (c *Client) CreateInterface(parent string, vlanID int, addr string) error {
	return c.doInterfaceCmd(Request{Command: "create-interface", Parent: parent, VLANID: vlanID, Addr: addr})
}

// DeleteInterface tears down a VLAN sub-interface previously created by
// CreateInterface.
func (c *Client) DeleteInterface(parent string, vlanID int, addr string) error {
	return c.doInterfaceCmd(Request{Command: "delete-interface", Parent: parent, VLANID: vlanID, Addr: addr})
}

func (c *Client) doInterfaceCmd(req Request) error {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.timeout))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("probehelper: %s", resp.Error)
	}
	return nil
}

func (c *Client) Decommission() error {
	conn, err := net.DialTimeout("unix", c.socketPath, 15*time.Second)
	if err != nil {
		return fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	if err := json.NewEncoder(conn).Encode(Request{Command: "decommission"}); err != nil {
		return fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("probehelper: %s", resp.Error)
	}
	return nil
}

// GetVLANsSeen returns the VLANs the helper has seen on the trunk interfaces so far. The helper listens only; it
// sends nothing.
func (c *Client) GetVLANsSeen() ([]vlanseen.Seen, error) {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return nil, fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.timeout))
	if err := json.NewEncoder(conn).Encode(Request{Command: "vlans-seen"}); err != nil {
		return nil, fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("probehelper: %s", resp.Error)
	}
	return resp.VLANsSeen, nil
}

// ARPCheck returns those of addrs that a host on parent.vlanID answers for.
func (c *Client) ARPCheck(parent string, vlanID int, addrs []string) ([]string, error) {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return nil, fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, fmt.Errorf("probehelper deadline: %w", err)
	}
	if err := json.NewEncoder(conn).Encode(Request{Command: "arp-check", Parent: parent, VLANID: vlanID, Addrs: addrs}); err != nil {
		return nil, fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("probehelper: %s", resp.Error)
	}
	return resp.InUse, nil
}

// ARPSweep lists the hosts answering on parent.vlanID in network; source is the optional sender address.
func (c *Client) ARPSweep(parent string, vlanID int, network, source string) ([]addrprobe.Host, error) {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return nil, fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(70 * time.Second)); err != nil {
		return nil, fmt.Errorf("probehelper deadline: %w", err)
	}
	if err := json.NewEncoder(conn).Encode(Request{Command: "arp-sweep", Parent: parent, VLANID: vlanID, Network: network, Addr: source}); err != nil {
		return nil, fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("probehelper: %s", resp.Error)
	}
	return resp.Hosts, nil
}

// DHCPDiscover sends one DHCPDISCOVER on parent.vlanID and returns one offer per answering server.
func (c *Client) DHCPDiscover(parent string, vlanID int, mac string, params []byte) ([]DHCPOffer, error) {
	conn, err := net.DialTimeout("unix", c.socketPath, c.timeout)
	if err != nil {
		return nil, fmt.Errorf("probehelper connect: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(c.timeout + 7*time.Second)); err != nil {
		return nil, fmt.Errorf("probehelper deadline: %w", err)
	}
	if err := json.NewEncoder(conn).Encode(Request{Command: "dhcp-discover", Parent: parent, VLANID: vlanID, MAC: mac, Params: params}); err != nil {
		return nil, fmt.Errorf("probehelper send: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("probehelper recv: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("probehelper: %s", resp.Error)
	}
	return resp.Offers, nil
}

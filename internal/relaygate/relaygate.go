// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package relaygate is the daemon's client for the DHCP relay's gate socket:
// the PSK, authorize with the held witness tokens, and revoke. One request per connection.
package relaygate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// DefaultPath is the gate socket of the relay on a standard install.
const DefaultPath = "/run/dnshived-relay/relay-gate.sock"

const callTimeout = 5 * time.Second

// Client sends commands to one relay's gate socket.
type Client struct {
	Path string
}

// Available reports whether a relay's gate socket exists on this node. A node without a relay (or with the
// old one) has none, so no scope can be opened on that node.
func (c *Client) Available() bool {
	_, err := os.Stat(c.Path)
	return err == nil
}

type request struct {
	Command      string            `json:"command"`
	Scope        string            `json:"scope,omitempty"`
	Incarnation  uint64            `json:"incarnation"`
	Tokens       []json.RawMessage `json:"tokens,omitempty"`
	Quorum       int               `json:"quorum,omitempty"`
	QuorumReason string            `json:"quorum_reason,omitempty"`
	PSK          string            `json:"psk,omitempty"`
}

type reply struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Deadline string `json:"deadline,omitempty"`
}

func (c *Client) call(req request) (reply, error) {
	conn, err := net.DialTimeout("unix", c.Path, callTimeout)
	if err != nil {
		return reply{}, fmt.Errorf("relay gate socket: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(callTimeout))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return reply{}, fmt.Errorf("relay gate socket: send: %w", err)
	}
	var resp reply
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return reply{}, fmt.Errorf("relay gate socket: reply: %w", err)
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// SetPSK gives the relay the cluster PSK. It is kept in the relay's memory only.
func (c *Client) SetPSK(psk string) error {
	_, err := c.call(request{Command: "set-psk", PSK: psk})
	return err
}

// Authorize opens scope on the relay until a quorum of the tokens' expiries has passed, minus the relay's margin. It returns the
// deadline the relay set. A quorum above 0 lowers the number of distinct arbiters the relay requires (never below 1,
// never above its configured majority); reason is logged by the relay.
func (c *Client) Authorize(scope string, incarnation uint64, tokens []json.RawMessage, quorum int, reason string) (string, error) {
	resp, err := c.call(request{Command: "authorize", Scope: scope, Incarnation: incarnation, Tokens: tokens, Quorum: quorum, QuorumReason: reason})
	return resp.Deadline, err
}

// Revoke closes scope at once.
func (c *Client) Revoke(scope string) error {
	_, err := c.call(request{Command: "revoke", Scope: scope})
	return err
}

// RevokeAll closes every scope.
func (c *Client) RevokeAll() error {
	_, err := c.call(request{Command: "revoke-all"})
	return err
}

// ShadowView is the part of a VLAN's shadow comparison the cutover check reads.
type ShadowView struct {
	Compared       uint64     `json:"compared"`
	Streak         uint64     `json:"streak"`
	LastDifference *time.Time `json:"last_difference,omitempty"`
}

// Version asks the running relay which version it is.
func (c *Client) Version() (string, error) {
	conn, err := net.DialTimeout("unix", c.Path, callTimeout)
	if err != nil {
		return "", fmt.Errorf("relay gate socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(callTimeout))
	if err := json.NewEncoder(conn).Encode(request{Command: "status"}); err != nil {
		return "", fmt.Errorf("relay gate socket: send: %w", err)
	}
	var resp struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(conn, maxStatusReply)).Decode(&resp); err != nil {
		return "", fmt.Errorf("relay gate socket: reply: %w", err)
	}
	if !resp.OK {
		return "", errors.New(resp.Error)
	}
	return resp.Version, nil
}

// Status returns the running relay's whole status reply.
func (c *Client) Status() (json.RawMessage, error) {
	conn, err := net.DialTimeout("unix", c.Path, callTimeout)
	if err != nil {
		return nil, fmt.Errorf("relay gate socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(callTimeout))
	if err := json.NewEncoder(conn).Encode(request{Command: "status"}); err != nil {
		return nil, fmt.Errorf("relay gate socket: send: %w", err)
	}
	var raw json.RawMessage
	if err := json.NewDecoder(io.LimitReader(conn, maxStatusReply)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("relay gate socket: reply: %w", err)
	}
	return raw, nil
}

// Shadows asks the relay for its status and returns the shadow comparison per client interface.
func (c *Client) Shadows() (map[string]ShadowView, error) {
	conn, err := net.DialTimeout("unix", c.Path, callTimeout)
	if err != nil {
		return nil, fmt.Errorf("relay gate socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(callTimeout))
	if err := json.NewEncoder(conn).Encode(request{Command: "status"}); err != nil {
		return nil, fmt.Errorf("relay gate socket: send: %w", err)
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		VLANs map[string]struct {
			Shadow *ShadowView `json:"shadow"`
		} `json:"vlans"`
	}
	if err := json.NewDecoder(io.LimitReader(conn, maxStatusReply)).Decode(&resp); err != nil {
		return nil, fmt.Errorf("relay gate socket: reply: %w", err)
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	out := make(map[string]ShadowView, len(resp.VLANs))
	for name, v := range resp.VLANs {
		if v.Shadow != nil {
			out[name] = *v.Shadow
		}
	}
	return out, nil
}

const maxStatusReply = 16 << 20

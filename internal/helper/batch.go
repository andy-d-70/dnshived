// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package helper

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxBatchItems is the most interfaces the helper takes in one request.
const MaxBatchItems = 64

// batchTimeout covers a batch whose items all take the helper's one-by-one path on a loaded node.
const batchTimeout = 30 * time.Second

// ErrUnsupported means the running helper is older than the command.
var ErrUnsupported = errors.New("helper: command not supported by the running helper")

// InterfaceItem is one scope's interface in a batch request.
type InterfaceItem struct {
	Scope  string `json:"scope"`
	Parent string `json:"parent"`
	VLANID int    `json:"vlan_id"`
	VIP    string `json:"vip,omitempty"`
	NodeIP string `json:"node_ip,omitempty"`
}

// CreateInterfaces is CreateInterface for up to MaxBatchItems scopes; it returns one error (or nil) per item.
func (c *Client) CreateInterfaces(items []InterfaceItem) ([]error, error) {
	return c.batch("create-interfaces", items)
}

// DeleteInterfaces is DeleteInterface for up to MaxBatchItems scopes; it returns one error (or nil) per item.
func (c *Client) DeleteInterfaces(items []InterfaceItem) ([]error, error) {
	return c.batch("delete-interfaces", items)
}

func (c *Client) batch(command string, items []InterfaceItem) ([]error, error) {
	resp, err := c.roundTripWithin(Request{Command: command, Items: items}, batchTimeout)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		if strings.HasPrefix(resp.Error, "unknown command") {
			return nil, ErrUnsupported
		}
		return nil, fmt.Errorf("helper: %s", resp.Error)
	}
	if len(resp.Results) != len(items) {
		return nil, fmt.Errorf("helper: %d results for %d interfaces", len(resp.Results), len(items))
	}
	errs := make([]error, len(items))
	for i, msg := range resp.Results {
		if msg != "" {
			errs[i] = fmt.Errorf("helper: %s", msg)
		}
	}
	return errs, nil
}

// DHCPHeard reports for up to MaxBatchItems scopes whether another cluster server answers DHCP on their network.
func (c *Client) DHCPHeard(mac string, items []InterfaceItem) ([]bool, error) {
	resp, err := c.roundTripWithin(Request{Command: "dhcp-heard", MAC: mac, Items: items}, batchTimeout)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		if strings.HasPrefix(resp.Error, "unknown command") {
			return nil, ErrUnsupported
		}
		return nil, fmt.Errorf("helper: %s", resp.Error)
	}
	if len(resp.Results) != len(items) {
		return nil, fmt.Errorf("helper: %d results for %d interfaces", len(resp.Results), len(items))
	}
	heard := make([]bool, len(items))
	var errs []error
	for i, msg := range resp.Results {
		heard[i] = msg == "heard"
		if msg != "" && !heard[i] {
			errs = append(errs, fmt.Errorf("%s: %s", items[i].Scope, msg))
		}
	}
	return heard, errors.Join(errs...)
}

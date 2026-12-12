// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const sampleConfig = `{"scopes":[{
  "name":"office","subnet":"10.0.10.0/24","range_start":"10.0.10.100","range_end":"10.0.10.110",
  "server_id":"10.0.10.1","routers":["10.0.10.1"],"dns_servers":["10.0.10.1"],"domain":"office.lan",
  "authoritative":true,"probe":"off",
  "reservations":[
    {"mac":"AA:BB:CC:00:00:01","ip":"10.0.10.50","lease_time":"24h"},
    {"client_id":"01AABBCC000002","ip":"10.0.10.51"}],
  "options":[{"code":42,"hex":"0a000001"}]}]}`

func testConfig(t *testing.T) *Config {
	t.Helper()
	c, err := LoadConfig(strings.NewReader(sampleConfig))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoadConfig(t *testing.T) {
	c := testConfig(t)
	s := c.Scopes[0]
	if time.Duration(s.LeaseTime) != DefaultLeaseTime || time.Duration(s.MinLease) != DefaultMinLease || time.Duration(s.MaxLease) != DefaultMaxLease {
		t.Fatalf("lease defaults not filled: %v %v %v", s.LeaseTime, s.MinLease, s.MaxLease)
	}
	if s.Reservations[0].MAC != "aa:bb:cc:00:00:01" || s.Reservations[1].ClientID != "01aabbcc000002" {
		t.Fatalf("reservation keys not normalised: %q %q", s.Reservations[0].MAC, s.Reservations[1].ClientID)
	}
	if _, err := LoadConfig(strings.NewReader(`{"scopes":[],"extra":1}`)); !errors.Is(err, ErrConfig) {
		t.Fatalf("unknown field: err = %v", err)
	}
}

func TestConfig_Validate(t *testing.T) {
	valid := func() Scope {
		return Scope{Name: "s", Subnet: netip.MustParsePrefix("10.1.0.0/24"),
			RangeStart: netip.MustParseAddr("10.1.0.10"), RangeEnd: netip.MustParseAddr("10.1.0.20"),
			ServerID: netip.MustParseAddr("10.1.0.1")}
	}
	tests := []struct {
		name   string
		mutate func(c *Config)
	}{
		{name: "no scopes", mutate: func(c *Config) { c.Scopes = nil }},
		{name: "empty name", mutate: func(c *Config) { c.Scopes[0].Name = "" }},
		{name: "IPv6 subnet", mutate: func(c *Config) { c.Scopes[0].Subnet = netip.MustParsePrefix("fd00::/64") }},
		{name: "subnet /31", mutate: func(c *Config) { c.Scopes[0].Subnet = netip.MustParsePrefix("10.1.0.0/31") }},
		{name: "range outside subnet", mutate: func(c *Config) { c.Scopes[0].RangeEnd = netip.MustParseAddr("10.2.0.1") }},
		{name: "range reversed", mutate: func(c *Config) {
			c.Scopes[0].RangeStart, c.Scopes[0].RangeEnd = c.Scopes[0].RangeEnd, c.Scopes[0].RangeStart
		}},
		{name: "no server id", mutate: func(c *Config) { c.Scopes[0].ServerID = netip.Addr{} }},
		{name: "min lease below floor", mutate: func(c *Config) { c.Scopes[0].MinLease = Duration(30 * time.Second) }},
		{name: "lease above max", mutate: func(c *Config) { c.Scopes[0].LeaseTime = Duration(30 * 24 * time.Hour) }},
		{name: "reservation lease outside limits", mutate: func(c *Config) {
			c.Scopes[0].Reservations = []Reservation{{MAC: "aa:bb:cc:dd:ee:ff", IP: netip.MustParseAddr("10.1.0.5"), LeaseTime: Duration(time.Minute)}}
		}},
		{name: "reservation without key", mutate: func(c *Config) {
			c.Scopes[0].Reservations = []Reservation{{IP: netip.MustParseAddr("10.1.0.5")}}
		}},
		{name: "reservation on broadcast", mutate: func(c *Config) {
			c.Scopes[0].Reservations = []Reservation{{MAC: "aa:bb:cc:dd:ee:ff", IP: netip.MustParseAddr("10.1.0.255")}}
		}},
		{name: "same mac twice", mutate: func(c *Config) {
			c.Scopes[0].Reservations = []Reservation{
				{MAC: "aa:bb:cc:dd:ee:ff", IP: netip.MustParseAddr("10.1.0.5")},
				{MAC: "AA-BB-CC-DD-EE-FF", IP: netip.MustParseAddr("10.1.0.6")}}
		}},
		{name: "same address twice", mutate: func(c *Config) {
			c.Scopes[0].Reservations = []Reservation{
				{MAC: "aa:bb:cc:dd:ee:01", IP: netip.MustParseAddr("10.1.0.5")},
				{MAC: "aa:bb:cc:dd:ee:02", IP: netip.MustParseAddr("10.1.0.5")}}
		}},
		{name: "server-owned option", mutate: func(c *Config) { c.Scopes[0].Options = []ExtraOption{{Code: 54, Hex: "0a000001"}} }},
		{name: "option not hex", mutate: func(c *Config) { c.Scopes[0].Options = []ExtraOption{{Code: 42, Hex: "zz"}} }},
		{name: "duplicate name", mutate: func(c *Config) {
			o := valid()
			o.Subnet = netip.MustParsePrefix("10.2.0.0/24")
			o.RangeStart, o.RangeEnd = netip.MustParseAddr("10.2.0.10"), netip.MustParseAddr("10.2.0.20")
			c.Scopes = append(c.Scopes, o)
		}},
		{name: "overlapping subnets", mutate: func(c *Config) {
			o := valid()
			o.Name = "other"
			c.Scopes = append(c.Scopes, o)
		}},
	}
	if err := (&Config{Scopes: []Scope{valid()}}).Validate(); err != nil {
		t.Fatalf("valid scope refused: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Scopes: []Scope{valid()}}
			tt.mutate(c)
			if err := c.Validate(); !errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v, want ErrConfig", err)
			}
		})
	}
}

func TestDuration_JSON(t *testing.T) {
	var d Duration
	if err := d.UnmarshalJSON([]byte(`"90m"`)); err != nil || time.Duration(d) != 90*time.Minute {
		t.Fatalf("got %v, %v", time.Duration(d), err)
	}
	if err := d.UnmarshalJSON([]byte(`5400`)); err == nil {
		t.Fatal("a bare number must be refused")
	}
	b, err := Duration(time.Hour).MarshalJSON()
	if err != nil || string(b) != `"1h0m0s"` {
		t.Fatalf("marshal: %s %v", b, err)
	}
}

func TestConfig_InfiniteLease(t *testing.T) {
	c, err := LoadConfig(strings.NewReader(strings.Replace(sampleConfig, `"lease_time":"24h"`, `"lease_time":"infinite"`, 1)))
	if err != nil {
		t.Fatalf("an infinite reservation lease is allowed outside the limits: %v", err)
	}
	if c.Scopes[0].Reservations[0].LeaseTime != InfiniteLease {
		t.Fatal("infinite not read")
	}
	b, _ := json.Marshal(c.Scopes[0].Reservations[0].LeaseTime)
	if string(b) != `"infinite"` {
		t.Fatalf("written back as %s", b)
	}
	c.Scopes[0].LeaseTime = InfiniteLease
	if err := c.Validate(); err != nil {
		t.Fatalf("an infinite scope lease is allowed: %v", err)
	}
	c.Scopes[0].LeaseTime = Duration(30 * 24 * time.Hour)
	if err := c.Validate(); err == nil {
		t.Fatal("a finite lease above the limit stays refused")
	}
}

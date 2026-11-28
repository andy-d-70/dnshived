// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestConvertDnsmasqOption(t *testing.T) {
	for _, tc := range []struct {
		in   string
		code uint8
		hex  string
	}{
		{"option:ntp-server,10.0.0.1", 42, "0a000001"},
		{"option:NTP-Server,10.0.0.1", 42, "0a000001"},
		{"42,192.0.2.1,192.0.2.2", 42, "c0000201c0000202"},
		{"option:42,192.0.2.1", 42, "c0000201"},
		{"6,8.8.8.8", 6, "08080808"},
		{"3,192.168.1.1", 3, "c0a80101"},
		{"option:domain-name,lan", 15, "6c616e"},
		{"option:domain-search,corp.local,lab.corp.local.", 119, "04636f7270056c6f63616c00036c616204636f7270056c6f63616c00"},
		{"option:mtu,1500", 26, "05dc"},
		{"option:time-offset,-3600", 2, "fffff1f0"},
		{"option:netbios-nodetype,8", 46, "08"},
		{"option:66,192.0.2.5", 66, "3139322e302e322e35"},
		{"66,tftp.lab", 66, "746674702e6c6162"},
		{"60,AVB-v2", 60, "4156422d7632"},
		{"252,http://wpad.corp.local/wpad.dat", 252, hex.EncodeToString([]byte("http://wpad.corp.local/wpad.dat"))},
		{`224,"a,b"`, 224, "612c62"},
		{"224,01:02:ff", 224, "0102ff"},
		{"224,10.1.1.1", 224, "0a010101"},
	} {
		code, b, err := convertDnsmasqOption(tc.in)
		if err != nil || code != tc.code || hex.EncodeToString(b) != tc.hex {
			t.Errorf("%q = %d %x %v; want %d %s", tc.in, code, b, err, tc.code, tc.hex)
		}
	}
}

func TestConvertDnsmasqOption_Refused(t *testing.T) {
	for _, in := range []string{
		"tag:printers,42,10.0.0.1", "encap:175,1,1", "vi-encap:13,1,1", "vendor:MSFT,2,1i", "option6:dns-server,[::1]",
		"option:no-such-option,1", "option:lease-time,3600", "51,3600", "54,10.0.0.1", "option:router,0.0.0.0",
		"42", "42,", "6,", "option:dns-server,", "224,12", "224,10.0.0.1,text", "option:mtu,70000", "option:mtu,abc",
		"option:domain-name,a,b", `224,"open`, `224,a\,b`, "option:domain-search,bad..name", "0,1", "255,1", "300,1",
		"option:121,10.0.0.0/8,10.0.0.1", "224,1.2.3",
	} {
		if code, b, err := convertDnsmasqOption(in); !errors.Is(err, errOpt) {
			t.Errorf("%q must be refused, got %d %x %v", in, code, b, err)
		}
	}
}

func FuzzConvertDnsmasqOption(f *testing.F) {
	for _, s := range []string{"option:ntp-server,10.0.0.1", `224,"a,b"`, "option:domain-search,a.b", "224,01:02"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		code, b, err := convertDnsmasqOption(s)
		if err == nil && (code == 0 || code == 255 || len(b) == 0) {
			t.Fatalf("%q accepted as %d %x", s, code, b)
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"encoding/hex"
	"net/netip"
	"testing"
)

// The expected bytes are what dnsmasq 2.91 put on the wire for the same dhcp-option line, with 10.9.0.1 as its
// own address.
func TestParseDnsmasqOption_AsDnsmasqSends(t *testing.T) {
	t.Parallel()
	env := optEnv{self: netip.MustParseAddr("10.9.0.1"), scope: "s"}
	for _, tc := range []struct {
		in, hex string
		code    uint8
	}{
		{"224,12", "0c", 224}, {"224,300", "012c", 224}, {"224,70000", "00011170", 224},
		{"224,5b", "05", 224}, {"224,5s", "0005", 224}, {"224,5i", "00000005", 224}, {"224,-1", "ffffffff", 224},
		{"224,10.0.0.1,text", "31302e302e302e312c74657874", 224}, {"224,text,more", "746578742c6d6f7265", 224},
		{"224,10.0.0.1/8", "080a", 224}, {"224,01:02:ff", "0102ff", 224}, {"224,1:2", "0102", 224}, {"224,a:b", "0a0b", 224},
		{`224,"a\"b"`, "612262", 224}, {`224,a\,b`, "615c2c62", 224}, {`224,"a\\b"`, "615c62", 224},
		{`224,"a\tb"`, "610962", 224}, {`224,a\nb`, "615c6e62", 224}, {`224,"abc",5`, "6162632c35", 224},
		{"224,[abc]", "5b6162635d", 224}, {"224,", "", 224}, {"224,1h", "3168", 224},
		{"224,hello world", "68656c6c6f20776f726c64", 224}, {`224," lead"`, "206c656164", 224},
		{"224,10.0.0.1,10.0.0.2", "0a0000010a000002", 224}, {"224,0.0.0.0", "0a090001", 224},
		{"option:domain-name,a,b", "612c62", 15}, {"option:router,0.0.0.0", "0a090001", 3},
		{"option:dns-server,0.0.0.0,10.0.0.1", "0a0900010a000001", 6}, {"42,0.0.0.0", "0a090001", 42},
		{"150,0.0.0.0", "0a090001", 150},
		{"option:netbios-nodetype,0x8", "307838", 46}, {"option:mtu,0x5dc", "3078356463", 26},
		{"option:classless-static-route,10.0.0.0/8,10.9.0.5,0.0.0.0/0,10.9.0.254", "080a0a090005000a0900fe", 121},
		{"249,10.0.0.0/8,10.9.0.5", "080a0a090005", 249}, {"33,10.1.1.1,10.9.0.5", "0a0101010a090005", 33},
		{"option:sip-server,10.0.0.1", "010a000001", 120}, {"option:sip-server,sip.lan", "0003736970036c616e00", 120},
		{"119,a.lan", "0161036c616e00", 119}, {"option:netbios-scope,abc", "616263", 47},
		{"option:client-arch,7", "0007", 93}, {"option:ip-forward-enable,0", "00", 19},
		{"1,255.255.0.0", "ffff0000", 1}, {"28,10.9.0.200", "0a0900c8", 28}, {"12,myhost", "6d79686f7374", 12},
		{"43,01:04:00:00:00:00:ff", "010400000000ff", 43}, {"125,01:02", "0102", 125},
		{"tag:!x,42,10.0.0.1", "0a000001", 42}, {"tag:s,42,10.0.0.1", "0a000001", 42},
	} {
		got, err := parseDnsmasqOption(tc.in, env)
		if err != nil || got.skip || got.suppress || got.code != tc.code || hex.EncodeToString(got.val) != tc.hex {
			t.Errorf("%q = %d %x skip=%v suppress=%v %v; want %d %s", tc.in, got.code, got.val, got.skip, got.suppress, err, tc.code, tc.hex)
		}
	}
	for in, code := range map[string]uint8{"3": 3, "option:router": 3, "6": 6, "6,": 6, "option:domain-name,": 15, "42": 42} {
		if got, err := parseDnsmasqOption(in, env); err != nil || !got.suppress || got.code != code {
			t.Errorf("%q: suppress=%v code=%d %v", in, got.suppress, got.code, err)
		}
	}
	for _, in := range []string{"tag:x,42,10.0.0.1", "tag:!s,42,10.0.0.1", "option6:dns-server,[::1]"} {
		if got, err := parseDnsmasqOption(in, env); err != nil || !got.skip {
			t.Errorf("%q does nothing in dnsmasq and must do nothing here: %+v %v", in, got, err)
		}
	}
	for _, tc := range []struct{ in, class, hex string }{
		{"vendor:MSFT,2,1i", "MSFT", "020400000001"}, {"vendor:MSFT,1,0.0.0.0", "MSFT", "010400000000"},
		{"vendor:PXEClient,6,2b", "PXEClient", "060102"},
	} {
		got, err := parseDnsmasqOption(tc.in, env)
		if err != nil || got.code != 43 || got.class != tc.class || !got.sub || hex.EncodeToString(got.val) != tc.hex {
			t.Errorf("%q = %+v %x %v", tc.in, got, got.val, err)
		}
	}
	if got, err := parseDnsmasqOption("encap:175,1,1b", env); err != nil || got.code != 175 || !got.sub || hex.EncodeToString(got.val) != "010101" {
		t.Errorf("encap = %+v %x %v", got, got.val, err)
	}
	if got, err := parseDnsmasqOption("vi-encap:13,1,hello", env); err != nil || got.code != 125 || hex.EncodeToString(got.val) != "0000000d07010568656c6c6f" {
		t.Errorf("vi-encap = %+v %x %v", got, got.val, err)
	}
	if got, err := parseDnsmasqOption("tag:known,42,10.0.0.1", env); err != nil || got.known != "yes" {
		t.Errorf("known = %+v %v", got, err)
	}
	// dnsmasq refuses these, or they would take over what the server itself must set.
	for _, in := range []string{
		"224,1,2,3", "224,1.2.3", "224,1,300", "option:121,10.0.0.0/8,10.0.0.1", "option:ntp-server,ntp.lan",
		"option:no-such-option,1", "option:lease-time,600", "51,600", "54,10.0.0.9", "0,1", "255,1", "300,1",
		`224,"open`, "option:domain-search,bad..name", "option:mtu,70000", "vendor:MSFT", "encap:x,1,1",
	} {
		if got, err := parseDnsmasqOption(in, env); err == nil {
			t.Errorf("%q must be refused: %+v %x", in, got, got.val)
		}
	}
}

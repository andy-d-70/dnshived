// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"errors"
	"reflect"
	"testing"
)

func sampleLease() Lease {
	return Lease{Scope: "office", IP: [4]byte{10, 0, 10, 100}, ClientKey: "\x01\xaa\xbb\xcc\x00\x00\x01",
		HWAddr: []byte{0xaa, 0xbb, 0xcc, 0, 0, 1}, Hostname: "pc1", Start: 1_700_000_000_000,
		Expiry: 1_700_043_200_000, State: StateActive, LeaseSecs: 43200}
}

func TestLease_encodeDecode(t *testing.T) {
	l := sampleLease()
	got, err := decodeLease(l.encode())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, l) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, l)
	}
	h := l
	h.Ended, h.EndReason = 1_700_050_000_000, EndReused
	if got, _ := decodeLease(h.encode()); got.Ended != h.Ended || got.EndReason != EndReused {
		t.Fatal("history fields lost")
	}
}

func TestDecodeLease_UnknownTagSkipped(t *testing.T) {
	l := sampleLease()
	b := appendField(l.encode(), 200, []byte("from a newer version"))
	got, err := decodeLease(b)
	if err != nil || got.Hostname != "pc1" {
		t.Fatalf("unknown tag must be skipped: %v", err)
	}
}

func TestDecodeLease_Malformed(t *testing.T) {
	l := sampleLease()
	good := l.encode()
	tests := []struct {
		name string
		in   []byte
	}{
		{name: "empty", in: nil},
		{name: "truncated", in: good[:len(good)-3]},
		{name: "length past the end", in: []byte{tagScope, 50, 'a'}},
		{name: "address of 3 bytes", in: appendField(appendField(nil, tagScope, []byte("s")), tagIP, []byte{1, 2, 3})},
		{name: "no state", in: appendField(appendField(nil, tagScope, []byte("s")), tagIP, []byte{1, 2, 3, 4})},
		{name: "state out of range", in: appendUint(appendField(appendField(nil, tagScope, []byte("s")), tagIP, []byte{1, 2, 3, 4}), tagState, 9)},
		{name: "number with trailing bytes", in: appendField(good, tagStart, []byte{1, 2})},
		{name: "hardware address too long", in: appendField(good, tagHWAddr, make([]byte, 17))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decodeLease(tt.in); !errors.Is(err, ErrLeaseRow) {
				t.Fatalf("err = %v, want ErrLeaseRow", err)
			}
		})
	}
}

func TestRowIDs(t *testing.T) {
	a, b := sampleLease(), sampleLease()
	b.IP[3]++
	if leaseRowID(a.Scope, a.IP) == leaseRowID(b.Scope, b.IP) {
		t.Fatal("different addresses share a lease row")
	}
	b = a
	b.Ended += dayMs
	if historyRowID(&a) == historyRowID(&b) {
		t.Fatal("leases that ended on different days share a history row")
	}
}

func FuzzDecodeLease(f *testing.F) {
	l := sampleLease()
	f.Add(l.encode())
	f.Add([]byte{tagScope, 1, 's', tagIP, 4, 1, 2, 3, 4, tagState, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := decodeLease(b)
		if err != nil {
			return
		}
		again, err := decodeLease(got.encode())
		if err != nil {
			t.Fatalf("our own encoding does not decode: %v", err)
		}
		if again.Scope != got.Scope || again.IP != got.IP || again.State != got.State || again.Expiry != got.Expiry {
			t.Fatal("round trip changed the lease")
		}
	})
}

func TestLease_NeverExpiresRoundTrip(t *testing.T) {
	l := Lease{Scope: "office", IP: [4]byte{10, 0, 10, 5}, ClientKey: "k", Start: 1, Expiry: NeverExpires, State: StateActive, LeaseSecs: 0xffffffff}
	got, err := DecodeLease(l.Encode())
	if err != nil || got.Expiry != NeverExpires || got.LeaseSecs != 0xffffffff {
		t.Fatalf("an infinite lease survives the row format: %+v %v", got, err)
	}
}

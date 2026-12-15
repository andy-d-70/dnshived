// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package vlanlink

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// testNet moves the test's thread into a private network namespace holding dummy parents p0 and p1. The thread stays
// locked, so it ends with the test instead of returning to the pool.
func testNet(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for a private network namespace")
	}
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	for _, p := range []string{"p0", "p1"} {
		ip(t, "link", "add", p, "type", "dummy")
		ip(t, "link", "set", p, "up")
	}
}

func ip(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func index(t *testing.T, name string) int {
	t.Helper()
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return i.Index
}

func exists(name string) bool { _, err := net.InterfaceByName(name); return err == nil }

func TestCreate(t *testing.T) {
	testNet(t)
	p0, p1 := index(t, "p0"), index(t, "p1")
	errs := Create([]Spec{
		{Name: "p0.10", Parent: p0, VLANID: 10, Addr: netip.MustParsePrefix("10.0.10.2/24")},
		{Name: "p1.20", Parent: p1, VLANID: 20},
		{Name: "p0.11", Parent: p0, VLANID: 10}, // VLAN 10 is taken on p0
		{Name: "p0.30", Parent: p0, VLANID: 30, Addr: netip.MustParsePrefix("2001:db8::2/64")},
	})
	if len(errs) != 4 || errs[0] != nil || errs[1] != nil || errs[3] != nil {
		t.Fatalf("errors: %v", errs)
	}
	if errs[2] == nil || exists("p0.11") {
		t.Fatalf("second VLAN 10 on p0 must fail: %v", errs[2])
	}
	got := ip(t, "-d", "addr", "show", "dev", "p0.10")
	for _, want := range []string{"UP", "vlan protocol 802.1Q id 10", "REORDER_HDR", "alias " + Alias, "inet 10.0.10.2/24 scope global p0.10"} {
		if !strings.Contains(got, want) {
			t.Errorf("p0.10 misses %q:\n%s", want, got)
		}
	}
	if got := ip(t, "addr", "show", "dev", "p0.30"); !strings.Contains(got, "2001:db8::2/64") {
		t.Errorf("IPv6 address missing:\n%s", got)
	}
	if got := ip(t, "-4", "addr", "show", "dev", "p1.20"); strings.Contains(got, "inet ") {
		t.Errorf("no address was asked for:\n%s", got)
	}
}

func TestCreateRefusesBadSpec(t *testing.T) {
	errs := Create([]Spec{{Name: "a-name-that-is-too-long", Parent: 1, VLANID: 5}, {Name: "x.0", Parent: 1, VLANID: 0}, {Name: "x.1", Parent: 0, VLANID: 1}})
	for i, err := range errs {
		if err == nil {
			t.Errorf("spec %d accepted", i)
		}
	}
}

func TestDelete(t *testing.T) {
	testNet(t)
	p0 := index(t, "p0")
	for _, e := range Create([]Spec{{Name: "p0.10", Parent: p0, VLANID: 10}, {Name: "p0.11", Parent: p0, VLANID: 11}, {Name: "p0.12", Parent: p0, VLANID: 12}}) {
		if e != nil {
			t.Fatal(e)
		}
	}
	if err := Delete([]string{"p0.10", "p0.11", "p0.99"}); err != nil {
		t.Fatal(err)
	}
	if exists("p0.10") || exists("p0.11") || !exists("p0.12") || !exists("p0") {
		t.Fatalf("wrong set deleted:\n%s", ip(t, "link", "show"))
	}
}

func TestDeleteRefusesNonVLAN(t *testing.T) {
	testNet(t)
	p0 := index(t, "p0")
	if e := Create([]Spec{{Name: "p0.10", Parent: p0, VLANID: 10}})[0]; e != nil {
		t.Fatal(e)
	}
	if err := Delete([]string{"p0.10", "p1"}); err == nil {
		t.Fatal("a dummy interface was accepted")
	}
	if !exists("p0.10") || !exists("p1") {
		t.Fatal("something was deleted despite the refusal")
	}
}

func TestDeleteLeavesForeignGroupMember(t *testing.T) {
	testNet(t)
	p0 := index(t, "p0")
	for _, e := range Create([]Spec{{Name: "p0.10", Parent: p0, VLANID: 10}, {Name: "p0.11", Parent: p0, VLANID: 11}}) {
		if e != nil {
			t.Fatal(e)
		}
	}
	ip(t, "link", "set", "p0.11", "group", "1684960104") // deleteGroup, set by somebody else
	err := Delete([]string{"p0.10"})
	if !errors.Is(err, ErrGroupInUse) {
		t.Fatalf("got %v", err)
	}
	if !exists("p0.10") || !exists("p0.11") {
		t.Fatal("deleted although the group is not ours alone")
	}
}

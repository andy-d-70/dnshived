package main

import (
	"os"
	"testing"
)

// TestMain makes the real re-exec and every helper unit action
// unreachable for the whole test binary.
func TestMain(m *testing.M) {
	reExecFunc = func() {}
	bootstrapUnitFunc = func(string, string) error { return nil }
	stopUnitFunc = func(string) error { return nil }
	enableUnitFunc = func(string) error { return nil }
	removeLegacyNFTFunc = func() error { return nil }
	finishDecommissionFunc = func() error { return nil }
	resetHelperStateFunc = func() error { return nil }
	dnsmasqInstalled = func() bool { return true }
	os.Exit(m.Run())
}

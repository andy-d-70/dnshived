// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package memlock

import (
	"runtime"
	"runtime/debug"
	"syscall"
	"testing"
)

// The runtime gives memory back to the kernel, which refuses that for locked pages; it has to cope.
func TestLock_TheRuntimeKeepsWorking(t *testing.T) {
	all := ^uint64(0)
	if err := syscall.Setrlimit(rlimitMemlock, &syscall.Rlimit{Cur: all, Max: all}); err != nil {
		t.Skipf("cannot lift the memlock limit: %v", err)
	}
	if err := Lock(); err != nil {
		t.Skipf("cannot lock memory here: %v", err)
	}
	var keep [][]byte
	for round := range 20 {
		for range 64 {
			b := make([]byte, 1<<20)
			for i := 0; i < len(b); i += 4096 {
				if b[i] != 0 {
					t.Fatalf("round %d: new memory is not zeroed", round)
				}
				b[i] = 1
			}
			keep = append(keep, b)
		}
		keep = nil
		debug.FreeOSMemory()
	}
	runtime.KeepAlive(keep)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// A copy of internal/memlock: the DNS relay is its own module.

package main

import (
	"fmt"
	"log"
	"os"
	"syscall"
)

const (
	rlimitMemlock = 8 // not named by package syscall
	mclOnFault    = 4 // lock pages as they are used, not the runtime's whole reservation
)

// lockNow locks what the program uses into memory. It does so only with an unlimited memlock limit (the packaged
// units set it): under a smaller one a later allocation would fail and end the program.
func lockNow() error {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(rlimitMemlock, &lim); err != nil {
		return fmt.Errorf("read the memlock limit: %w", err)
	}
	if lim.Cur != ^uint64(0) {
		return fmt.Errorf("the memlock limit is %d bytes, not unlimited", lim.Cur)
	}
	if err := syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE | mclOnFault); err != nil {
		return fmt.Errorf("lock memory: %w", err)
	}
	return nil
}

// lockMemory locks the memory of a program systemd started; run by hand it does nothing.
func lockMemory() {
	if os.Getenv("INVOCATION_ID") == "" {
		return
	}
	if err := lockNow(); err != nil {
		log.Printf("[INIT] WARNING running without locked memory: %v", err)
	}
}

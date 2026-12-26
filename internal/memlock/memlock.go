// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package memlock keeps a serving program in memory, so that a slow disk cannot stall it reading itself back.
package memlock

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

// Lock locks what the program uses into memory. It does so only with an unlimited memlock limit (the packaged
// units set it): under a smaller one a later allocation would fail and end the program.
func Lock() error {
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

// Service locks the memory of a program systemd started; run by hand it does nothing.
func Service() {
	if os.Getenv("INVOCATION_ID") == "" {
		return
	}
	if err := Lock(); err != nil {
		log.Printf("[INIT] WARNING running without locked memory: %v", err)
	}
}

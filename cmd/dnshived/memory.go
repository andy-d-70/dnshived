// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"dnshived/internal/loglevel"
	"dnshived/internal/memlimit"
)

// daemonMemoryShare is the percentage of the host's RAM the daemon's soft memory limit is set to.
const daemonMemoryShare = 40

func applyMemoryLimit() {
	msg, err := memlimit.Apply(daemonMemoryShare)
	if err != nil {
		loglevel.Warnf("[AGENT:INIT] memory: %s: %v", msg, err)
		return
	}
	loglevel.Infof("[AGENT:INIT] memory: %s", msg)
}

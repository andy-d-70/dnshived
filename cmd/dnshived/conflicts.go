// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"strings"

	"dnshived/internal/config"
)

const conflictsShown = 3

// checkConflicts refuses a change that adds data which would break DNS or DHCP. Conflicts base holds already do
// not block it.
func checkConflicts(base, next *config.Cluster) error {
	if next == nil {
		return nil
	}
	found := config.NewConflicts(base, next)
	if len(found) == 0 {
		return nil
	}
	var msgs []string
	for _, x := range found[:min(len(found), conflictsShown)] {
		msgs = append(msgs, x.Message)
	}
	if more := len(found) - conflictsShown; more > 0 {
		msgs = append(msgs, fmt.Sprintf("and %d more", more))
	}
	return fmt.Errorf("conflicting data: %s", strings.Join(msgs, "; "))
}

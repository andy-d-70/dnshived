// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type nodePeerCheck struct {
	Result string `json:"result"`
	Rev    uint64 `json:"rev,omitempty"`
	At     int64  `json:"at"`
}

// nodeStoreCheck is what a core's self-check of one replicated store last found.
type nodeStoreCheck struct {
	DataAt    int64                    `json:"data_at,omitempty"`
	DataError string                   `json:"data_error,omitempty"`
	Peers     map[string]nodePeerCheck `json:"peers,omitempty"`
}

// storeCheckStatus is the dashboard's line about the replicated databases; the title lists every result.
func storeCheckStatus(rows []statusRow) (text, class, title string) {
	var bad, lines []string
	reported, compared, read, unsure := false, 0, 0, 0
	at := func(unix int64) string { return time.Unix(unix, 0).Format("15:04") }
	for _, row := range rows {
		role := row.Status.Role
		if row.FetchError != "" || !isCoreRole(role) {
			continue
		}
		stores := make([]string, 0, len(row.Status.StoreCheck))
		for name := range row.Status.StoreCheck {
			stores = append(stores, name)
		}
		slices.Sort(stores)
		for _, name := range stores {
			reported = true
			c := row.Status.StoreCheck[name]
			parts := []string{"files not read yet"}
			if c.DataAt > 0 {
				read++
				parts[0] = "files and rows sound " + at(c.DataAt)
			}
			if c.DataError != "" {
				parts[0] = "FAILED " + at(c.DataAt)
				bad = append(bad, fmt.Sprintf("%s %s: %s", role, name, c.DataError))
			}
			peers := make([]string, 0, len(c.Peers))
			for p := range c.Peers {
				peers = append(peers, p)
			}
			slices.Sort(peers)
			for _, p := range peers {
				pc := c.Peers[p]
				parts = append(parts, fmt.Sprintf("%s %s %s", p, pc.Result, at(pc.At)))
				switch pc.Result {
				case "same":
					compared++
				case "differs":
					bad = append(bad, fmt.Sprintf("%s %s differs from %s at revision %d", role, name, p, pc.Rev))
				default:
					unsure++
				}
			}
			lines = append(lines, role+" "+name+": "+strings.Join(parts, " · "))
		}
	}
	title = strings.Join(append(bad, lines...), "\n")
	switch {
	case len(bad) > 0:
		text = "failed — " + bad[0]
		if len(bad) > 1 {
			text += fmt.Sprintf(" (+%d more)", len(bad)-1)
		}
		return text, "crit", title
	case !reported:
		return "not reported", "dim", ""
	case compared == 0 && read == 0:
		return "not run yet", "dim", title
	}
	text = fmt.Sprintf("ok · %d comparison(s) equal, %d file check(s) sound", compared, read)
	if unsure > 0 {
		text += fmt.Sprintf(" · %d not comparable", unsure)
	}
	return text, "ok", title
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"maps"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/datastore"
	"dnshived/internal/loglevel"
)

const ownAddressingEvery = time.Minute

// ownAddressingFix returns c with this core's own node-address suffix corrected, when it is clearly wrong: missing
// although the cluster uses node suffixes, the same as another role's (two cores never share an address), or a
// leftover of a replaced core: every other core whose address is known (peerAddrs, role -> reachable address) follows
// "suffix = last octet of the own address" and this one does not. Any other difference is left alone, since an
// operator may have set it on purpose.
func ownAddressingFix(c *config.Cluster, peerAddrs map[string]string) (next *config.Cluster, why string) {
	if !isCoreRole(c.Role) || c.ScopeDefaults == nil || len(c.ScopeDefaults.NodeIPSuffixes) == 0 {
		return nil, ""
	}
	want := lastIPv4Octet(c.ControlAddr)
	have, present := c.ScopeDefaults.NodeIPSuffixes[c.Role]
	if want == "" || have == want {
		return nil, ""
	}
	switch {
	case !present || have == "":
		why = "missing"
	default:
		for role, v := range c.ScopeDefaults.NodeIPSuffixes {
			if role != c.Role && v == have {
				why = "the same as " + role + "'s"
				break
			}
		}
	}
	if why == "" && followsOctetConvention(c, peerAddrs) {
		why = "a leftover (every other core uses the last octet of its own address)"
	}
	if why == "" {
		return nil, ""
	}
	cp := *c
	sd := *c.ScopeDefaults
	sd.NodeIPSuffixes = maps.Clone(sd.NodeIPSuffixes)
	sd.NodeIPSuffixes[c.Role] = want
	cp.ScopeDefaults = &sd
	return &cp, why
}

func followsOctetConvention(c *config.Cluster, peerAddrs map[string]string) bool {
	seen := 0
	for role, v := range c.ScopeDefaults.NodeIPSuffixes {
		if role == c.Role {
			continue
		}
		addr, ok := peerAddrs[role]
		if !ok {
			continue
		}
		if o := lastIPv4Octet(addr); o == "" || o != v {
			return false
		}
		seen++
	}
	return seen > 0
}

// fixOwnAddressingLocked proposes the correction of ownAddressingFix through the journal, at most once a minute. The
// caller holds cfgWriteMu and has just synced the journal without errors.
func (j *cfgJournalRuntime) fixOwnAddressingLocked(now time.Time) {
	if now.Sub(j.ownAddrTried) < ownAddressingEvery {
		return
	}
	j.ownAddrTried = now
	cur, err := datastore.Load(j.path)
	if err != nil {
		return
	}
	peerAddrs := map[string]string{}
	for _, role := range allCoreRoles {
		if role == cur.Role {
			continue
		}
		if addr, ok := j.addrOf(role); ok {
			peerAddrs[role] = addr
		}
	}
	next, why := ownAddressingFix(cur, peerAddrs)
	if next == nil {
		return
	}
	suffix := next.ScopeDefaults.NodeIPSuffixes[cur.Role]
	if err := j.saveThroughJournal(cur, next, "system: own node address of "+cur.Role); err != nil {
		loglevel.Warnf("[CFGJOURNAL:ADDR] %s's node address suffix is %s, should be %s; the correction was not saved: %v", cur.Role, why, suffix, err)
		return
	}
	loglevel.Infof("[CFGJOURNAL:ADDR] %s's node address suffix was %s; set to %s (its own address)", cur.Role, why, suffix)
}

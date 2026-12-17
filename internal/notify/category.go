// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package notify

import (
	"slices"
	"strings"
)

// Category says what an event is about; a destination can switch categories off.
type Category string

const (
	CategoryCluster  Category = "cluster"
	CategoryService  Category = "service"
	CategorySecurity Category = "security"
	CategorySystem   Category = "system"
	CategoryData     Category = "data"
)

// Categories is the order they are listed in.
var Categories = []Category{CategoryCluster, CategoryService, CategorySecurity, CategorySystem, CategoryData}

func (c Category) String() string {
	switch c {
	case CategoryCluster:
		return "Cluster"
	case CategoryService:
		return "Service"
	case CategorySecurity:
		return "Security"
	case CategorySystem:
		return "System"
	case CategoryData:
		return "Data and backup"
	}
	return string(c)
}

// Describe says what falls into the category.
func (c Category) Describe() string {
	switch c {
	case CategoryCluster:
		return "Lost cores, split ownership, holds."
	case CategoryService:
		return "Unserved scopes, unanswered DHCP, failed probes."
	case CategorySecurity:
		return "Rogue DHCP servers, rate limiting."
	case CategorySystem:
		return "Drift, self checks, probe hosts."
	case CategoryData:
		return "Stores, backups, restores."
	}
	return ""
}

var categoryByPrefix = []struct {
	prefix string
	c      Category
}{
	{"DHCP:ROGUE", CategorySecurity},
	{"PROBE:ROGUE", CategorySecurity},
	{"AGENT:RATE_LIMIT", CategorySecurity},
	{"AGENT:BACKUP", CategoryData},
	{"AGENT:LEASESYNC", CategoryData},
	{"AGENT:RELIABILITY", CategoryData},
	{"STORE:", CategoryData},
	{"AGENT:UNSERVED", CategoryService},
	{"AGENT:TOKEN_", CategoryService},
	{"DHCP:", CategoryService},
	{"PROBE:", CategoryService},
	{"DNSMASQ", CategoryService},
	{"CUTOVER", CategoryService},
	{"OWNSERVERS", CategoryService},
	{"AGENT:STANDALONE", CategoryCluster},
	{"FSM:", CategoryCluster},
	{"DESIRED:", CategoryCluster},
	{"FENCING:", CategoryCluster},
	{"OUTAGE", CategoryCluster},
}

// CategoryOf is the category of an event kind; an unknown kind counts as System.
func CategoryOf(prefix string) Category {
	p := strings.ToUpper(prefix)
	for _, e := range categoryByPrefix {
		if strings.HasPrefix(p, e.prefix) {
			return e.c
		}
	}
	return CategorySystem
}

// IsMuted reports whether the destination switched the category off.
func (s Settings) IsMuted(id string, c Category) bool {
	return slices.Contains(s.Muted[id], string(c))
}

// Wanting drops the destinations that switched the category off.
func (s Settings) Wanting(dests []Destination, c Category) []Destination {
	var out []Destination
	for _, d := range dests {
		if !s.IsMuted(d.ID, c) {
			out = append(out, d)
		}
	}
	return out
}

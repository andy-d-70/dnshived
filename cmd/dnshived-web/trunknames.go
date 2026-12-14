// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "dnshived/internal/config"

// trunkHint shows the network card behind an alias such as trunk1: Suffix after the name, Title per core.
type trunkHint struct{ Suffix, Title string }

func trunkHints(p *config.Platform) map[string]trunkHint {
	if p == nil {
		return nil
	}
	out := map[string]trunkHint{}
	for _, iface := range append([]string{p.Mgmt}, p.Workers...) {
		card, per := p.LocalNames(iface)
		switch {
		case per == "":
			continue
		case card == "":
			out[iface] = trunkHint{" · differs per core", per}
		default:
			out[iface] = trunkHint{" · " + card, per}
		}
	}
	return out
}

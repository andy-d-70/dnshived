// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"fmt"
	"net/netip"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
)

// SpecFromRecords builds the answer table of a cluster that keeps its records in the configuration. It answers as the
// central dnsmasq did with the same list: only the names held, everything else is forwarded, and each address gets a
// reverse record for the first name that holds it unless a reverse record is configured. A record that does not parse
// is left out and reported.
func SpecFromRecords(records []config.DNSRecord, serial, negTTL uint32) (*dnsanswer.Spec, []error) {
	spec := &dnsanswer.Spec{Serial: serial, NegTTL: negTTL, RRs: make([]dnsanswer.RR, 0, len(records)*2)}
	type reverse struct {
		name, target string
		ttl          uint32
	}
	var reverses []reverse
	var errs []error
	seen := make(map[string]struct{}, len(records))
	hasPTR := map[string]bool{}
	for _, r := range records {
		owner, typ, rd, err := ConfigRR(r)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", r.Name, r.Type, err))
			continue
		}
		id := fmt.Sprintf("%s\x00%d\x00%s", owner, typ, rd)
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ttl := uint32(max(r.TTL, 0))
		spec.RRs = append(spec.RRs, dnsanswer.RR{Owner: owner, Type: typ, TTL: ttl, RData: rd})
		switch typ {
		case dnsanswer.TypePTR:
			hasPTR[owner] = true
		case dnsanswer.TypeA, dnsanswer.TypeAAAA:
			if ip, ok := netip.AddrFromSlice(rd); ok {
				reverses = append(reverses, reverse{dnsanswer.ReverseName(ip), owner, ttl})
			}
		}
	}
	names := PTRCount{}
	for _, r := range reverses {
		if hasPTR[r.name] || !names.Room(r.name) {
			continue
		}
		w, err := dnsanswer.ToWire(r.target)
		if err != nil {
			errs = append(errs, fmt.Errorf("reverse of %s: %w", r.target, err))
			continue
		}
		names.Add(r.name)
		spec.RRs = append(spec.RRs, dnsanswer.RR{Owner: r.name, Type: dnsanswer.TypePTR, TTL: r.ttl, RData: w})
	}
	equalPTRTTL(spec.RRs)
	return spec, errs
}

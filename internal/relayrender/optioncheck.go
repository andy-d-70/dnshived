// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/dhcpcentralrender"
)

// CheckDHCPOption reports why the DHCP server could not send the option line as written, or nil.
func CheckDHCPOption(line, scope string) error {
	_, err := parseDnsmasqOption(line, optEnv{scope: scope})
	if errors.Is(err, errOpt) {
		return errors.New(strings.TrimPrefix(err.Error(), errOpt.Error()+": "))
	}
	return err
}

// CheckNewDHCPOption is CheckDHCPOption with the rules an added line has to meet on top: options 21 and 33 take
// pairs of addresses (RFC 2132 4.3, 5.8). A stored line is sent as written.
func CheckNewDHCPOption(line, scope string) error {
	if err := CheckDHCPOption(line, scope); err != nil {
		return err
	}
	o, err := parseDnsmasqOption(line, optEnv{scope: scope})
	if err == nil && !o.sub && !o.suppress && !o.skip && (o.code == 21 || o.code == 33) && len(o.val)%8 != 0 {
		return fmt.Errorf("option %d takes pairs of addresses", o.code)
	}
	return nil
}

// SkippedOptions names every option line, reservation and server entry of the cluster's scopes that is left out with
// SkipBadOptions.
func SkippedOptions(cluster config.Cluster) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(cluster.Scopes)) {
		ans, ok := dhcpcentralrender.ScopeAnswer(cluster, name)
		if !ok {
			continue
		}
		for _, line := range ans.Options {
			if err := CheckDHCPOption(line, name); err != nil {
				out = append(out, fmt.Sprintf("DHCP option %q of scope %s is not sent: %v", line, name, err))
			}
		}
		var items []string
		if _, why := serveScope(cluster, name, Options{LeaseSync: true, SkipBadOptions: true, Skipped: &items}); why == "" {
			for _, item := range items {
				out = append(out, fmt.Sprintf("scope %s, not served: %s", name, item))
			}
		}
	}
	return out
}

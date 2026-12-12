// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"context"
	"fmt"
	"maps"
	"time"

	"dnshived/internal/ifname"
	"dnshived/internal/loglevel"
	"dnshived/internal/rpfilter"
	"dnshived/internal/topobeacon"
)

const trunkFilterRetry = time.Minute

// trunkFilterKeeper turns reverse-path filtering off again on trunk parents:
// any reload of the host's sysctl settings switches it back on, and the
// kernel then drops peer beacons.
type trunkFilterKeeper struct {
	value  func(iface string) string
	repair func(iface string) error
	failed map[string]time.Time
}

func newTrunkFilterKeeper(value func(string) string, repair func(string) error) *trunkFilterKeeper {
	return &trunkFilterKeeper{value: value, repair: repair, failed: map[string]time.Time{}}
}

// pass checks every trunk and returns why a trunk is still filtered.
func (k *trunkFilterKeeper) pass(trunks []string, now time.Time) map[string]string {
	blocked := map[string]string{}
	all := k.value("all")
	for _, trunk := range trunks {
		dev := ifname.Resolve(trunk)
		v := k.value(dev)
		if v != "0" && v != "unknown" {
			v = k.restore(dev, v, now)
		}
		switch {
		case v == "unknown":
		case v != "0":
			blocked[trunk] = fmt.Sprintf("rp_filter=%s on the interface", v)
		default:
			delete(k.failed, dev)
			if all != "0" && all != "unknown" {
				blocked[trunk] = fmt.Sprintf("net.ipv4.conf.all.rp_filter=%s, must be 0", all)
			}
		}
	}
	return blocked
}

// restore asks the helper to set dev back to 0 and returns the value after.
func (k *trunkFilterKeeper) restore(dev, was string, now time.Time) string {
	last, failedBefore := k.failed[dev]
	if failedBefore && now.Sub(last) < trunkFilterRetry {
		return was
	}
	err := k.repair(dev)
	v := k.value(dev)
	if v == "0" {
		loglevel.Warnf("[TOPOBEACON:RPFILTER] %s: rp_filter was %s, set back to 0 (the host's sysctl settings were applied again)", dev, was)
		return v
	}
	if !failedBefore {
		loglevel.Warnf("[TOPOBEACON:RPFILTER] %s: rp_filter=%s could not be set to 0, peer beacons may be dropped (helper error: %v; the helper only changes an interface without an IPv4 address)", dev, v, err)
	}
	k.failed[dev] = now
	return v
}

func (a *Agent) keepTrunkFiltersOff(ctx context.Context, interval time.Duration) {
	keeper := newTrunkFilterKeeper(rpfilter.Value, func(iface string) error {
		if topobeacon.LinkUp == nil {
			return fmt.Errorf("no helper")
		}
		return topobeacon.LinkUp(iface)
	})
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			blocked := keeper.pass(a.TopoBeaconTrunks(), now)
			a.mu.Lock()
			a.topoFiltered = blocked
			a.mu.Unlock()
		}
	}
}

// TopoTrunkFilters is why a trunk drops peer beacons, by trunk name.
func (a *Agent) TopoTrunkFilters() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return maps.Clone(a.topoFiltered)
}

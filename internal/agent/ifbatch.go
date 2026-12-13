// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"errors"
	"slices"

	"dnshived/internal/config"
	"dnshived/internal/helper"
	"dnshived/internal/ifname"
	"dnshived/internal/loglevel"
)

type scopeTarget struct {
	name string
	sc   config.ScopeConfig
}

func (a *Agent) interfaceItem(name string, sc config.ScopeConfig) helper.InterfaceItem {
	return helper.InterfaceItem{Scope: name, Parent: a.localParent(sc.Parent), VLANID: sc.VLANID, NodeIP: sc.NodeIP, VIP: sc.VIP}
}

// createInterfaces creates the interfaces of scopes the helper already knows in batches and returns those that are
// done. Whatever is missing from the result, constructScope creates on its own and reports.
func (a *Agent) createInterfaces(names []string, scopes map[string]config.ScopeConfig) map[string]bool {
	done := map[string]bool{}
	if a.helperClient == nil {
		return done
	}
	var items []helper.InterfaceItem
	for _, name := range names {
		sc := scopes[name]
		if a.shouldSkipInterfaceRebuild(name, ifname.InterfaceName(a.localParent(sc.Parent), sc.VLANID)) {
			continue
		}
		items = append(items, a.interfaceItem(name, sc))
	}
	for batch := range slices.Chunk(items, helper.MaxBatchItems) {
		errs, err := a.helperClient.CreateInterfaces(batch)
		if err != nil {
			if !errors.Is(err, helper.ErrUnsupported) {
				loglevel.Warnf("[AGENT:WARN] create %d interfaces at once: %v — creating one by one", len(batch), err)
			}
			break
		}
		for i, e := range errs {
			if e == nil {
				done[batch[i].Scope] = true
			}
		}
	}
	return done
}

// deleteInterfaces removes the interfaces of the given scopes in batches, and one by one where a batch cannot.
func (a *Agent) deleteInterfaces(targets []scopeTarget) {
	if a.helperClient == nil {
		for _, t := range targets {
			a.deleteInterface(t.name, t.sc)
		}
		return
	}
	batched := true
	for batch := range slices.Chunk(targets, helper.MaxBatchItems) {
		var errs []error
		if batched {
			items := make([]helper.InterfaceItem, len(batch))
			for i, t := range batch {
				items[i] = a.interfaceItem(t.name, t.sc)
			}
			var err error
			if errs, err = a.helperClient.DeleteInterfaces(items); err != nil {
				if !errors.Is(err, helper.ErrUnsupported) {
					loglevel.Warnf("[AGENT:WARN] delete %d interfaces at once: %v — deleting one by one", len(batch), err)
				}
				batched = false
			}
		}
		for i, t := range batch {
			switch {
			case errs == nil:
				a.deleteInterface(t.name, t.sc)
			case errs[i] != nil:
				loglevel.Warnf("[AGENT:WARN] scope %s: delete interface in a batch: %v — trying on its own", t.name, errs[i])
				a.deleteInterface(t.name, t.sc)
			}
		}
	}
}

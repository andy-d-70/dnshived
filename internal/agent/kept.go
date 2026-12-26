// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"dnshived/internal/config"
	"dnshived/internal/loglevel"
)

// A core that lost every peer may be the one cut off, while the others, being a majority, change the configuration
// without it: a network they disabled is silent and would look abandoned. So alone it serves only what it was already
// serving. The list is kept on disk, so a core that restarts alone takes its own networks back.
const keptFile = "lone-kept.json"

// keptMinCores is the smallest cluster in which the unreachable cores can be a majority. With two cores neither side
// can change the configuration alone, and the survivor must take everything over.
const keptMinCores = 3

type keptScopes struct {
	mu     sync.Mutex
	loaded bool
	// known is false until a list was loaded or a peer was seen: a core without one (first start after an upgrade)
	// behaves as before.
	known  bool
	dirty  bool
	scopes map[string]bool
}

// load reads the list once. The caller holds k.mu.
func (k *keptScopes) load(dataDir string) {
	if k.loaded {
		return
	}
	k.loaded, k.scopes = true, map[string]bool{}
	if dataDir == "" {
		return
	}
	data, err := os.ReadFile(filepath.Join(dataDir, keptFile))
	if os.IsNotExist(err) {
		return
	}
	var names []string
	if err == nil {
		err = json.Unmarshal(data, &names)
	}
	if err != nil {
		loglevel.Warnf("[AGENT:KEPT] cannot read the list of served networks, starting without it: %v", err)
		return
	}
	k.known = true
	for _, name := range names {
		k.scopes[name] = true
	}
}

// save writes the list if it changed. The caller holds k.mu.
func (k *keptScopes) save(dataDir string) error {
	if !k.dirty || dataDir == "" {
		return nil
	}
	data, err := json.Marshal(slices.Sorted(maps.Keys(k.scopes)))
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dataDir, keptFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone already after the rename
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(dataDir, keptFile))
	}
	if err == nil {
		k.dirty = false
	}
	return err
}

func (a *Agent) keepScope(scope string) {
	k := &a.kept
	k.mu.Lock()
	defer k.mu.Unlock()
	k.load(a.dataDir)
	if !k.scopes[scope] {
		k.scopes[scope], k.dirty = true, true
	}
}

// forgetScope drops a scope another server was heard serving.
func (a *Agent) forgetScope(scope string) {
	k := &a.kept
	k.mu.Lock()
	defer k.mu.Unlock()
	k.load(a.dataDir)
	if k.scopes[scope] {
		delete(k.scopes, scope)
		k.dirty = true
	}
}

// trackKept brings the list in line with what a reachable peer shows: networks it serves, and networks removed or
// disabled, are no longer this core's. Without a reachable peer nothing is removed here.
func (a *Agent) trackKept(all map[string]config.ScopeConfig) {
	if a.observer == nil {
		return
	}
	var reachable bool
	peerServes := map[string]bool{}
	for _, p := range a.observer.Snapshot() {
		if !p.Reachable {
			continue
		}
		reachable = true
		if p.Identity != nil {
			for _, scope := range p.Identity.Serving {
				peerServes[scope] = true
			}
		}
	}
	a.mu.Lock()
	serving := maps.Clone(a.relayAuthorized)
	a.mu.Unlock()

	k := &a.kept
	k.mu.Lock()
	defer k.mu.Unlock()
	k.load(a.dataDir)
	if reachable {
		if !k.known {
			k.known, k.dirty = true, true
		}
		for scope := range k.scopes {
			sc, ok := all[scope]
			if !ok || sc.DNSMasqDisabled || (peerServes[scope] && !serving[scope]) {
				delete(k.scopes, scope)
				k.dirty = true
			}
		}
		for scope, on := range serving {
			if on && !k.scopes[scope] {
				k.scopes[scope], k.dirty = true, true
			}
		}
	}
	if err := k.save(a.dataDir); err != nil {
		loglevel.WarnOnChange("kept", err.Error(), "[AGENT:KEPT] cannot save the list of served networks: %v", err)
	}
}

// notKeptRefusal reports why a lone core of a cluster with that many cores must leave scope alone, "" if it need not.
func (a *Agent) notKeptRefusal(scope string, cores int) string {
	if cores < keptMinCores {
		return ""
	}
	a.mu.Lock()
	serving := a.relayAuthorized[scope]
	a.mu.Unlock()

	k := &a.kept
	k.mu.Lock()
	defer k.mu.Unlock()
	k.load(a.dataDir)
	if serving || !k.known || k.scopes[scope] {
		return ""
	}
	return "alone it serves only what it was already serving (dnshived --force-standalone takes over everything if the others are gone for good)"
}

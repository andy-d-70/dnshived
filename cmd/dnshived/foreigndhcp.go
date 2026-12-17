// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"sort"
	"sync"
	"time"

	"dnshived/internal/dhcprelay"
)

const (
	foreignDHCPKeep  = 10 * time.Minute
	foreignDHCPCache = 10 * time.Second
)

// foreignDHCPServer is a DHCP server outside the cluster that this core's relay heard answering on a scope.
type foreignDHCPServer struct {
	Scope   string `json:"scope"`
	Server  string `json:"server"`
	AgeSecs int64  `json:"age_secs"`
}

type foreignDHCPWatch struct {
	relay interface {
		Status() (json.RawMessage, error)
	}
	mu   sync.Mutex
	at   time.Time
	last []foreignDHCPServer
	// silent are the scopes whose requests the relay heard go unanswered.
	silent []string
}

func (f *foreignDHCPWatch) list() []foreignDHCPServer {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refresh()
	return f.last
}

func (f *foreignDHCPWatch) unanswered() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refresh()
	return f.silent
}

func (f *foreignDHCPWatch) refresh() {
	if !f.at.IsZero() && time.Since(f.at) < foreignDHCPCache {
		return
	}
	f.at, f.last, f.silent = time.Now(), nil, nil
	raw, err := f.relay.Status()
	if err != nil {
		return // no relay on this node
	}
	var st struct {
		VLANs map[string]dhcprelay.VLANSnapshot `json:"vlans"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	for _, v := range st.VLANs {
		if w := v.Watch; w != nil && w.Alarm && w.Scope != "" {
			f.silent = append(f.silent, w.Scope)
		}
		if w := v.Watch; w != nil && w.ForeignServer != "" && time.Duration(w.ForeignAgeSecs)*time.Second < foreignDHCPKeep {
			f.last = append(f.last, foreignDHCPServer{Scope: w.Scope, Server: w.ForeignServer, AgeSecs: w.ForeignAgeSecs})
		}
	}
	sort.Slice(f.last, func(i, j int) bool { return f.last[i].Scope < f.last[j].Scope })
	sort.Strings(f.silent)
}

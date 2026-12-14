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
}

func (f *foreignDHCPWatch) list() []foreignDHCPServer {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.at.IsZero() && time.Since(f.at) < foreignDHCPCache {
		return f.last
	}
	f.at, f.last = time.Now(), nil
	raw, err := f.relay.Status()
	if err != nil {
		return nil // no relay on this node
	}
	var st struct {
		VLANs map[string]dhcprelay.VLANSnapshot `json:"vlans"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	for _, v := range st.VLANs {
		if w := v.Watch; w != nil && w.ForeignServer != "" && time.Duration(w.ForeignAgeSecs)*time.Second < foreignDHCPKeep {
			f.last = append(f.last, foreignDHCPServer{Scope: w.Scope, Server: w.ForeignServer, AgeSecs: w.ForeignAgeSecs})
		}
	}
	sort.Slice(f.last, func(i, j int) bool { return f.last[i].Scope < f.last[j].Scope })
	return f.last
}

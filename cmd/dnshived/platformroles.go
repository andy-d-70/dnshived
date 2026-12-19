// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"maps"
	"reflect"
	"time"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/datastore"
	"dnshived/internal/loglevel"
)

// platformRolesDoc holds each core's own interface names (platform.mgmt_overrides / worker_overrides of its role) in
// the configuration journal. Only a core writes its own entry; an empty entry means the canonical names.
const platformRolesDoc = "platform-roles"

const platformRolesEvery = time.Minute

func emptyPlatformRoles() any { return map[string]any{} }

// roleEntry is role's entry as the document holds it.
func roleEntry(p *config.Platform, role string) map[string]any {
	e := map[string]any{}
	if p == nil {
		return e
	}
	if v := p.MgmtOverrides[role]; v != "" {
		e["mgmt"] = v
	}
	if w := p.WorkerOverrides[role]; len(w) > 0 {
		m := make(map[string]any, len(w))
		for k, v := range w {
			if v != "" {
				m[k] = v
			}
		}
		if len(m) > 0 {
			e["workers"] = m
		}
	}
	return e
}

// withPeerRoles returns p with every other core role's overrides set from doc; roles absent from doc and self keep
// what p holds. changed lists the roles whose names changed.
func withPeerRoles(p *config.Platform, self string, doc map[string]any) (next *config.Platform, changed []string) {
	cp := *p
	cp.MgmtOverrides = maps.Clone(p.MgmtOverrides)
	cp.WorkerOverrides = maps.Clone(p.WorkerOverrides)
	for _, role := range allCoreRoles {
		raw, ok := doc[role]
		if role == self || !ok {
			continue
		}
		e, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if reflect.DeepEqual(roleEntry(&cp, role), e) {
			continue
		}
		if cp.MgmtOverrides == nil {
			cp.MgmtOverrides = map[string]string{}
		}
		if cp.WorkerOverrides == nil {
			cp.WorkerOverrides = map[string]map[string]string{}
		}
		delete(cp.MgmtOverrides, role)
		delete(cp.WorkerOverrides, role)
		if v, _ := e["mgmt"].(string); v != "" {
			cp.MgmtOverrides[role] = v
		}
		if w, _ := e["workers"].(map[string]any); len(w) > 0 {
			m := map[string]string{}
			for k, v := range w {
				if s, _ := v.(string); s != "" {
					m[k] = s
				}
			}
			if len(m) > 0 {
				cp.WorkerOverrides[role] = m
			}
		}
		changed = append(changed, role)
	}
	if len(cp.MgmtOverrides) == 0 {
		cp.MgmtOverrides = nil
	}
	if len(cp.WorkerOverrides) == 0 {
		cp.WorkerOverrides = nil
	}
	return &cp, changed
}

// syncPlatformRolesLocked publishes this core's own interface names when the document differs and takes the other
// cores' names from it, at most once a minute. The caller holds cfgWriteMu and has just synced without errors.
func (j *cfgJournalRuntime) syncPlatformRolesLocked(now time.Time) {
	if now.Sub(j.platformTried) < platformRolesEvery {
		return
	}
	j.platformTried = now
	cur := currentConfig.Load()
	if j.liveConfig != nil {
		cur = j.liveConfig()
	}
	if cur == nil || cur.Platform == nil || !isCoreRole(cur.Role) {
		return
	}
	tree, _, err := j.readDocLocked(platformRolesDoc, j.platformRolesDoc)
	if err != nil {
		return
	}
	doc, _ := tree.(map[string]any)
	own := roleEntry(cur.Platform, cur.Role)
	if !reflect.DeepEqual(doc[cur.Role], any(own)) {
		next := maps.Clone(doc)
		if next == nil {
			next = map[string]any{}
		}
		next[cur.Role] = own
		if err := j.proposeDoc(platformRolesDoc, doc, next, "system: interface names of "+cur.Role); err != nil {
			loglevel.InfoOnChange("platform-roles", err.Error(), "[CFGJOURNAL:PLATFORM] %s's interface names not shared yet: %v", cur.Role, err)
		} else {
			loglevel.Infof("[CFGJOURNAL:PLATFORM] %s's interface names shared: %v", cur.Role, own)
		}
		if tree, _, err = j.readDocLocked(platformRolesDoc, j.platformRolesDoc); err != nil {
			return
		}
		doc, _ = tree.(map[string]any)
	}
	if _, changed := withPeerRoles(cur.Platform, cur.Role, doc); len(changed) == 0 {
		return
	}
	if cur, err = datastore.Load(j.path); err != nil || cur.Platform == nil {
		return
	}
	next, changed := withPeerRoles(cur.Platform, cur.Role, doc)
	if len(changed) == 0 {
		return
	}
	before := map[string]map[string]any{}
	for _, r := range changed {
		before[r] = roleEntry(cur.Platform, r)
	}
	cp := *cur
	cp.Platform = next
	if err := datastore.Save(j.path, &cp); err != nil {
		loglevel.Warnf("[CFGJOURNAL:PLATFORM] taking the interface names of %v: %v", changed, err)
		return
	}
	currentConfig.Store(&cp)
	for _, r := range changed {
		loglevel.Infof("[CFGJOURNAL:PLATFORM] %s's interface names %v -> %v, as %s shares them", r, before[r], roleEntry(next, r), r)
	}
}

func (j *cfgJournalRuntime) proposeDoc(name string, live, cand any, author string) error {
	entries, err := cfgjournal.FromChange(name, live, cand, 0)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	if _, err := j.propose(cfgjournal.Meta{Author: author, Origin: 1, TimeMs: time.Now().UnixMilli()}, entries); err != nil {
		return fmt.Errorf("propose: %w", err)
	}
	return nil
}

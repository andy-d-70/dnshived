// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"cmp"
	"net/http"
	"path/filepath"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/datastore"
)

// candidateFileName is the on-disk name of the staged, not-yet-applied
// config document.
const candidateFileName = "candidate.json"

func candidatePath(dataDir string) string {
	return filepath.Join(dataDir, candidateFileName)
}

// loadCandidateConfig reads the staged candidate, if one exists.
func loadCandidateConfig(dataDir string) (*config.Cluster, bool, error) {
	return datastore.LoadPending(dataDir)
}

// discardCandidateConfig removes the staged candidate entirely — the
// "revert all pending changes" action.
func discardCandidateConfig(dataDir string) error {
	if err := datastore.DiscardPending(dataDir); err != nil {
		return err
	}
	return removeCandidateAuthors(dataDir)
}

// applyCandidateUpdate is POST /api/v1/candidate's core logic — the
// staged-config counterpart to applyConfigUpdate.
const noScopesField = "the request has no scopes: staging it would remove every scope. Nothing was staged"

// missingScopes reports a request that left the scopes out. Removing the last scope sends an empty map, not nothing.
func missingScopes(live *config.Cluster, upd configUpdate) bool {
	return upd.Scopes == nil && !upd.OwnOnly && len(live.Scopes) > 0
}

func applyCandidateUpdate(dataDir, cfgPath string, upd configUpdate) (status int, body interface{}) {
	if j := cfgJournal.Load(); j != nil {
		return applyCandidateThroughJournal(j, dataDir, cfgPath, upd)
	}
	candidateMu.Lock()
	defer candidateMu.Unlock()
	live, err := datastore.Load(cfgPath)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "load live config: " + err.Error()}
	}

	if missingScopes(live, upd) {
		return http.StatusBadRequest, map[string]string{"error": noScopesField}
	}

	accessUpd, err := parseAccessUpdate(upd.Access)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": err.Error()}
	}
	candidate := *live
	upd.applyTo(&candidate)
	accessUpd.applyTo(&candidate)
	staged, ok, err := loadCandidateConfig(dataDir)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "load staged changes: " + err.Error()}
	}
	if ok {
		upd.keepStaged(&candidate, staged)
	}

	result := candidate.ValidateExtended()
	if !result.OK() {
		return http.StatusBadRequest, result
	}
	if err := cmp.Or(checkConflicts(live, &candidate), checkFeatureGates(live, &candidate)); err != nil {
		return http.StatusConflict, map[string]string{"error": err.Error()}
	}

	old, _, _ := loadCandidateConfig(dataDir)
	recordCandidateAuthors(dataDir, live, old, &candidate, upd.Author)
	if err := datastore.SavePending(dataDir, &candidate); err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "save candidate: " + err.Error()}
	}
	return http.StatusOK, map[string]interface{}{"ok": true, "warnings": result.Warnings}
}

// discardCandidateScope reverts exactly one scope inside the candidate
// back to its live value.
func discardCandidateScope(dataDir, cfgPath, scope string) error {
	candidateMu.Lock()
	defer candidateMu.Unlock()
	candidate, exists, err := loadCandidateConfig(dataDir)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	live, err := datastore.Load(cfgPath)
	if err != nil {
		return err
	}
	if liveSC, ok := live.Scopes[scope]; ok {
		if candidate.Scopes == nil {
			candidate.Scopes = make(map[string]config.ScopeConfig)
		}
		candidate.Scopes[scope] = liveSC
	} else {
		delete(candidate.Scopes, scope)
	}
	if err := datastore.SavePending(dataDir, candidate); err != nil {
		return err
	}
	pruneCandidateAuthors(dataDir, live, candidate)
	return nil
}

// applyCandidateThroughJournal stages a whole candidate as the existing web sends it while the configuration journal
// runs: the cluster-wide part as staged items, secrets and identity in the per-core candidate file.
func applyCandidateThroughJournal(j *cfgJournalRuntime, dataDir, cfgPath string, upd configUpdate) (status int, body interface{}) {
	lg := newStageLog("whole configuration")
	lg.author = upd.Author
	defer func() {
		if status != http.StatusOK {
			lg.refuse(status, body)
		}
		lg.write()
	}()
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	live, err := datastore.Load(cfgPath)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "load live config: " + err.Error()}
	}
	if missingScopes(live, upd) {
		return http.StatusBadRequest, map[string]string{"error": noScopesField}
	}
	accessUpd, err := parseAccessUpdate(upd.Access)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": err.Error()}
	}
	next := *live
	upd.applyTo(&next)
	accessUpd.applyTo(&next)
	staged, _, exists, err := j.candidateLocked(dataDir)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "load staged changes: " + err.Error()}
	}
	if exists {
		upd.keepStaged(&next, staged)
	}
	result := next.ValidateExtended()
	if !result.OK() {
		return http.StatusBadRequest, result
	}
	if upd.OwnOnly {
		// The shared part, and what it may conflict with, is checked by the core that stages it.
		if lg.own, err = j.stageOwnLocked(dataDir, &next, upd.Author); err != nil {
			return http.StatusInternalServerError, map[string]string{"error": "stage this core's own fields: " + err.Error()}
		}
		return http.StatusOK, map[string]interface{}{"ok": true, "journal": true}
	}
	if err := cmp.Or(checkConflicts(live, &next), checkFeatureGates(live, &next)); err != nil {
		return http.StatusConflict, map[string]string{"error": err.Error()}
	}
	if len(upd.Base) == 0 {
		if lg.items, lg.own, err = j.stageLocked(dataDir, &next, upd.Author); err != nil {
			return proposeStatus(err), proposeError(err)
		}
		return http.StatusOK, map[string]interface{}{"ok": true, "journal": true, "warnings": result.Warnings}
	}
	base, err := cfgjournal.DecodeTree(upd.Base)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": "base: " + err.Error()}
	}
	nt, err := cfgjournal.Replicated(&next)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": err.Error()}
	}
	changes, err := cfgjournal.FromChange(cfgJournalDoc, base, nt, 0)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": err.Error()}
	}
	lg.changes = changes
	if lg.items, err = j.stageChangesLocked(changes, upd.Author, &next); err != nil {
		return proposeStatus(err), proposeError(err)
	}
	if lg.own, err = j.stageOwnLocked(dataDir, &next, upd.Author); err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "stage this core's own fields: " + err.Error()}
	}
	return http.StatusOK, map[string]interface{}{"ok": true, "journal": true, "warnings": result.Warnings}
}

// keepStaged gives next the staged value of every field the request leaves out. Without it such a field would fall
// back to the committed value and silently undo what was staged.
func (u configUpdate) keepStaged(next, staged *config.Cluster) {
	if staged == nil {
		return
	}
	if u.ParkedScopes == nil {
		next.ParkedScopes = staged.ParkedScopes
	}
	if u.ReservationShelf == nil {
		next.ReservationShelf = staged.ReservationShelf
	}
	if u.ReachTargets == nil {
		next.ReachTargets = staged.ReachTargets
	}
	if len(u.Access) == 0 {
		next.Access = staged.Access
	}
	if u.ScopeStartBatch == nil {
		next.ScopeStartBatch = staged.ScopeStartBatch
	}
	if u.OwnServers == nil {
		next.OwnServers = staged.OwnServers
	}
}

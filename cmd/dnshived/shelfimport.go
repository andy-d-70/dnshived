// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/datastore"
)

type shelfImportItem struct {
	Res config.Reservation `json:"res"`
	// Was is the shelved entry the operator saw and chose to replace; nil for an entry that is new to them.
	Was *config.Reservation `json:"was,omitempty"`
}

type shelfImportRequest struct {
	Author string            `json:"author"`
	Items  []shelfImportItem `json:"items"`
}

type shelfImportAnswer struct {
	Added int      `json:"added"`
	Left  []string `json:"left,omitempty"`
}

func sameReservation(a, b config.Reservation) bool {
	a.ID, b.ID = "", ""
	if len(a.Names) == 0 {
		a.Names = nil
	}
	if len(b.Names) == 0 {
		b.Names = nil
	}
	return reflect.DeepEqual(a, b)
}

// applyShelfImport puts the items on c's shelf. An entry that is there already is replaced only if it still equals
// the item's Was, so nothing someone else did meanwhile is overwritten. An item that is there as asked counts as done.
func applyShelfImport(c *config.Cluster, items []shelfImportItem) shelfImportAnswer {
	var ans shelfImportAnswer
	list := slices.Clone(c.ReservationShelf)
	at := make(map[string]int, len(list))
	for i, r := range list {
		at[strings.ToLower(r.MAC)] = i
	}
	older := map[string]config.Reservation{}
	for _, sc := range c.Scopes {
		for _, r := range sc.Shelved {
			older[strings.ToLower(r.MAC)] = r
		}
	}
	for _, it := range items {
		mac := strings.ToLower(it.Res.MAC)
		i, listed := at[mac]
		cur, exists := older[mac]
		if listed {
			cur, exists = list[i], true
		}
		switch {
		case exists && sameReservation(cur, it.Res):
		case exists && (it.Was == nil || !sameReservation(cur, *it.Was)):
			ans.Left = append(ans.Left, it.Res.MAC+": put on the shelf or changed there by someone else meanwhile, left as it is")
			continue
		case !exists && it.Was != nil:
			ans.Left = append(ans.Left, it.Res.MAC+": taken off the shelf by someone else meanwhile, not brought back")
			continue
		case listed:
			list[i] = it.Res
		default:
			// An entry an older version kept with a scope is superseded by one in the list; it is not touched.
			at[mac] = len(list)
			list = append(list, it.Res)
		}
		ans.Added++
	}
	c.ReservationShelf = list
	return ans
}

func (j *cfgJournalRuntime) handleShelfImport(w http.ResponseWriter, r *http.Request) {
	var req shelfImportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStageBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request: " + err.Error()})
		return
	}
	if len(req.Items) == 0 || len(req.Items) > config.MaxShelfEntries {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nothing to import, or too much at once"})
		return
	}
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	if _, err := j.syncLocked(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "this core is not up to date: " + err.Error()})
		return
	}
	before, err := datastore.Load(j.path)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "load current config: " + err.Error()})
		return
	}
	after, err := datastore.Load(j.path)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "load current config: " + err.Error()})
		return
	}
	ans := applyShelfImport(after, req.Items)
	if res := after.ValidateExtended(); !res.OK() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": strings.Join(res.Errors, "; ")})
		return
	}
	if err := j.saveThroughJournal(before, after, req.Author); err != nil {
		writeJSON(w, proposeStatus(err), map[string]string{"error": fmt.Sprintf("the shelf was not changed: %v", err)})
		return
	}
	cur, err := datastore.Load(j.path)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reload: " + err.Error()})
		return
	}
	currentConfig.Store(cur)
	writeJSON(w, http.StatusOK, ans)
}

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
	"dnshived/internal/devices"
)

type shelfImportItem struct {
	Res config.Reservation `json:"res"`
	// Was is the shelved entry the operator saw and chose to replace; nil for an entry that is new to them.
	Was *config.Reservation `json:"was,omitempty"`
}

type shelfImportRequest struct {
	Author string            `json:"author"`
	Items  []shelfImportItem `json:"items"`
	// The rest is read only once the devices hold the shelf.
	Removes []config.Reservation `json:"removes,omitempty"`
	Leaving []config.Reservation `json:"leaving,omitempty"`
	Discard []config.Reservation `json:"discard,omitempty"`
	Scopes  []string             `json:"scopes,omitempty"`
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

func (j *cfgJournalRuntime) handleDeviceWrite(w http.ResponseWriter, req shelfImportRequest) {
	out := devices.Request{Author: req.Author, Origin: "shelf", Removes: req.Removes, Leaving: req.Leaving, Discard: req.Discard, Scopes: req.Scopes}
	for _, it := range req.Items {
		out.Puts = append(out.Puts, devices.Put{Res: it.Res, Was: it.Was})
	}
	if len(out.Puts) > 0 {
		list, err := devices.List(j.store.View())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		if len(list)+len(out.Puts) > config.MaxShelfEntries && newEntries(list, out.Puts)+len(list) > config.MaxShelfEntries {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("the shelf holds at most %d entries", config.MaxShelfEntries)})
			return
		}
	}
	ans, err := j.writeDevices(out)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the shelf was not changed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, shelfImportAnswer{Added: ans.Done, Left: ans.Left})
}

func newEntries(list []devices.Device, puts []devices.Put) int {
	have := make(map[string]bool, len(list))
	for _, d := range list {
		have[devices.Key(d.Reservation)] = true
	}
	n := 0
	for _, p := range puts {
		if !have[devices.Key(p.Res)] {
			n++
		}
	}
	return n
}

func (j *cfgJournalRuntime) handleShelfImport(w http.ResponseWriter, r *http.Request) {
	var req shelfImportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStageBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request: " + err.Error()})
		return
	}
	moved, err := devices.Moved(j.store.View())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if n := max(len(req.Items), len(req.Removes), len(req.Leaving), len(req.Discard)); n == 0 || n > config.MaxShelfEntries || !moved && len(req.Items) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nothing to import, or too much at once"})
		return
	}
	if moved {
		j.handleDeviceWrite(w, req)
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

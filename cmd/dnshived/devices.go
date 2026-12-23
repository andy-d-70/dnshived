// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/datastore"
	"dnshived/internal/devices"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
	"dnshived/internal/loglevel"
)

const (
	devicePeerPath  = dataPeerPrefix + "devices"
	deviceRevHeader = "X-Dnshived-Rev"
	deviceCatchUp   = 2 * time.Second
	deviceStepEvery = 5 * time.Second
	deviceSystem    = "dnshived"
	pruneEvery      = time.Hour
)

// deviceWrites orders every device write on the leading core: what a write was checked against cannot change before
// it is committed.
var deviceWrites sync.Mutex

type shelfState struct {
	// Moved says the devices hold the shelf; until then it is in the configuration.
	Moved   bool                 `json:"moved"`
	Entries []config.Reservation `json:"entries"`
}

func (j *cfgJournalRuntime) shelfState() (shelfState, error) {
	v := j.store.View()
	moved, err := devices.Moved(v)
	if err != nil || !moved {
		return shelfState{}, err
	}
	list, err := devices.List(v)
	if err != nil {
		return shelfState{}, err
	}
	return shelfState{Moved: true, Entries: devices.Reservations(list)}, nil
}

// planAndCommit runs plan against the current rows and commits what it returns, on the leading core only.
func (j *cfgJournalRuntime) planAndCommit(req devices.Request) (devices.Answer, error) {
	deviceWrites.Lock()
	defer deviceWrites.Unlock()
	ops, ans, err := devices.Plan(j.store.View(), req, time.Now())
	if err != nil {
		return ans, err
	}
	if err := j.commitOps(ops, req.Author); err != nil {
		return devices.Answer{}, err
	}
	return ans, nil
}

// writeDevices carries out req, on this core when it leads and through the leading core otherwise.
func (j *cfgJournalRuntime) writeDevices(req devices.Request) (devices.Answer, error) {
	if j.node.Role() == dnsrepl.Leader {
		return j.planAndCommit(req)
	}
	var ans devices.Answer
	leader := j.node.Leader()
	addr, ok := j.addrOf(leader)
	if leader == "" || !ok {
		return ans, errNoJournalLeader
	}
	body, err := json.Marshal(req)
	if err != nil {
		return ans, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*proposeWait)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, j.scheme+"://"+addr+devicePeerPath, bytes.NewReader(body))
	if err != nil {
		return ans, err
	}
	r.Header.Set(cfgJournalTokenHeader, j.token)
	client := &http.Client{Transport: j.client.Transport}
	resp, err := client.Do(r)
	if err != nil {
		return ans, fmt.Errorf("send the change to %s: %w", leader, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ans, fmt.Errorf("answer of %s: %w", leader, err)
	}
	if resp.StatusCode != http.StatusOK {
		return ans, fmt.Errorf("%s refused the change: %s", leader, strings.TrimSpace(string(raw[:min(len(raw), 200)])))
	}
	rev, _ := strconv.ParseUint(resp.Header.Get(deviceRevHeader), 10, 64)
	j.awaitRev(rev, deviceCatchUp)
	return ans, json.Unmarshal(raw, &ans)
}

// awaitRev lets this core catch up with a change the leader has saved, so what is read from it next holds the change.
// A follower hears of it within one heartbeat; a leader that does not say its revision is not waited for.
func (j *cfgJournalRuntime) awaitRev(rev uint64, most time.Duration) {
	for end := time.Now().Add(most); j.store.View().Rev() < rev && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
}

func (j *cfgJournalRuntime) handleDevicePeer(allow func(*http.Request) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allow(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get(cfgJournalTokenHeader)), []byte(j.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var req devices.Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStageBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if j.node.Role() != dnsrepl.Leader {
			http.Error(w, "this core does not lead the configuration journal", http.StatusConflict)
			return
		}
		ans, err := j.planAndCommit(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(deviceRevHeader, strconv.FormatUint(j.store.View().Rev(), 10))
		writeJSON(w, http.StatusOK, ans)
	}
}

// deviceLoop moves the shelf into device rows once every core can serve it, and keeps it there.
func (j *cfgJournalRuntime) deviceLoop(ctx context.Context, everyCoreReady func() bool) {
	t := time.NewTicker(deviceStepEvery)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		msg := ""
		if err := j.deviceStep(everyCoreReady); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != last {
			loglevel.Warnf("[DEVICES:ERROR] %s", msg)
		}
		last = msg
	}
}

func (j *cfgJournalRuntime) deviceStep(everyCoreReady func() bool) error {
	if j.node.Role() != dnsrepl.Leader {
		return nil
	}
	s, err := datadb.Read(j.store.View())
	if err != nil || s.State != datadb.Database {
		return err
	}
	moved, err := devices.Moved(j.store.View())
	if err != nil || !moved && !everyCoreReady() {
		return err
	}
	if moved && time.Since(j.lastPrune) >= pruneEvery {
		if err := j.pruneKept(); err != nil {
			return err
		}
	}
	// Loading the configuration from disk costs time on a large cluster: only when there is something to do.
	if moved {
		list, err := devices.List(j.store.View())
		if err != nil {
			return err
		}
		leaving := slices.ContainsFunc(list, func(d devices.Device) bool { return len(d.Leaving) > 0 })
		if own := j.ownConfig(); !leaving && len(own.Shelf()) == 0 {
			return nil
		}
	}
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	if _, err := j.syncLocked(); err != nil {
		return fmt.Errorf("this core is not up to date: %w", err)
	}
	cfg, err := datastore.Load(j.path)
	if err != nil {
		return err
	}
	_, pending, err := datastore.LoadPending(j.dataDir)
	if err != nil {
		return fmt.Errorf("read the pending changes: %w", err)
	}
	// A staged change made from the old shelf would bring entries back, so nothing moves while one waits.
	if shelf := cfg.Shelf(); !pending && (!moved || len(shelf) > 0) {
		if err := j.takeShelfRows(cfg, shelf, moved); err != nil {
			return err
		}
	}
	deviceWrites.Lock()
	defer deviceWrites.Unlock()
	ops, err := devices.Settle(j.store.View(), cfg, pending, time.Now())
	if err != nil {
		return err
	}
	return j.commitOps(ops, deviceSystem)
}

func (j *cfgJournalRuntime) pruneKept() error {
	deviceWrites.Lock()
	defer deviceWrites.Unlock()
	ops := devices.Prune(j.store.View(), time.Now())
	if len(ops) > 0 {
		if err := j.commitOps(ops, deviceSystem); err != nil {
			return fmt.Errorf("remove old kept entries: %w", err)
		}
		loglevel.Infof("[DEVICES] %d kept entries older than 90 days removed", len(ops))
	}
	j.lastPrune = time.Now()
	return nil
}

// takeShelfRows writes the shelf of cfg as device rows, reads them back, and only then takes it out of the
// configuration. The caller holds cfgWriteMu.
func (j *cfgJournalRuntime) takeShelfRows(cfg *config.Cluster, shelf []config.Reservation, moved bool) error {
	req := devices.Request{Author: deviceSystem, Origin: "shelf", KeepClashes: true}
	for _, r := range shelf {
		req.Puts = append(req.Puts, devices.Put{Res: r})
	}
	ans, err := j.planAndCommit(req)
	if err != nil {
		return fmt.Errorf("copy the shelf into device rows: %w", err)
	}
	for _, left := range ans.Left {
		loglevel.Warnf("[DEVICES] kept aside, not on the shelf: %s", left)
	}
	list, err := devices.List(j.store.View())
	if err != nil {
		return err
	}
	if ans.Done+len(ans.Left) != len(shelf) || len(list) < ans.Done {
		return errors.New("the device rows do not hold the whole shelf; it stays in the configuration")
	}
	if !moved {
		mark, err := devices.MarkOp(deviceSystem, time.Now())
		if err != nil {
			return err
		}
		if err := j.commitOps([]dnsstore.Op{mark}, deviceSystem); err != nil {
			return err
		}
		loglevel.Infof("[DEVICES] the shelf (%d entries) is now kept as device rows", ans.Done)
	}
	if len(shelf) == 0 {
		return nil
	}
	next, err := datastore.Load(j.path)
	if err != nil {
		return err
	}
	next.ReservationShelf = nil
	for name, sc := range next.Scopes {
		sc.Shelved = nil
		next.Scopes[name] = sc
	}
	if err := j.saveThroughJournal(cfg, next, deviceSystem); err != nil {
		return fmt.Errorf("take the shelf out of the configuration: %w", err)
	}
	cur, err := datastore.Load(j.path)
	if err != nil {
		return err
	}
	currentConfig.Store(cur)
	return nil
}

// shelfForBackup is the shelf list a backup of cfg carries: the devices once they hold it, else cfg's own. When the
// rows cannot be read the backup says so in the log and keeps what cfg has.
func (j *cfgJournalRuntime) shelfForBackup(cfg *config.Cluster) []config.Reservation {
	st, err := j.shelfState()
	if err != nil {
		loglevel.Warnf("[BACKUP:ERROR] the shelf is missing from this backup: %v", err)
	}
	if !st.Moved {
		return cfg.ReservationShelf
	}
	return st.Entries
}

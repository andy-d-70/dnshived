// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/activation"
	"dnshived/internal/auth"
	"dnshived/internal/cfgjournal"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/datarows"
	"dnshived/internal/datastore"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/loglevel"
)

const (
	dataImportActor = "upgrade"
	dataImportTick  = 10 * time.Second
	dataImportAgain = 5 * time.Minute // after a failed check, which is costly to repeat
	// importRowTime is the measured cost of one row, import and verification on three cores.
	importRowTime = 150 * time.Microsecond
)

// Phases of the automatic move into the database, as the web interface shows them.
const (
	importWaiting = "waiting"
	importRunning = "running"
	importDone    = "done"
	importFailed  = "failed"
)

// dataImporter is the running import, for the calls another core passes on.
var dataImporter atomic.Pointer[dataImport]

type importStatus struct {
	Phase   string  `json:"phase"`
	Reason  string  `json:"reason,omitempty"`
	Entries int     `json:"entries,omitempty"`
	Seconds float64 `json:"seconds,omitempty"` // expected before the import, taken afterwards
}

// dataImport moves the configuration into the database once, after an upgrade: when every core can, on the core that
// leads the journal, and only where no move was ever made or undone.
type dataImport struct {
	// blocker says why the cores cannot take part yet, "" when they all can.
	blocker func() string
	config  func() *config.Cluster
	journal func() *cfgJournalRuntime
	// start switches the configuration journal on in this process.
	start func()
	now   func() time.Time

	mu       sync.Mutex
	waiting  string
	running  bool
	entries  int
	notAgain time.Time
}

func (d *dataImport) set(waiting string, running bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.waiting, d.running = waiting, running
}

func (d *dataImport) step() {
	cfg := d.config()
	if cfg.PSK == "" || !isCoreRole(cfg.Role) || dataSourceIsDatabase(dataDir(cfg)) {
		d.set("", false)
		return
	}
	j := d.journal()
	if j != nil {
		if s, err := datadb.Read(j.store.View()); err != nil || datadb.StateRev(j.store.View()) != 0 || s.State != datadb.Files {
			d.set("", false)
			return
		}
	}
	d.count(cfg)
	if reason := d.blocker(); reason != "" {
		d.set(reason, false)
		return
	}
	if cfg.BackupPassword == "" {
		d.set("set a backup password first", false)
		return
	}
	if j == nil {
		if d.now().Before(d.notAgain) {
			return
		}
		d.set("", false)
		if d.start(); d.journal() == nil {
			d.notAgain = d.now().Add(dataImportAgain)
			d.set("the configuration journal did not start; see the log of this core", false)
		}
		return
	}
	if j.node.Role() != dnsrepl.Leader || d.now().Before(d.notAgain) {
		return
	}
	d.run(j)
}

func (d *dataImport) run(j *cfgJournalRuntime) {
	d.set("", true)
	if err := j.migrate(dataImportActor); err != nil {
		d.notAgain = d.now().Add(dataImportAgain)
		d.set(err.Error(), false)
		return
	}
	d.set("", false)
}

// upgradeNoteFor is what the package scripts print: "" when this node's configuration will not be moved.
func upgradeNoteFor(cfg *config.Cluster) string {
	if cfg.PSK == "" || !isCoreRole(cfg.Role) || dataSourceIsDatabase(dataDir(cfg)) {
		return ""
	}
	entries, err := importEntries(cfg)
	if err != nil {
		return ""
	}
	seconds := max(1, int(math.Ceil((time.Duration(entries) * importRowTime).Seconds())))
	return fmt.Sprintf(`
dnshived: After all cores are upgraded, your configuration is moved into the
database. This takes about %d s for %s entries. A backup is made first. DNS and
DHCP keep running; configuration changes wait until it has finished. If any
check fails, your files stay in use.

`, seconds, groupDigits(entries))
}

// importEntries is the number of rows the configuration becomes.
func importEntries(cfg *config.Cluster) (int, error) {
	tree, err := cfgjournal.Replicated(cfg)
	if err != nil {
		return 0, err
	}
	rows, err := datarows.Split(tree)
	return len(rows), err
}

func groupDigits(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// count keeps the number of rows the configuration becomes, for the expected time.
func (d *dataImport) count(cfg *config.Cluster) {
	d.mu.Lock()
	known := d.entries
	d.mu.Unlock()
	if known > 0 {
		return
	}
	entries, err := importEntries(cfg)
	if err != nil {
		loglevel.Warnf("[DATADB] count the entries to import: %v", err)
		return
	}
	d.mu.Lock()
	d.entries = entries
	d.mu.Unlock()
}

func (d *dataImport) status() importStatus {
	d.mu.Lock()
	out := importStatus{Entries: d.entries, Reason: d.waiting}
	running := d.running
	d.mu.Unlock()
	out.Seconds = (time.Duration(out.Entries) * importRowTime).Seconds()
	var s datadb.State
	if j := d.journal(); j != nil {
		s, _ = datadb.Read(j.store.View())
	}
	switch {
	case s.State == datadb.Database:
		out.Phase, out.Reason = "", ""
		if s.Notice {
			out.Phase, out.Entries, out.Seconds = importDone, s.Rows, float64(s.TookMs)/1000
		}
	case running || s.State == datadb.Copied:
		out.Phase, out.Reason = importRunning, ""
	case s.Notice && s.Reason != "":
		out.Phase, out.Reason = importFailed, s.Reason
	case out.Reason != "":
		out.Phase = importWaiting
	}
	return out
}

// retry and dismiss change the state row, which only the leading core writes.
func (d *dataImport) retry() error {
	j := d.journal()
	if j == nil {
		return errDataUnavailable
	}
	if j.node.Role() != dnsrepl.Leader {
		return errNotLeader
	}
	d.run(j)
	if s := d.status(); s.Phase == importFailed || s.Phase == importWaiting {
		return &importError{s.Reason}
	}
	return nil
}

func (d *dataImport) dismiss() error {
	j := d.journal()
	if j == nil {
		return errDataUnavailable
	}
	if j.node.Role() != dnsrepl.Leader {
		return errNotLeader
	}
	s, err := datadb.Read(j.store.View())
	if err != nil {
		return err
	}
	if !s.Notice {
		return nil
	}
	s.Notice = false
	return j.commitState(s)
}

type importError struct{ reason string }

func (e *importError) Error() string { return strings.TrimSpace(e.reason) }

func (d *dataImport) routes(mux *http.ServeMux, authMw *auth.Middleware) {
	mux.HandleFunc("GET /api/v1/data-import", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.status())
	})
	change := func(what string, run func() error) {
		mux.HandleFunc("POST /api/v1/data-import/"+what, authMw.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
			err := run()
			if j := d.journal(); err == errNotLeader && j != nil && j.node.Leader() != "" {
				_, err = j.callPeer(j.node.Leader(), "import-"+what, dataPeerRequest{})
			}
			if err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, d.status())
		}))
	}
	change("retry", d.retry)
	change("dismiss", d.dismiss)
}

func (d *dataImport) loop(ctx context.Context) {
	t := time.NewTicker(dataImportTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.step()
		}
	}
}

// importBlocker is why the cores cannot move into the database yet, "" when nothing stands in the way.
func importBlocker(observer *cluster.Observer) string {
	if v := evaluateActivation(observer, activation.DatabaseImportVersion); !v.Active {
		waiting := make([]string, 0, len(v.Blocking))
		for _, b := range v.Blocking {
			waiting = append(waiting, b.Name+" ("+b.Reason+")")
		}
		return "not ready yet: " + strings.Join(waiting, ", ")
	}
	// Changes staged without the journal would no longer be shown once it runs.
	if cfg := currentConfig.Load(); cfgJournal.Load() == nil {
		if _, staged, err := datastore.LoadPending(dataDir(cfg)); err != nil || staged {
			return "commit or discard the pending changes first"
		}
	}
	return ""
}

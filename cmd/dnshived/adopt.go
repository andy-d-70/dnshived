// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"crypto/subtle"
	"dnshived/internal/bootstrap"
	"dnshived/internal/datastore"
	"dnshived/internal/loglevel"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dbkeys"
)

// bootstrapAdoptRequest is POST /api/v1/bootstrap/adopt's body.
type bootstrapAdoptRequest struct {
	Code           string          `json:"code"`
	ClusterJSON    json.RawMessage `json:"cluster_json"`
	WebUsersJSON   json.RawMessage `json:"web_users_json,omitempty"`
	WebConfigJSON  json.RawMessage `json:"web_config_json,omitempty"`
	TLSCertPEM     []byte          `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM      []byte          `json:"tls_key_pem,omitempty"`
	CoreTLSCertPEM []byte          `json:"core_tls_cert_pem,omitempty"`
	CoreTLSKeyPEM  []byte          `json:"core_tls_key_pem,omitempty"`
	Switches       []string        `json:"switches,omitempty"`
	JournalStamp   json.RawMessage `json:"journal_stamp,omitempty"`
	DatabaseKeys   json.RawMessage `json:"database_keys,omitempty"`
}

// maxAdoptBytes bounds an adopt push (a sealed, base64-encoded configuration and its files), which is read before the
// join code can be checked. A variable for the tests.
var maxAdoptBytes int64 = 96 << 20

// bootstrapAdoptHandler receives a real cluster.json pushed by a builder
// session, validates it, writes it, and hands off to the real daemon.
func bootstrapAdoptHandler(otp, cfgPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			bootstrapAdoptRequest
			bootstrap.Sealed
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdoptBytes)).Decode(&env); err != nil {
			if tooBig := new(http.MaxBytesError); errors.As(err, &tooBig) {
				loglevel.Warnf("[BOOTSTRAP:ADOPT] push from %s refused: larger than the limit of %d bytes", r.RemoteAddr, tooBig.Limit)
				http.Error(w, fmt.Sprintf("push larger than the limit of %d bytes", tooBig.Limit), http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		req := env.bootstrapAdoptRequest
		if env.IsSealed() {
			plain, err := bootstrap.Open(otp, bootstrap.PurposeCoreAdopt, env.Sealed)
			if err != nil {
				http.Error(w, "wrong join code", http.StatusUnauthorized)
				return
			}
			req = bootstrapAdoptRequest{}
			if err := json.Unmarshal(plain, &req); err != nil {
				http.Error(w, "invalid request body", http.StatusBadRequest)
				return
			}
		} else {
			if subtle.ConstantTimeCompare([]byte(req.Code), []byte(otp)) != 1 {
				http.Error(w, "wrong join code", http.StatusUnauthorized)
				return
			}
			loglevel.Warnf("[BOOTSTRAP:ADOPT] unencrypted adopt push from %s (sender older than 0.9.8.6): the cluster secrets crossed the network in cleartext", r.RemoteAddr)
		}

		var c config.Cluster
		if err := json.Unmarshal(req.ClusterJSON, &c); err != nil {
			http.Error(w, "invalid cluster config: "+err.Error(), http.StatusBadRequest)
			return
		}
		result := c.ValidateExtended()
		if !result.OK() {
			http.Error(w, "cluster config failed validation: "+strings.Join(result.Errors, "; "), http.StatusBadRequest)
			return
		}
		if !c.OwnServers && !dnsmasqInstalled() {
			http.Error(w, "this cluster still uses dnsmasq and this host has none: install it here (package dnsmasq-base or dnsmasq), or switch own_servers on in the cluster first", http.StatusConflict)
			return
		}

		if len(req.CoreTLSCertPEM) > 0 && len(req.CoreTLSKeyPEM) > 0 && c.TLSCert != "" && c.TLSKey != "" {
			os.MkdirAll(filepath.Dir(c.TLSCert), 0o755)
			os.MkdirAll(filepath.Dir(c.TLSKey), 0o755)
			if err := config.ReplaceFile(c.TLSCert, req.CoreTLSCertPEM, 0o644); err != nil {
				loglevel.Warnf("[BOOTSTRAP:ADOPT] write core TLS cert %s: %v", c.TLSCert, err)
			}
			if err := config.ReplaceFile(c.TLSKey, req.CoreTLSKeyPEM, 0o600); err != nil {
				loglevel.Warnf("[BOOTSTRAP:ADOPT] write core TLS key %s: %v", c.TLSKey, err)
			}
		}

		if err := installDatabaseKeys(&c, req.DatabaseKeys); err != nil {
			http.Error(w, "write database keys: "+err.Error(), http.StatusInternalServerError)
			return
		}

		applyAdoptSwitches(req.Switches, adoptSwitchFiles)
		writeAdoptJournalStamp(cfgPath, req.JournalStamp)

		// Last: this file turns the node into a configured one, so everything it needs is already there.
		if err := datastore.Create(cfgPath, req.ClusterJSON); err != nil {
			http.Error(w, "write config: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Best-effort: a working core cluster matters more than the web UI
		// convenience layer coming up immediately.
		writeAndStartWebUI(req.WebUsersJSON, req.WebConfigJSON, req.TLSCertPEM, req.TLSKeyPEM)
		reenableHelperAfterAdopt()
		stopProbeDaemonsOnThisHost()

		loglevel.Infof("[BOOTSTRAP:ADOPT] real cluster config received and written (role=%s, cluster_id=%s) — restarting as a configured daemon", c.Role, c.ClusterID)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}

		reExecSoon()
	}
}

// installDatabaseKeys keeps the store keys the cluster sent; without any (an older sender) they are derived from the
// cluster key at the first start.
func installDatabaseKeys(c *config.Cluster, raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	aside, err := dbkeys.Install(dbkeys.Path(dataDir(c)), c.ClusterID, raw)
	if aside != "" {
		loglevel.Warnf("[BOOTSTRAP:ADOPT] the key file already here was kept as %s", aside)
	}
	return err
}

// writeAdoptJournalStamp keeps the journal position the adopting core sent next to the configuration; the journal
// only uses it while the file's content matches it.
func writeAdoptJournalStamp(cfgPath string, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var st struct {
		Rev uint64 `json:"rev"`
		Sum string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.Rev == 0 || len(st.Sum) != 64 {
		loglevel.Warnf("[BOOTSTRAP:ADOPT] journal position not usable, the journal starts from the beginning: %s", raw)
		return
	}
	if err := config.ReplaceFile(cfgPath+".journal", raw, 0o600); err != nil {
		loglevel.Warnf("[BOOTSTRAP:ADOPT] keep the journal position: %v", err)
		return
	}
	loglevel.Infof("[BOOTSTRAP:ADOPT] journal position %d taken over", st.Rev)
}

// applyAdoptSwitches creates the switch files the adopting core runs with; only names of allowed are accepted.
func applyAdoptSwitches(names, allowed []string) {
	for _, name := range names {
		i := slices.IndexFunc(allowed, func(p string) bool { return filepath.Base(p) == name })
		if i < 0 {
			loglevel.Warnf("[BOOTSTRAP:ADOPT] switch %q is not one a core takes over; ignored", name)
			continue
		}
		if err := config.ReplaceFile(allowed[i], nil, 0o644); err != nil {
			loglevel.Warnf("[BOOTSTRAP:ADOPT] switch on %s: %v", allowed[i], err)
			continue
		}
		loglevel.Infof("[BOOTSTRAP:ADOPT] switched on %s like the cluster", allowed[i])
	}
}

// reExecSoon re-executes once the reply is out. The hook is read now, not when the timer ends.
func reExecSoon() {
	reExec := currentReExec()
	go func() {
		time.Sleep(300 * time.Millisecond)
		reExec()
	}()
}

// reExecHook replaces reExecAsConfiguredDaemon in tests. Atomic: goroutines of one test can outlive it and read it
// while the next test sets its own.
var reExecHook atomic.Pointer[func()]

func currentReExec() func() {
	if f := reExecHook.Load(); f != nil {
		return *f
	}
	return reExecAsConfiguredDaemon
}

func setReExec(f func()) (restore func()) {
	old := reExecHook.Swap(&f)
	return func() { reExecHook.Store(old) }
}

// reExecAsConfiguredDaemon replaces this process's image in place with a
// fresh invocation of the same binary and the same arguments.
func reExecAsConfiguredDaemon() {
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("[BOOTSTRAP:ADOPT] find own executable path: %v", err)
	}
	loglevel.Infof("[BOOTSTRAP:ADOPT] re-executing as the now-configured daemon")
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
		log.Fatalf("[BOOTSTRAP:ADOPT] re-exec: %v", err)
	}
}

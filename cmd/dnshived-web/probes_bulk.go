// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"log"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"

	"dnshived/internal/config"
)

// bulkProbing switches probing of the named scopes. Disabled scopes are left alone: probing goes off and on
// with the scope.
func bulkProbing(scopes map[string]config.ScopeConfig, names []string, off bool) (map[string]config.ScopeConfig, []string, []string) {
	out := maps.Clone(scopes)
	var changed, skipped []string
	for _, name := range sortedUnique(names) {
		sc, ok := out[name]
		switch {
		case !ok:
			skipped = append(skipped, name+": no longer there")
		case sc.DNSMasqDisabled:
			skipped = append(skipped, name+": the scope is disabled")
		case sc.ProbeDisabled == off:
			skipped = append(skipped, name+": already as asked")
		default:
			sc.ProbeDisabled = off
			out[name] = sc
			changed = append(changed, name)
		}
	}
	return out, changed, skipped
}

func handleProbesBulk(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		action, names := r.PostForm.Get("action"), r.PostForm["name"]
		if len(names) == 0 || (action != "probe-on" && action != "probe-off") {
			http.Error(w, "choose scopes and an action", http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		next, changed, skipped := bulkProbing(c.Scopes, names, action == "probe-off")
		user, _ := userFromContext(r)
		res := bulkResult{user: user.Name, Skipped: skipped, Done: fmt.Sprintf("%s: %d scope(s) staged", action, len(changed))}
		id, err := bulkResults.put(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(changed) == 0 {
			http.Redirect(w, r, "/probes?bulk="+id+"#results", http.StatusSeeOther)
			return
		}
		payload := clusterPushPayloadFrom(c)
		payload.Scopes = next
		pushCandidateAndRenderResult(w, cfg, payload, user, "/probes?bulk="+id+"#results", "back to probes")
	}
}

// probeNowParallel limits the probes of one "probe now" over a selection; each can take about 20 seconds.
const probeNowParallel = 4

var probeNowRunning atomic.Bool

// startProbes triggers a probe of every scope on every probe host in the background, a few at a time. It reports
// false while an earlier run is still going.
func startProbes(hosts []NodeConfig, scopes []string, trigger func(NodeConfig, string) error, done func(failed int)) bool {
	if !probeNowRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer probeNowRunning.Store(false)
		var wg sync.WaitGroup
		var failed atomic.Int64
		slots := make(chan struct{}, probeNowParallel)
		for _, host := range hosts {
			for _, scope := range scopes {
				slots <- struct{}{}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-slots }()
					if err := trigger(host, scope); err != nil {
						failed.Add(1)
					}
				}()
			}
		}
		wg.Wait()
		done(int(failed.Load()))
	}()
	return true
}

func handleProbesBulkNow(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		c, _, err := firstReachableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		var scopes, skipped []string
		for _, name := range sortedUnique(r.PostForm["name"]) {
			switch sc, ok := c.Scopes[name]; {
			case !ok:
				skipped = append(skipped, name+": no longer there")
			case sc.DNSMasqDisabled || sc.ProbeDisabled:
				skipped = append(skipped, name+": probing is off")
			default:
				scopes = append(scopes, name)
			}
		}
		user, _ := userFromContext(r)
		res := bulkResult{user: user.Name, Skipped: skipped, Done: "Nothing to probe"}
		if len(scopes) > 0 && len(cfg.ProbeHosts) > 0 {
			started := startProbes(cfg.ProbeHosts, scopes, func(host NodeConfig, scope string) error {
				_, err := triggerProbeNow(host, scope)
				return err
			}, func(failed int) {
				if failed > 0 {
					log.Printf("[PROBE] probe now: %d probe(s) failed", failed)
				}
			})
			if started {
				res.Done = fmt.Sprintf("Probing %d scope(s), %d at a time; the results appear below", len(scopes), probeNowParallel)
			} else {
				res.Done = "An earlier probe run is still going; nothing started"
			}
		}
		id, err := bulkResults.put(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/probes?bulk="+id+"#results", http.StatusSeeOther)
	}
}

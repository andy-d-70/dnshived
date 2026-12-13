// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"dnshived/internal/activation"
	"dnshived/internal/agent"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/loglevel"
	"dnshived/internal/relaygate"
	"dnshived/internal/relayrender"
)

// cutoverMinStreak is how many comparisons in a row the shadow must have agreed with dnsmasq before a scope may
// move to the relays' own server.
const cutoverMinStreak = 20

type cutoverCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type cutoverReport struct {
	Scope   string         `json:"scope"`
	Node    string         `json:"node"`
	Serving bool           `json:"serving"`
	Ready   bool           `json:"ready"`
	Checks  []cutoverCheck `json:"checks"`
}

// cutoverInputs are what one core knows for the check; gathered apart so the decision can be tested.
type cutoverInputs struct {
	conversion string
	versions   activation.Result
	storeOn    bool
	storeOK    bool
	importAt   bool
	importErr  string
	serving    bool
	shadow     *relaygate.ShadowView
	shadowErr  string
}

func decideCutover(scope, node string, in cutoverInputs) cutoverReport {
	rep := cutoverReport{Scope: scope, Node: node, Serving: in.serving}
	add := func(name string, ok bool, detail string) {
		rep.Checks = append(rep.Checks, cutoverCheck{Name: name, OK: ok, Detail: detail})
	}
	add("conversion", in.conversion == "", in.conversion)
	vdetail := ""
	if !in.versions.Active {
		vdetail = versionBlockers(in.versions)
	}
	add("versions", in.versions.Active, vdetail)
	switch {
	case !in.storeOn:
		add("lease_store", false, "the lease store is off (/etc/dnshived/lease-store.enable on every core)")
	case !in.storeOK:
		add("lease_store", false, "the lease store has no leader yet")
	default:
		add("lease_store", true, "")
	}
	switch {
	case !in.importAt:
		add("import", false, "dnsmasq's leases have not been copied yet")
	case in.importErr != "":
		add("import", false, "the last copy of dnsmasq's leases failed: "+in.importErr)
	default:
		add("import", true, "")
	}
	add("serving", in.serving, map[bool]string{false: "this core does not serve the scope; ask the serving core"}[in.serving])
	switch {
	case !in.serving:
		add("shadow", false, "only the serving core compares")
	case in.shadowErr != "":
		add("shadow", false, "relay status: "+in.shadowErr)
	case in.shadow == nil:
		add("shadow", false, "no comparison yet for this scope")
	case in.shadow.Streak < cutoverMinStreak:
		add("shadow", false, fmt.Sprintf("%d of %d comparisons in a row agree so far", in.shadow.Streak, cutoverMinStreak))
	default:
		add("shadow", true, fmt.Sprintf("%d comparisons in a row agree", in.shadow.Streak))
	}
	rep.Ready = true
	for _, c := range rep.Checks {
		rep.Ready = rep.Ready && c.OK
	}
	return rep
}

func versionBlockers(res activation.Result) string {
	var names []string
	for _, b := range res.Blocking {
		names = append(names, fmt.Sprintf("%s (%s)", b.Name, b.Reason))
	}
	return "every core must run " + res.Required + " or newer: " + strings.Join(names, ", ")
}

// localCutoverReport gathers this core's view of scope.
func localCutoverReport(scope string, ag *agent.Agent, observer *cluster.Observer, relay *relaygate.Client) cutoverReport {
	cfg := currentConfig.Load()
	in := cutoverInputs{conversion: relayrender.ServeCheck(*cfg, scope), versions: evaluateActivation(observer, activation.OwnDHCPVersion)}
	if _, ok := cfg.Scopes[scope]; !ok {
		in.conversion = "no such scope"
	}
	if rt := leaseStore.Load(); rt != nil {
		in.storeOn, in.storeOK = true, rt.healthy.Load()
		rt.imp.mu.Lock()
		in.importAt, in.importErr = !rt.imp.at.IsZero(), rt.imp.err
		rt.imp.mu.Unlock()
	}
	in.serving = slices.Contains(ag.Serving(), scope)
	if in.serving {
		sc := cfg.Scopes[scope]
		views, err := relay.Shadows()
		if err != nil {
			in.shadowErr = err.Error()
		} else if v, ok := views[ag.ScopeInterface(sc)]; ok {
			in.shadow = &v
		}
	}
	return decideCutover(scope, cfg.NodeID, in)
}

func cutoverHandler(ag *agent.Agent, observer *cluster.Observer, relay *relaygate.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, localCutoverReport(r.PathValue("scope"), ag, observer, relay))
	}
}

// clusterCutoverReady asks this core and every peer; the core that serves the scope decides.
func clusterCutoverReady(scope string, ag *agent.Agent, observer *cluster.Observer, relay *relaygate.Client) (bool, string) {
	self := localCutoverReport(scope, ag, observer, relay)
	if self.Serving {
		return self.Ready, failedChecks(self)
	}
	cfg := currentConfig.Load()
	scheme := "http"
	if cfg.TLSEnabled() {
		scheme = "https"
	}
	token := anyAPIToken(cfg.APITokens)
	for _, addr := range cfg.Peers {
		if observer != nil && observer.BelievedDown(addr) {
			continue
		}
		raw, err := fetchJSONFrom(scheme, addr, "/api/v1/dhcp/cutover/"+url.PathEscape(scope), token)
		if err != nil {
			continue
		}
		var rep cutoverReport
		if json.Unmarshal(raw, &rep) != nil || !rep.Serving {
			continue
		}
		return rep.Ready, failedChecks(rep)
	}
	return false, "no reachable core serves the scope right now, so nobody can confirm the comparison"
}

func failedChecks(rep cutoverReport) string {
	var parts []string
	for _, c := range rep.Checks {
		if !c.OK {
			parts = append(parts, c.Name+": "+c.Detail)
		}
	}
	return strings.Join(parts, "; ")
}

// cutoverGuard checks every scope next turns over to the relays' own server; nil error = allowed. Turning it
// off is never refused. Installed by main; nil in tests that do not need it.
var cutoverGuard func(live, next *config.Cluster) error

// cutoverEvent records a forced cutover in the event log; installed by main.
var cutoverEvent func(msg string)

func newCutoverGuard(ag *agent.Agent, observer *cluster.Observer, relay *relaygate.Client) func(live, next *config.Cluster) error {
	return func(live, next *config.Cluster) error {
		if added := addedOnServer(live, next); len(added) > 0 {
			if v := evaluateActivation(observer, activation.OwnDHCPVersion); !v.Active {
				return fmt.Errorf("scope %s cannot use the own DHCP server yet: %s", added[0], versionBlockers(v))
			}
		}
		for _, name := range switchedOn(live, next) {
			if ok, why := clusterCutoverReady(name, ag, observer, relay); !ok {
				return fmt.Errorf("scope %s cannot move to the own DHCP server yet: %s", name, why)
			}
		}
		return nil
	}
}

// switchedOn lists the existing scopes whose dhcp_local_server goes from off to on.
func switchedOn(live, next *config.Cluster) []string {
	var out []string
	for name, sc := range next.Scopes {
		if old, ok := live.Scopes[name]; ok && sc.DHCPLocalServer && !old.DHCPLocalServer {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// addedOnServer lists new (or restored) scopes with dhcp_local_server: no core serves them yet, so there is
// nothing to compare; only the cores' versions are checked.
func addedOnServer(live, next *config.Cluster) []string {
	var out []string
	for name, sc := range next.Scopes {
		if _, ok := live.Scopes[name]; !ok && sc.DHCPLocalServer {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// checkCutover runs the guard unless forced; a forced cutover is logged.
func checkCutover(live, next *config.Cluster, force bool, author string) error {
	if cutoverGuard == nil || len(switchedOn(live, next))+len(addedOnServer(live, next)) == 0 {
		return nil
	}
	err := cutoverGuard(live, next)
	if err != nil && force {
		loglevel.Warnf("[CUTOVER] %s forced the move to the own DHCP server although: %v", author, err)
		if cutoverEvent != nil {
			cutoverEvent(fmt.Sprintf("%s forced a scope to the own DHCP server: %v", author, err))
		}
		return nil
	}
	return err
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/webauth"
)

const supportLogLines = 1000

var supportUnits = []string{
	"dnshived.service", "dnshived-helper.service", "dnshived-web.service", "dnshived-dhcp-relay.service",
	"dnshived-dnsrelay.service", "dnshived-keepalived.service", "dnshived-keepalived-mgmt.service",
}

// The parts of a node's status that go into the file; everything else stays out.
var supportStatusKeys = []string{
	"role", "version", "os", "state", "healthy", "state_since", "server_time", "epoch", "generation", "ready",
	"peers_visible", "peers_unreachable", "config_revision", "membership_epoch", "outage_rules", "config_journal",
	"lease_store", "store_problems", "store_check", "plane_warnings", "features", "decommissioning", "mgmt_vip_state",
}

const supportReadme = `dnshived support file

Per core: its state (status.json), its services (daemons.json) and the last lines of each service's log.

Passwords, keys and join codes are removed. Scope names, addresses, MAC addresses, host and domain names and user
names are replaced by placeholders (scope-1, ip-1, mac-1, ...), the same one for the same value within this file.
No configuration, scope data, leases or DNS records are included.

Look through the file before you send it: a name the configuration does not hold can still appear in a log line.
`

type supportNode struct {
	name    string
	status  map[string]any
	daemons []map[string]any
	logs    map[string][]string
	errs    []string
}

func collectSupport(node NodeConfig, withLogs bool) supportNode {
	out := supportNode{name: node.Name, logs: map[string][]string{}}
	var status map[string]any
	if code, err := doGet(httpClient, node, "/api/v1/status", &status); err != nil || code != http.StatusOK {
		out.errs = append(out.errs, fmt.Sprintf("status: HTTP %d %v", code, err))
		return out // a node that does not answer is not asked for more
	}
	out.status = map[string]any{}
	for _, k := range supportStatusKeys {
		if v, ok := status[k]; ok {
			out.status[k] = v
		}
	}
	var d struct {
		Daemons []map[string]any `json:"daemons"`
	}
	if code, err := doGet(httpClient, node, "/api/v1/daemons", &d); err != nil || code != http.StatusOK {
		out.errs = append(out.errs, fmt.Sprintf("services: HTTP %d %v", code, err))
	}
	for _, e := range d.Daemons {
		if unit, _ := e["unit"].(string); !strings.HasPrefix(unit, "dhcp-relay: ") {
			out.daemons = append(out.daemons, e)
		}
	}
	if !withLogs {
		return out
	}
	for _, unit := range supportUnits {
		lines, err := fetchDaemonLog(node, unit, supportLogLines)
		if err != nil {
			out.errs = append(out.errs, fmt.Sprintf("log %s: %v", unit, err))
			continue
		}
		out.logs[unit] = lines
	}
	return out
}

// buildSupportFile writes the zip. cluster is nil when the configuration cannot be read: names cannot be replaced
// then, so the logs stay out.
func buildSupportFile(w io.Writer, nodes []NodeConfig, cluster *config.Cluster, users []webauth.User) error {
	r := newRedactor()
	note := ""
	if cluster != nil {
		if err := r.learn(*cluster); err != nil {
			return err
		}
	} else {
		note = "The configuration could not be read, so names could not be replaced: the logs are left out.\n"
	}
	for _, u := range users {
		r.name("user", u.Name)
	}
	for _, n := range nodes {
		r.secret(n.AdminToken)
		if n.DisplayName != "" {
			r.name("node", n.DisplayName)
		}
	}
	got := make([]supportNode, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = collectSupport(n, cluster != nil)
		}()
	}
	wg.Wait()

	z := zip.NewWriter(w)
	add := func(name, content string) error {
		f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return err
		}
		_, err = io.WriteString(f, content)
		return err
	}
	summary := note
	if cluster != nil {
		summary += fmt.Sprintf("cores: %d\nscopes: %d\nparked scopes: %d\nown_servers: %v\nkeep_dnsmasq: %v\n",
			len(nodes), len(cluster.Scopes), len(cluster.ParkedScopes), cluster.OwnServers, cluster.KeepDnsmasq)
	}
	if err := add("README.txt", supportReadme+"\n"+summary); err != nil {
		return err
	}
	for i, n := range got {
		dir := fmt.Sprintf("node-%d/", i+1)
		if strings.HasPrefix(n.name, "core-") {
			dir = r.line(n.name) + "/"
		}
		for name, v := range map[string]any{"status.json": n.status, "daemons.json": n.daemons} {
			b, err := json.MarshalIndent(v, "", " ")
			if err != nil {
				return err
			}
			if err := add(dir+name, r.text(string(b))+"\n"); err != nil {
				return err
			}
		}
		for _, unit := range slices.Sorted(maps.Keys(n.logs)) {
			var b bytes.Buffer
			for _, l := range n.logs[unit] {
				b.WriteString(r.journalLine(l, strings.TrimSuffix(dir, "/")) + "\n")
			}
			if err := add(dir+"logs/"+strings.TrimSuffix(unit, ".service")+".log", b.String()); err != nil {
				return err
			}
		}
		if len(n.errs) > 0 {
			if err := add(dir+"errors.txt", r.text(strings.Join(n.errs, "\n"))+"\n"); err != nil {
				return err
			}
		}
	}
	return z.Close()
}

// handleSupportFile answers GET /support-file with the zip.
func handleSupportFile(ref *configRef, store *webauth.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes := nodesIncludingSelf(ref.Load())
		var cluster *config.Cluster
		if c, _, _, err := currentEditableConfig(nodes); err == nil {
			cluster = &c
		}
		var b bytes.Buffer
		if err := buildSupportFile(&b, nodes, cluster, store.List()); err != nil {
			http.Error(w, "could not build the support file: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="dnshived-support-`+time.Now().UTC().Format("20060102-150405")+`.zip"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b.Bytes())
	}
}

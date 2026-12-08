// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
	"dnshived/internal/dnscentralrender"
	"dnshived/internal/dnsdata"
	"dnshived/internal/dnsrelayrender"
	"dnshived/internal/loglevel"
	"dnshived/internal/ownership"
)

// dnsFilesEnableFile lets the relay answer the configured DNS records itself. What it does not hold still goes to
// the central dnsmasq.
const dnsFilesEnableFile = "/etc/dnshived/dns-files.enable"

// dnsDirectEnableFile additionally lets the relay forward to the cluster's DNS servers itself, without the central
// dnsmasq. It has no effect while something would still need dnsmasq.
const dnsDirectEnableFile = "/etc/dnshived/dns-direct.enable"

const fileTableName = "dnstable-files.bin"

func dnsFilesEnabled() bool {
	_, err := os.Stat(dnsFilesEnableFile)
	return err == nil
}

// fileTable publishes the relay's answer table for one configuration after another. Not safe for concurrent use.
type fileTable struct {
	path   string
	chown  func(string) error
	cfg    *config.Cluster
	leases *[]config.DNSRecord
	direct bool
	why    string
	digest [32]byte
	wrote  bool
}

// update writes the table of c unless it is already published. With query logging on the table stays empty, because
// the log is written by dnsmasq and an answer from the relay would be missing from it. A table that cannot be built
// is replaced by an empty one: forwarding everything is right, an outdated answer is not.
func (f *fileTable) update(c *config.Cluster, leases *[]config.DNSRecord) {
	if c == nil || c == f.cfg && leases == f.leases {
		return
	}
	var records []config.DNSRecord
	if !c.CoreDNSQueryLogging {
		records = dnscentralrender.Records(*c)
		if leases != nil {
			records = append(records, *leases...)
		}
	}
	spec, errs := dnsdata.SpecFromRecords(records, uint32(time.Now().Unix()), dnsStoreNegTTL)
	table, err := spec.Build()
	if err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] %v; the relay forwards every query", err)
		f.setDirect(c, leases, "the answer table cannot be built")
		spec = &dnsanswer.Spec{Serial: spec.Serial, NegTTL: spec.NegTTL}
		if table, err = spec.Build(); err != nil {
			loglevel.Warnf("[DNSFILES:ERROR] empty table: %v", err)
			return
		}
	}
	unbuilt := ""
	if len(errs) > 0 {
		unbuilt = "a record cannot be answered by the relay: " + errs[0].Error()
	}
	if f.wrote && table.Digest() == f.digest {
		f.cfg, f.leases = c, leases
		f.setDirect(c, leases, unbuilt)
		return
	}
	if err := config.ReplaceFile(f.path, dnsanswer.EncodeTable(spec, table.Digest()), 0o640); err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] write %s: %v", f.path, err)
		return
	}
	if err := f.chown(f.path); err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] chown %s: %v", f.path, err)
		return
	}
	f.cfg, f.leases, f.digest, f.wrote = c, leases, table.Digest(), true
	f.setDirect(c, leases, unbuilt)
	loglevel.Infof("[DNSFILES] answer table: %d names, %d records", table.Names(), table.Records())
	if len(errs) > 0 {
		loglevel.Warnf("[DNSFILES] %d record(s) left to dnsmasq, first: %v", len(errs), errs[0])
	}
}

// directServers returns the cluster's DNS servers in the form the relay takes: IPv4, port 53.
func directServers(c *config.Cluster) ([]string, string) {
	if c.ScopeDefaults == nil || len(c.ScopeDefaults.Upstream) == 0 {
		return nil, "no DNS servers to forward to are configured"
	}
	var out []string
	for _, s := range c.ScopeDefaults.Upstream {
		addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimSpace(s), "#53"))
		if err != nil || !addr.Is4() {
			return nil, "the relay cannot forward to " + s + " (IPv4 addresses on port 53 only)"
		}
		out = append(out, addr.String())
	}
	return out, ""
}

// setDirect points the relay at the cluster's DNS servers when nothing is left that only dnsmasq can do, and back to
// dnsmasq otherwise. The table has been written before.
func (f *fileTable) setDirect(c *config.Cluster, leases *[]config.DNSRecord, problem string) {
	if !f.direct {
		return
	}
	servers, why := directServers(c)
	switch {
	case problem != "":
		why = problem
	case c.CoreDNSQueryLogging:
		why = "DNS query logging is on and written by dnsmasq"
	case leases == nil:
		why = "the DHCP client names are not known yet"
	}
	if why != "" {
		servers = nil
	}
	dnsrelayrender.SetDirectUpstreams(servers)
	if state := why + strings.Join(servers, ","); state != f.why {
		f.why = state
		if why != "" {
			loglevel.Infof("[DNSDIRECT] DNS still goes through dnsmasq: %s", why)
		} else {
			loglevel.Infof("[DNSDIRECT] the relay forwards to %s itself", strings.Join(servers, ", "))
		}
	}
}

// startFileTable keeps the table current. With the switch off, a table left from an earlier run is emptied, so a
// relay that still names it forwards everything.
func startFileTable(leases func() *[]config.DNSRecord) {
	f := &fileTable{path: filepath.Join(dataDir(currentConfig.Load()), fileTableName), chown: ownership.Dnshived}
	if dnsStoreEnabled() || !dnsFilesEnabled() {
		if _, err := os.Stat(f.path); err == nil {
			f.update(&config.Cluster{}, nil)
		}
		return
	}
	_, err := os.Stat(dnsDirectEnableFile)
	f.direct = err == nil
	f.update(currentConfig.Load(), leases())
	go func() {
		for range time.Tick(time.Second) {
			f.update(currentConfig.Load(), leases())
		}
	}()
}

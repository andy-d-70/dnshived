// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"path/filepath"
	"slices"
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

// fileTable publishes the relay's answer table for one configuration after another. The relay answers and forwards
// itself while the cluster serves without dnsmasq (config own_servers), or where the switch files say so. Not safe
// for concurrent use.
type fileTable struct {
	path      string
	storePath string // set when the DNS store is on
	// cutover reports whether the store is the authority for the records; known is false while it is not open.
	cutover   func() (authoritative, known bool)
	fromStore bool
	chown     func(string) error
	cfg       *config.Cluster
	leases    *[]config.DNSRecord
	// published are the reservation names of the table last written.
	published []dnsdata.ReservedName
	// names were resolved from plan at the lease revision leaseRev.
	names    []dnsdata.ReservedName
	plan     *dnsdata.NamePlan
	leaseRev uint64
	files    bool // dns-files.enable
	direct   bool // dns-direct.enable
	why      string
	digest   [32]byte
	wrote    bool
}

// off stops the relay from being pointed at a table: one left from an earlier run is emptied, so a relay that still
// names it forwards everything.
func (f *fileTable) off() {
	dnsrelayrender.SetDirectUpstreams(nil)
	dnsrelayrender.SetTableFiles("", filepath.Join(filepath.Dir(f.path), "dnstable.bin"), f.path)
	if _, err := os.Stat(f.path); err == nil {
		f.write(&dnsanswer.Spec{NegTTL: dnsStoreNegTTL})
		f.wrote = false
	}
}

func (f *fileTable) write(spec *dnsanswer.Spec) (*dnsanswer.Table, bool) {
	table, err := spec.Build()
	if err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] %v", err)
		return nil, false
	}
	if f.wrote && table.Digest() == f.digest {
		return table, true
	}
	if err := config.ReplaceFile(f.path, dnsanswer.EncodeTable(spec, table.Digest()), 0o644); err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] write %s: %v", f.path, err)
		return nil, false
	}
	if err := f.chown(f.path); err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] chown %s: %v", f.path, err)
		return nil, false
	}
	f.digest, f.wrote = table.Digest(), true
	loglevel.Infof("[DNSFILES] answer table: %d names, %d records", table.Names(), table.Records())
	return table, true
}

// reservationNames reads the leases again only after the plan or a lease row changed.
func (f *fileTable) reservationNames(c *config.Cluster) []dnsdata.ReservedName {
	plan := namePlan(c, firstLocalDomain(c))
	var rev uint64
	if l := leaseStore.Load(); l != nil {
		rev = l.store.View().Rev()
	}
	if plan != f.plan || rev != f.leaseRev {
		f.plan, f.leaseRev, f.names = plan, rev, plan.Resolve(deviceLeases)
	}
	return f.names
}

// update writes the table of c unless it is already published. While dnsmasq writes the query log the table stays
// empty, because an answer from the relay would be missing from it. A table that cannot be built is replaced by an
// empty one: forwarding everything is right, an outdated answer is not.
func (f *fileTable) update(c *config.Cluster, leases *[]config.DNSRecord) {
	if c == nil {
		return
	}
	fromStore := f.storePath != ""
	// Until the DNS cutover the configuration holds the records, and without dnsmasq the relay must get them here.
	if fromStore && c.OwnServers && f.cutover != nil {
		authoritative, known := f.cutover()
		fromStore = authoritative || !known
	}
	// Without the store these are the only source of the names under the local domain and of names following a device.
	var names []dnsdata.ReservedName
	if !fromStore && c.OwnServers {
		names = f.reservationNames(c)
	}
	if c == f.cfg && leases == f.leases && fromStore == f.fromStore && slices.Equal(names, f.published) {
		return
	}
	f.fromStore = fromStore
	if fromStore {
		dnsrelayrender.SetTableFiles(f.storePath)
		f.setDirect(c, leases, "")
		f.cfg, f.leases = c, leases
		return
	}
	if !f.files && !c.OwnServers {
		f.off()
		f.cfg, f.leases = c, leases
		return
	}
	// The client names of the last run stay in the table until this run knows them.
	if _, err := os.Stat(f.path); err == nil && c.OwnServers && leases == nil && !f.wrote {
		dnsrelayrender.SetTableFiles(f.path)
		f.setDirect(c, leases, "")
		return
	}
	var records []config.DNSRecord
	if c.OwnServers || !c.CoreDNSQueryLogging {
		if c.OwnServers {
			records = dnsdata.ConfigRecords(c)
		} else {
			records = dnscentralrender.Records(*c)
		}
		if leases != nil {
			records = append(records, *leases...)
		}
	}
	spec, errs := dnsdata.SpecFromRecords(records, uint32(time.Now().Unix()), dnsStoreNegTTL)
	dnsdata.MergeReserved(spec, names, 0)
	problem := ""
	if len(errs) > 0 {
		problem = "a record cannot be answered by the relay: " + errs[0].Error()
	}
	if _, err := spec.Build(); err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] %v; the relay forwards every query", err)
		problem = "the answer table cannot be built"
		spec, errs = &dnsanswer.Spec{Serial: spec.Serial, NegTTL: spec.NegTTL}, nil
	}
	if _, ok := f.write(spec); !ok {
		return
	}
	if len(errs) > 0 && (f.cfg == nil || f.cfg != c) {
		loglevel.Warnf("[DNSFILES] %d record(s) the relay cannot answer, first: %v", len(errs), errs[0])
	}
	f.cfg, f.leases, f.published = c, leases, names
	dnsrelayrender.SetTableFiles(f.path)
	f.setDirect(c, leases, problem)
}

// usableServers splits the cluster's DNS servers into those the relay takes and those it cannot use.
func usableServers(c *config.Cluster) (ok, bad []string) {
	ok = []string{}
	if c.ScopeDefaults == nil {
		return ok, nil
	}
	for _, s := range c.ScopeDefaults.Upstream {
		s = strings.TrimSpace(s)
		if dnsrelayrender.ValidServer(s) {
			ok = append(ok, s)
		} else {
			bad = append(bad, s)
		}
	}
	return ok, bad
}

// directServers returns the cluster's DNS servers in the form the relay takes, or why one of them cannot be used.
func directServers(c *config.Cluster) ([]string, string) {
	ok, bad := usableServers(c)
	if len(bad) > 0 {
		return nil, "the relay cannot forward to " + bad[0]
	}
	return ok, ""
}

// setDirect points the relay at the cluster's DNS servers. Without own_servers that happens only when nothing is left
// that only dnsmasq can do; with it there is no dnsmasq to go back to.
func (f *fileTable) setDirect(c *config.Cluster, leases *[]config.DNSRecord, problem string) {
	if !f.direct && !c.OwnServers {
		dnsrelayrender.SetDirectUpstreams(nil)
		return
	}
	servers, why := directServers(c)
	var left []string
	if c.OwnServers {
		// There is no dnsmasq to go back to: one bad entry must not end all forwarding.
		servers, left = usableServers(c)
		why = ""
	}
	if !c.OwnServers {
		switch {
		case problem != "":
			why = problem
		case c.CoreDNSQueryLogging:
			why = "DNS query logging is on and written by dnsmasq"
		case leases == nil:
			why = "the DHCP client names are not known yet"
		case len(servers) == 0:
			why = "no DNS servers to forward to are configured"
		}
		if why != "" {
			servers = nil
		}
	}
	dnsrelayrender.SetDirectUpstreams(servers)
	if state := why + strings.Join(servers, ",") + "|" + strings.Join(left, ","); state != f.why {
		f.why = state
		if len(left) > 0 {
			loglevel.Warnf("[DNSDIRECT] DNS server(s) the relay cannot use are left out: %s", strings.Join(left, ", "))
		}
		if why != "" {
			loglevel.Infof("[DNSDIRECT] DNS still goes through dnsmasq: %s", why)
		} else {
			loglevel.Infof("[DNSDIRECT] the relay forwards itself to [%s]", strings.Join(servers, ", "))
		}
	}
}

// startFileTable keeps the table and the relay's forwarding current.
func startFileTable(leases func() *[]config.DNSRecord) {
	cfg := currentConfig.Load()
	f := &fileTable{path: filepath.Join(dataDir(cfg), fileTableName), chown: ownership.Dnshived, files: dnsFilesEnabled()}
	_, err := os.Stat(dnsDirectEnableFile)
	f.direct = err == nil
	if dnsStoreEnabled() {
		f.storePath = filepath.Join(dataDir(cfg), "dnstable.bin")
		f.cutover = func() (bool, bool) {
			s := dnsStoreSvc.Load()
			if s == nil {
				return false, false
			}
			return s.Authoritative(), true
		}
	}
	f.update(cfg, leases())
	go func() {
		for range time.Tick(time.Second) {
			f.update(currentConfig.Load(), leases())
		}
	}()
}

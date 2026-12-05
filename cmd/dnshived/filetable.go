// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"path/filepath"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
	"dnshived/internal/dnscentralrender"
	"dnshived/internal/dnsdata"
	"dnshived/internal/loglevel"
	"dnshived/internal/ownership"
)

// dnsFilesEnableFile lets the relay answer the configured DNS records itself. What it does not hold still goes to
// the central dnsmasq.
const dnsFilesEnableFile = "/etc/dnshived/dns-files.enable"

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
	digest [32]byte
	wrote  bool
}

// update writes the table of c unless it is already published. With query logging on the table stays empty, because
// the log is written by dnsmasq and an answer from the relay would be missing from it. A table that cannot be built
// is replaced by an empty one: forwarding everything is right, an outdated answer is not.
func (f *fileTable) update(c *config.Cluster) {
	if c == nil || c == f.cfg {
		return
	}
	var records []config.DNSRecord
	if !c.CoreDNSQueryLogging {
		records = dnscentralrender.Records(*c)
	}
	spec, errs := dnsdata.SpecFromRecords(records, uint32(time.Now().Unix()), dnsStoreNegTTL)
	table, err := spec.Build()
	if err != nil {
		loglevel.Warnf("[DNSFILES:ERROR] %v; the relay forwards every query", err)
		spec = &dnsanswer.Spec{Serial: spec.Serial, NegTTL: spec.NegTTL}
		if table, err = spec.Build(); err != nil {
			loglevel.Warnf("[DNSFILES:ERROR] empty table: %v", err)
			return
		}
	}
	if f.wrote && table.Digest() == f.digest {
		f.cfg = c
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
	f.cfg, f.digest, f.wrote = c, table.Digest(), true
	loglevel.Infof("[DNSFILES] answer table: %d names, %d records", table.Names(), table.Records())
	if len(errs) > 0 {
		loglevel.Warnf("[DNSFILES] %d record(s) left to dnsmasq, first: %v", len(errs), errs[0])
	}
}

// startFileTable keeps the table current. With the switch off, a table left from an earlier run is emptied, so a
// relay that still names it forwards everything.
func startFileTable() {
	f := &fileTable{path: filepath.Join(dataDir(currentConfig.Load()), fileTableName), chown: ownership.Dnshived}
	if dnsStoreEnabled() || !dnsFilesEnabled() {
		if _, err := os.Stat(f.path); err == nil {
			f.update(&config.Cluster{})
		}
		return
	}
	f.update(currentConfig.Load())
	go func() {
		for range time.Tick(time.Second) {
			f.update(currentConfig.Load())
		}
	}()
}

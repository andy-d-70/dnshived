// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"strings"

	"dnshived/internal/activation"
	"dnshived/internal/config"
	"dnshived/internal/dbkeys"
	"dnshived/internal/loglevel"
)

// databaseKeys returns the keys the replicated stores are opened with, creating the key file on first use.
func databaseKeys(cfg *config.Cluster) (dbkeys.File, error) {
	f, aside, err := dbkeys.Ensure(dbkeys.Path(dataDir(cfg)), cfg.ClusterID, cfg.PSK)
	if aside != "" {
		loglevel.Warnf("[DBKEYS] the key file belonged to another cluster; kept as %s", aside)
	}
	return f, err
}

// pskChangeGuard evaluates whether every configured core runs activation.DatabaseKeyVersion; nil in tests that do not
// set it (no check).
var pskChangeGuard func() activation.Result

// checkClusterKeyChange refuses a new cluster key while a core would still take its store keys from it. This core's
// key file is written from the old key before the change is allowed.
func checkClusterKeyChange(live, next *config.Cluster) error {
	if pskChangeGuard == nil || live == nil || next == nil || live.PSK == "" || next.PSK == live.PSK {
		return nil
	}
	if res := pskChangeGuard(); !res.Active {
		var blocking []string
		for _, b := range res.Blocking {
			blocking = append(blocking, fmt.Sprintf("%s (%s)", b.Name, b.Reason))
		}
		return fmt.Errorf("changing the cluster key needs every core on %s or newer; waiting for %s",
			activation.DatabaseKeyVersion, strings.Join(blocking, ", "))
	}
	if !isCoreRole(live.Role) {
		return nil
	}
	if _, err := databaseKeys(live); err != nil {
		return fmt.Errorf("changing the cluster key: the database key file is not usable: %w", err)
	}
	return nil
}

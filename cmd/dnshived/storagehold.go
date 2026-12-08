// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/loglevel"
)

// A later release may move the cluster's data out of the files. A core that does not know the new storage would serve
// from outdated files, so it holds as soon as a peer announces it, and remembers that across restarts.

// storageFormatDatabase: the configuration rows in the journal store are the source.
const storageFormatDatabase = 1

// knownStorageFormat is the newest storage this version can serve from.
const knownStorageFormat = storageFormatDatabase

const storageMarkerName = "storage-format"

// storageGuard is used by the reconcile loop only.
type storageGuard struct {
	loaded bool
	seen   int
}

func (g *storageGuard) evaluate(cur *config.Cluster, peers []peerView) string {
	path := filepath.Join(dataDir(cur), storageMarkerName)
	if !g.loaded {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			g.loaded = true
			if g.seen, err = strconv.Atoi(strings.TrimSpace(string(b))); err != nil {
				// An unreadable marker was still written for a newer storage.
				g.seen = knownStorageFormat + 1
			}
		case errors.Is(err, fs.ErrNotExist):
			g.loaded = true
		default:
			return fmt.Sprintf("cannot read %s: %v", path, err)
		}
	}
	newest, from, allKnown := knownStorageFormat, "", true
	answered := map[string]bool{}
	for _, p := range peers {
		if !p.Reachable || !p.Known {
			continue
		}
		answered[p.Addr] = true
		if p.StorageFormat > newest {
			newest, from = p.StorageFormat, p.Addr
		}
	}
	for _, addr := range cur.Peers {
		allKnown = allKnown && answered[addr]
	}
	switch {
	case newest > knownStorageFormat:
		if newest != g.seen {
			g.seen = newest
			if err := os.WriteFile(path, []byte(strconv.Itoa(newest)+"\n"), 0o640); err != nil {
				loglevel.Warnf("[OUTAGE] cannot remember the newer storage in %s: %v", path, err)
			}
		}
		return fmt.Sprintf("peer %s keeps the data in a storage this version does not know; upgrade this node", from)
	case g.seen > knownStorageFormat && allKnown:
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			loglevel.Warnf("[OUTAGE] cannot remove %s: %v", path, err)
		} else {
			g.seen = knownStorageFormat
		}
	}
	if g.seen > knownStorageFormat {
		return "the cluster moved its data to a storage this version does not know; upgrade this node"
	}
	return ""
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package datastore is the one way the daemon reads and writes its data: the live configuration and the pending
// changes. Which storage holds them is decided here; today it is the files.
package datastore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"

	"dnshived/internal/config"
)

// Backend is a storage of the daemon's data. path names the node's configuration file and dataDir its data
// directory; a storage that is not file based uses them to find its own files. Callers serialise writes as before.
type Backend interface {
	Name() string
	Load(path string) (*config.Cluster, error)
	Save(path string, c *config.Cluster) error
	// Create writes the first configuration of a node, exactly as received.
	Create(path string, raw []byte) error
	LoadPending(dataDir string) (*config.Cluster, bool, error)
	SavePending(dataDir string, c *config.Cluster) error
	DiscardPending(dataDir string) error
	// Stamp changes whenever the configuration changes, PendingStamp whenever the staged one does; callers cache
	// by them. Without a document both fail with an error wrapping fs.ErrNotExist.
	Stamp(path string) (Stamp, error)
	PendingStamp(dataDir string) (Stamp, error)
}

// Stamp identifies one version of a document. It is comparable.
type Stamp struct {
	dev, ino     uint64
	size         int64
	mtime, ctime int64
	revision     uint64
}

func (s Stamp) String() string {
	out := fmt.Sprintf("%x-%x-%x-%x-%x", s.dev, s.ino, s.size, s.mtime, s.ctime)
	if s.revision != 0 {
		out += fmt.Sprintf("-%x", s.revision)
	}
	return out
}

var active atomic.Pointer[Backend]

// Use replaces the storage; nil goes back to the files.
func Use(b Backend) {
	if b == nil {
		active.Store(nil)
		return
	}
	active.Store(&b)
}

func current() Backend {
	if b := active.Load(); b != nil {
		return *b
	}
	return Files{}
}

// Source names the storage in use.
func Source() string { return current().Name() }

func Load(path string) (*config.Cluster, error) { return current().Load(path) }

func Save(path string, c *config.Cluster) error { return current().Save(path, c) }

func Create(path string, raw []byte) error { return current().Create(path, raw) }

// LoadPending returns the staged configuration; false when nothing is staged.
func LoadPending(dataDir string) (*config.Cluster, bool, error) {
	return current().LoadPending(dataDir)
}

func SavePending(dataDir string, c *config.Cluster) error { return current().SavePending(dataDir, c) }

// DiscardPending removes the staged configuration; nothing staged is not an error.
func DiscardPending(dataDir string) error { return current().DiscardPending(dataDir) }

const pendingFile = "candidate.json"

// StampOf returns the version of the configuration at path.
func StampOf(path string) (Stamp, error) { return current().Stamp(path) }

// PendingStamp returns the version of the staged configuration.
func PendingStamp(dataDir string) (Stamp, error) { return current().PendingStamp(dataDir) }

// Files keeps everything in the configuration files, as every release so far did.
type Files struct{}

func (Files) Name() string { return "files" }

func (Files) Load(path string) (*config.Cluster, error) { return config.Load(path) }

func (Files) Save(path string, c *config.Cluster) error { return config.Save(path, c) }

func (Files) Create(path string, raw []byte) error { return config.ReplaceFile(path, raw, 0o640) }

func pendingPath(dataDir string) string { return filepath.Join(dataDir, pendingFile) }

func (Files) LoadPending(dataDir string) (*config.Cluster, bool, error) {
	c, err := config.Load(pendingPath(dataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return c, true, nil
}

func (Files) SavePending(dataDir string, c *config.Cluster) error {
	return config.Save(pendingPath(dataDir), c)
}

func (Files) DiscardPending(dataDir string) error {
	if err := os.Remove(pendingPath(dataDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// A commit replaces a file by a rename, which changes the inode; size, mtime and ctime cover a write in place.
func fileStampOf(path string) (Stamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Stamp{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Stamp{}, fmt.Errorf("no stat data for %s", path)
	}
	return Stamp{dev: uint64(st.Dev), ino: uint64(st.Ino), size: st.Size, mtime: st.Mtim.Nano(), ctime: st.Ctim.Nano()}, nil
}

func (Files) Stamp(path string) (Stamp, error) { return fileStampOf(config.StampPath(path)) }

func (Files) PendingStamp(dataDir string) (Stamp, error) {
	return fileStampOf(config.StampPath(pendingPath(dataDir)))
}

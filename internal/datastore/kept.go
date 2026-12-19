// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package datastore

import (
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"path/filepath"
	"sync"
	"syscall"

	"dnshived/internal/config"
)

// A kept configuration is held in memory: what the last read found, or what Save wrote over files that were still as
// seen. The files are read again when one of them is not the one that was seen, or after Forget.
type keptEntry struct {
	stamp string
	cfg   *config.Cluster // never modified and never handed out
	memo  map[string]any
}

var kept = struct {
	mu sync.Mutex
	on map[string]*keptEntry // nil entry: kept, nothing held yet
}{on: map[string]*keptEntry{}}

// Keep turns holding the configuration at path on or off.
func Keep(path string, on bool) {
	kept.mu.Lock()
	defer kept.mu.Unlock()
	if !on {
		delete(kept.on, path)
	} else if _, ok := kept.on[path]; !ok {
		kept.on[path] = nil
	}
}

// Forget drops what is held, so that the next read comes from the files.
func Forget(path string) {
	kept.mu.Lock()
	defer kept.mu.Unlock()
	if _, ok := kept.on[path]; ok {
		kept.on[path] = nil
	}
}

// filesStamp changes when any file of the configuration is written, replaced or removed.
func filesStamp(path string) (string, error) {
	h := fnv.New64a()
	add := func(p string) error {
		var st syscall.Stat_t
		if err := syscall.Stat(p, &st); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		_, err := fmt.Fprintf(h, "%s %d %d %d %d\n", p, st.Ino, st.Size, st.Mtim.Nano(), st.Ctim.Nano())
		return err
	}
	if err := add(path); err != nil {
		return "", err
	}
	err := filepath.WalkDir(config.SplitDir(path), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return add(p)
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum64()), nil
}

// entryLocked is the current entry of a kept path. The caller holds kept.mu.
func entryLocked(path string) (*keptEntry, error) {
	stamp, err := filesStamp(path)
	if err != nil {
		return nil, err
	}
	if e := kept.on[path]; e != nil && e.stamp == stamp {
		return e, nil
	}
	c, err := current().Load(path)
	if err != nil {
		kept.on[path] = nil
		return nil, err
	}
	e := &keptEntry{stamp: stamp, cfg: c, memo: map[string]any{}}
	kept.on[path] = e
	return e, nil
}

// Load returns the configuration at path. The result is the caller's to change.
func Load(path string) (*config.Cluster, error) {
	kept.mu.Lock()
	if _, ok := kept.on[path]; !ok {
		kept.mu.Unlock()
		return current().Load(path)
	}
	e, err := entryLocked(path)
	kept.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c := e.cfg.Clone()
	return &c, nil
}

// Memo returns what build makes of the configuration at path, made once per version while the path is kept. build
// must not change its argument. shared says that other callers get the same value, which must then not be changed.
func Memo(path, key string, build func(*config.Cluster) (any, error)) (v any, shared bool, err error) {
	kept.mu.Lock()
	defer kept.mu.Unlock()
	if _, ok := kept.on[path]; !ok {
		c, err := current().Load(path)
		if err != nil {
			return nil, false, err
		}
		v, err = build(c)
		return v, false, err
	}
	e, err := entryLocked(path)
	if err != nil {
		return nil, false, err
	}
	if v, ok := e.memo[key]; ok {
		return v, true, nil
	}
	if v, err = build(e.cfg); err != nil {
		return nil, false, err
	}
	e.memo[key] = v
	return v, true, nil
}

// Save writes c. A kept path then holds what was written, without reading it back. That is only done when the files
// were still as seen: a save writes the parts that differ from the last save, so a part changed by someone else
// would stay, and only a read finds it.
func Save(path string, c *config.Cluster) error {
	kept.mu.Lock()
	defer kept.mu.Unlock()
	e, on := kept.on[path]
	if !on {
		return current().Save(path, c)
	}
	before, serr := filesStamp(path)
	asSeen := serr == nil && e != nil && e.stamp == before
	kept.on[path] = nil
	if err := current().Save(path, c); err != nil || !asSeen {
		return err
	}
	// A stamp that cannot be taken only means the next read comes from the files.
	if stamp, serr := filesStamp(path); serr == nil {
		held := c.Clone()
		held.AsLoaded()
		kept.on[path] = &keptEntry{stamp: stamp, cfg: &held, memo: map[string]any{}}
	}
	return nil
}

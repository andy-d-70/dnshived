// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package dbkeys holds the keys of the replicated stores in a file of their own, so a change of the cluster key
// does not make the stores unreadable.
package dbkeys

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"dnshived/internal/dnsstore"
)

const (
	FileName = "db-keys.json"
	format   = 1
	keyLen   = sha256.Size
	idLen    = 16
	maxBytes = 64 << 10
)

var ErrFile = errors.New("dbkeys: unusable key file")

// Store is what one replicated store is opened and spoken to with.
type Store struct {
	Key   []byte `json:"key"`
	ID    []byte `json:"id,omitempty"`
	Token string `json:"token"`
}

func (s Store) Keys() dnsstore.Keys {
	return dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: s.Key}}
}

func (s Store) StoreID() (id dnsstore.ID) {
	copy(id[:], s.ID)
	return id
}

// File is the content of the key file, the same on every core of a cluster.
type File struct {
	Format    int    `json:"format"`
	ClusterID string `json:"cluster_id"`
	Journal   Store  `json:"journal"`
	Leases    Store  `json:"leases"`
	DNS       Store  `json:"dns"`
	Audit     Store  `json:"audit"`
	// Seed is what stores added later derive their keys from.
	Seed []byte `json:"seed"`
}

// Derive computes the keys from the cluster key. The labels are fixed: existing stores were written with them.
func Derive(clusterID, psk string) File {
	d := func(label string) []byte {
		m := hmac.New(sha256.New, []byte(psk))
		m.Write([]byte(label))
		return m.Sum(nil)
	}
	store := func(key, id, token string) Store {
		s := Store{Key: d(key), Token: hex.EncodeToString(d(token))}
		if id != "" {
			s.ID = d(id)[:idLen]
		}
		return s
	}
	return File{
		Format:    format,
		ClusterID: clusterID,
		Journal:   store("dnshived-cfgjournal-key-v1", "dnshived-cfgjournal-id-v1", "dnshived-cfgrepl-token-v1"),
		Leases:    store("dnshived-leasestore-key-v1", "dnshived-leasestore-id-v1", "dnshived-leaserepl-token-v1"),
		DNS:       store("dnshived-dnsstore-key-v1", "dnshived-dnsstore-id-v1", "dnshived-dnsrepl-token-v1"),
		Audit:     store("dnshived-auditlog-key-v1", "", "dnshived-auditlog-token-v1"),
		Seed:      d("dnshived-datadb-seed-v1"),
	}
}

func Path(dataDir string) string { return filepath.Join(dataDir, FileName) }

// Parse reads and checks the content of a key file.
func Parse(b []byte) (File, error) {
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return File{}, fmt.Errorf("%w: %w", ErrFile, err)
	}
	if f.Format != format {
		return File{}, fmt.Errorf("%w: format %d, this version reads %d", ErrFile, f.Format, format)
	}
	for _, s := range []struct {
		name  string
		store Store
		id    int
	}{{"journal", f.Journal, idLen}, {"leases", f.Leases, idLen}, {"dns", f.DNS, idLen}, {"audit", f.Audit, 0}} {
		if len(s.store.Key) != keyLen || len(s.store.ID) != s.id || len(s.store.Token) != 2*keyLen {
			return File{}, fmt.Errorf("%w: the %s entry is incomplete", ErrFile, s.name)
		}
	}
	if len(f.Seed) != keyLen {
		return File{}, fmt.Errorf("%w: no seed", ErrFile)
	}
	return f, nil
}

func read(path string) ([]byte, error) {
	h, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = h.Close() }()
	st, err := h.Stat()
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s is accessible to others (%v)", ErrFile, path, st.Mode().Perm())
	}
	return io.ReadAll(io.LimitReader(h, maxBytes))
}

// Load reads the key file at path.
func Load(path string) (File, error) {
	b, err := read(path)
	if err != nil {
		return File{}, err
	}
	f, err := Parse(b)
	if err != nil {
		return File{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// Ensure returns the keys of this cluster, creating the file from the cluster key on first use. An existing file of
// this cluster always wins over the cluster key; a file of another cluster is kept aside under the returned name. A
// damaged file is never replaced.
func Ensure(path, clusterID, psk string) (f File, aside string, err error) {
	f, err = Load(path)
	switch {
	case err == nil && f.ClusterID == clusterID:
		return f, "", nil
	case err == nil:
		if aside, err = keepAside(path); err != nil {
			return File{}, "", err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return File{}, "", err
	}
	if psk == "" {
		return File{}, aside, fmt.Errorf("%w: no cluster key to create %s from", ErrFile, path)
	}
	b, err := json.MarshalIndent(Derive(clusterID, psk), "", "  ")
	if err != nil {
		return File{}, aside, err
	}
	if err := create(path, b); err != nil && !errors.Is(err, fs.ErrExist) {
		return File{}, aside, err
	}
	f, err = Load(path)
	return f, aside, err
}

// Install writes a key file received from the cluster that adopts this node. A different file already there is kept
// aside under the returned name.
func Install(path, clusterID string, raw []byte) (aside string, err error) {
	f, err := Parse(raw)
	if err != nil {
		return "", err
	}
	if f.ClusterID != clusterID {
		return "", fmt.Errorf("%w: the keys belong to cluster %q, not %q", ErrFile, f.ClusterID, clusterID)
	}
	have, err := read(path)
	switch {
	case err == nil && bytes.Equal(have, raw):
		return "", nil
	case err == nil || errors.Is(err, ErrFile):
		if aside, err = keepAside(path); err != nil {
			return "", err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	return aside, create(path, raw)
}

// keepAside renames path to the first free numbered name; nothing is overwritten.
func keepAside(path string) (string, error) {
	for i := 1; i <= 1000; i++ {
		to := fmt.Sprintf("%s.old-%d", path, i)
		err := os.Link(path, to)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("keep %s aside: %w", path, err)
		}
		if err := os.Remove(path); err != nil {
			return "", fmt.Errorf("keep %s aside: %w", path, err)
		}
		return to, syncDir(filepath.Dir(path))
	}
	return "", fmt.Errorf("%w: too many old copies of %s", ErrFile, path)
}

// create writes a new file durably and fails with fs.ErrExist when there is one already.
func create(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".db-keys-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// Fingerprint is the same on two cores exactly when they hold the same keys; it does not reveal them.
func (f File) Fingerprint() string {
	b, err := json.Marshal(f)
	if err != nil {
		return ""
	}
	m := hmac.New(sha256.New, f.Seed)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil)[:8])
}

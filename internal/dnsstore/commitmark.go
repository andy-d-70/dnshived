// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
)

// The commit mark is "DNCM", the revision and a CRC32C, little-endian, replaced as a whole.
const (
	commitMarkFile  = "commit.mark"
	commitMarkMagic = "DNCM"
	commitMarkSize  = 4 + 8 + 4
)

var commitMarkTable = crc32.MakeTable(crc32.Castagnoli)

func (s *Store) writeCommitMark(rev uint64) error {
	b := binary.LittleEndian.AppendUint64([]byte(commitMarkMagic), rev)
	b = binary.LittleEndian.AppendUint32(b, crc32.Checksum(b, commitMarkTable))
	path := filepath.Join(s.dir, commitMarkFile)
	tmp := path + ".tmp"
	_ = s.fs.Remove(tmp)
	f, err := s.fs.OpenFile(tmp, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, 0)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := s.fs.Rename(tmp, path); err != nil {
		return err
	}
	return s.fs.SyncDir(s.dir)
}

// readCommitMark returns the recorded commit index, 0 without a mark. A damaged mark is refused: the store would
// otherwise show an older state than it did before.
func (s *Store) readCommitMark() (uint64, error) {
	path := filepath.Join(s.dir, commitMarkFile)
	f, err := s.fs.OpenFile(path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	size, err := f.Size()
	if err != nil {
		return 0, err
	}
	if size != commitMarkSize {
		return 0, corrupt(path, 0, "%d bytes, want %d", size, commitMarkSize)
	}
	b := make([]byte, commitMarkSize)
	if _, err := f.ReadAt(b, 0); err != nil {
		return 0, err
	}
	if string(b[:4]) != commitMarkMagic || crc32.Checksum(b[:12], commitMarkTable) != binary.LittleEndian.Uint32(b[12:]) {
		return 0, corrupt(path, 0, "not a commit mark or checksum mismatch")
	}
	return binary.LittleEndian.Uint64(b[4:]), nil
}

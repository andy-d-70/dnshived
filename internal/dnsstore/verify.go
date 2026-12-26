// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
)

const markCap = 512

// Mark identifies the committed state at one revision; two copies of a store must agree on it.
type Mark struct {
	Rev      uint64
	KeyEpoch uint32
	Chain    [32]byte
	Manifest [32]byte
}

// ErrBusy means the files kept changing while they were checked, so the check says nothing.
var ErrBusy = errors.New("dnsstore: files changed during the check")

// publishLocked makes v the committed state readers see.
func (s *Store) publishLocked(v *View) {
	s.cur.Store(v)
	m := Mark{Rev: v.rev, KeyEpoch: v.keyEpoch, Chain: v.chain, Manifest: v.Manifest()}
	if n := len(s.marks); n > 0 && s.marks[n-1].Rev >= m.Rev {
		s.marks = s.marks[:0]
	}
	if len(s.marks) == markCap {
		s.marks = s.marks[:copy(s.marks, s.marks[1:])]
	}
	s.marks = append(s.marks, m)
}

// LastMark is the mark of the committed state.
func (s *Store) LastMark() Mark {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.marks); n > 0 {
		return s.marks[n-1]
	}
	return Mark{}
}

// MarkAt is the mark of an earlier committed revision, as long as it is still kept.
func (s *Store) MarkAt(rev uint64) (Mark, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := slices.BinarySearchFunc(s.marks, rev, func(m Mark, rev uint64) int {
		switch {
		case m.Rev < rev:
			return -1
		case m.Rev > rev:
			return 1
		}
		return 0
	})
	if !ok {
		return Mark{}, false
	}
	return s.marks[i], true
}

// VerifyDisk reads the snapshot and log files again and checks their checksums and the hash chain up to the commit
// point. It changes nothing.
func (s *Store) VerifyDisk(ctx context.Context) error {
	for range 3 {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ErrClosed
		}
		segs, snaps, upTo := slices.Clone(s.segs), slices.Clone(s.snaps), s.commit
		_, chain, known := s.chainAtLocked(upTo)
		s.mu.Unlock()

		err := s.checkFiles(ctx, segs, snaps, upTo, chain, known)
		if err == nil || ctx.Err() != nil {
			return err
		}
		s.mu.Lock()
		same := slices.Equal(segs, s.segs) && slices.Equal(snaps, s.snaps)
		s.mu.Unlock()
		if same {
			return err
		}
	}
	return ErrBusy
}

func (s *Store) checkFiles(ctx context.Context, segs []segInfo, snaps []snapInfo, upTo uint64, chain [chainSize]byte, known bool) error {
	atSnap := map[uint64][chainSize]byte{}
	var reached uint64
	for _, sn := range snaps {
		ft, err := s.checkSnapshot(ctx, filepath.Join(s.dir, sn.name))
		if err != nil {
			return err
		}
		atSnap[ft.rev] = ft.chain
		reached = max(reached, ft.rev)
	}
	var last uint64
	var prev [chainSize]byte
	for _, si := range segs {
		if last >= upTo && last > 0 {
			break
		}
		if err := s.checkSegment(ctx, si, upTo, atSnap, &last, &prev); err != nil {
			return err
		}
	}
	path := filepath.Join(s.dir, "store.meta")
	if max(last, reached) < upTo {
		return corrupt(path, 0, "the files end at revision %d, %d is committed", max(last, reached), upTo)
	}
	if known && last == upTo && upTo > 0 && prev != chain {
		return corrupt(path, 0, "the log and the running store differ at revision %d", upTo)
	}
	return nil
}

func (s *Store) checkSegment(ctx context.Context, si segInfo, upTo uint64, atSnap map[uint64][chainSize]byte, last *uint64, prev *[chainSize]byte) (err error) {
	path := filepath.Join(s.dir, si.name)
	f, err := s.fs.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	size, err := f.Size()
	if err != nil {
		return err
	}
	hb := make([]byte, headerSize)
	if _, err := f.ReadAt(hb, 0); err != nil {
		return corrupt(path, 0, "header: %v", err)
	}
	h, err := decodeHeader(hb, path)
	if err != nil {
		return err
	}
	if h.ftype != ftLog || h.storeID != s.id || h.firstRev != si.firstRev {
		return corrupt(path, 0, "header does not match the file name or store")
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, headerSize, size-headerSize), 256<<10)
	for off := int64(headerSize); *last < upTo; {
		if err := ctx.Err(); err != nil {
			return err
		}
		rec, n, err := readRecord(br, size-off)
		if err == errEnd {
			return nil
		}
		if err != nil {
			return corrupt(path, off, "damaged record after revision %d: %v", *last, err)
		}
		// A snapshot stands for the records before this one: the first file, or one after a gap it covers.
		before, chainBefore := *last, *prev
		if c, ok := atSnap[rec.rev-1]; ok && rec.rev != *last+1 {
			before, chainBefore = rec.rev-1, c
		}
		if before > 0 {
			key, ok := s.keys.Key(rec.keyEpoch)
			if !ok {
				return fmt.Errorf("%w: %d in %s", ErrKey, rec.keyEpoch, path)
			}
			if rec.rev != before+1 || chainNext(key, chainBefore, rec.typ, rec.keyEpoch, rec.term, rec.rev, rec.commit, rec.payload) != rec.chain {
				return corrupt(path, off, "chain broken at revision %d", rec.rev)
			}
		}
		if c, ok := atSnap[rec.rev]; ok && c != rec.chain {
			return corrupt(path, off, "chain differs from the snapshot at revision %d", rec.rev)
		}
		*last, *prev = rec.rev, rec.chain
		off += n
	}
	return nil
}

// checkSnapshot reads every block of a snapshot and compares its checksum, without building the rows in memory.
func (s *Store) checkSnapshot(ctx context.Context, path string) (ft snapFooter, err error) {
	f, err := s.fs.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return ft, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	size, err := f.Size()
	if err != nil {
		return ft, err
	}
	hb := make([]byte, headerSize)
	if _, err := f.ReadAt(hb, 0); err != nil {
		return ft, corrupt(path, 0, "header: %v", err)
	}
	h, err := decodeHeader(hb, path)
	if err != nil {
		return ft, err
	}
	if h.ftype != ftSnap || h.storeID != s.id {
		return ft, corrupt(path, 0, "not a snapshot of this store")
	}
	ft, footerOff, err := readFooter(f, size, path)
	if err != nil {
		return ft, err
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, headerSize, footerOff-headerSize), 256<<10)
	var blk []byte
	off := int64(headerSize)
	for range ft.blocks {
		if err := ctx.Err(); err != nil {
			return ft, err
		}
		var hd [8]byte
		if _, err := io.ReadFull(br, hd[:]); err != nil {
			return ft, corrupt(path, off, "block header: %v", err)
		}
		n := int64(le.Uint32(hd[:]))
		if n == 0 || n > maxSnapBlock || off+8+n > footerOff {
			return ft, corrupt(path, off, "block length %d", n)
		}
		blk = slices.Grow(blk[:0], int(n))[:n]
		if _, err := io.ReadFull(br, blk); err != nil {
			return ft, corrupt(path, off, "block body: %v", err)
		}
		if crc32.Checksum(blk, castagnoli) != le.Uint32(hd[4:]) {
			return ft, corrupt(path, off, "block checksum mismatch")
		}
		off += 8 + n
	}
	return ft, nil
}

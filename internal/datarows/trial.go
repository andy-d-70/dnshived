// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package datarows

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dnshived/internal/dnsstore"
)

const (
	trialPrefix = "migration-trial-"
	batchBytes  = 8 << 20
	batchOps    = 20000
)

// TrialReport says what a trial run wrote and read back.
type TrialReport struct {
	Rows    int           `json:"rows"`
	Bytes   int64         `json:"bytes"`
	Largest int           `json:"largest_row"`
	Took    time.Duration `json:"took_ns"`
}

// Trial writes doc into a scratch database under dir, closes it, reads it again and compares the result with doc.
// Nothing else is touched and the scratch database is removed. Callers must not run two trials in one dir at once.
func Trial(dir string, keys dnsstore.Keys, doc any) (rep TrialReport, err error) {
	start := time.Now()
	want, err := Canonical(doc)
	if err != nil {
		return rep, err
	}
	rows, err := Split(doc)
	if err != nil {
		return rep, err
	}
	// Left behind only by a process that died during a trial.
	old, err := filepath.Glob(filepath.Join(dir, trialPrefix+"*"))
	if err != nil {
		return rep, err
	}
	for _, o := range old {
		if err := os.RemoveAll(o); err != nil {
			return rep, err
		}
	}
	scratch, err := os.MkdirTemp(dir, trialPrefix+"*")
	if err != nil {
		return rep, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()

	opts := dnsstore.Options{Keys: keys, Create: true}
	if err := write(scratch, opts, rows, &rep); err != nil {
		return rep, fmt.Errorf("write: %w", err)
	}
	got, err := readBack(scratch, opts)
	if err != nil {
		return rep, fmt.Errorf("read back: %w", err)
	}
	have, err := Canonical(got)
	if err != nil {
		return rep, err
	}
	if !bytes.Equal(want, have) {
		return rep, fmt.Errorf("%w: the database returns another document than the files hold", ErrRows)
	}
	rep.Took = time.Since(start)
	return rep, nil
}

func write(dir string, opts dnsstore.Options, rows []Row, rep *TrialReport) (err error) {
	st, err := dnsstore.Open(dir, opts)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	var ops []dnsstore.Op
	size := 0
	flush := func() error {
		if len(ops) == 0 {
			return nil
		}
		_, err := st.Commit(dnsstore.Batch{Origin: 1, Ops: ops})
		ops, size = ops[:0], 0
		return err
	}
	for _, r := range rows {
		ops = append(ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeItem, ID: r.ID, Body: r.Body})
		size += len(r.Body)
		rep.Rows++
		rep.Bytes += int64(len(r.Body))
		rep.Largest = max(rep.Largest, len(r.Body))
		if size >= batchBytes || len(ops) >= batchOps {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

func readBack(dir string, opts dnsstore.Options) (doc any, err error) {
	opts.Create = false
	st, err := dnsstore.Open(dir, opts)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	if err := st.Verify(); err != nil {
		return nil, err
	}
	var rows []Row
	st.View().Range(TypeItem, func(id dnsstore.ID, _ uint64, body []byte) bool {
		rows = append(rows, Row{ID: id, Body: bytes.Clone(body)})
		return true
	})
	return Assemble(rows)
}

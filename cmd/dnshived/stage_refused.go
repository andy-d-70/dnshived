// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"fmt"
	"time"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/changeset"
	"dnshived/internal/loglevel"
)

// removedError: the change edits something another operator removed meanwhile.
type removedError struct{ detail error }

func (e removedError) Error() string {
	return "something this change edits was removed by someone else in the meantime; reload and enter the change again (" + e.detail.Error() + ")"
}

func (e removedError) Unwrap() error { return cfgjournal.ErrConflict }

// keepRefused records a change refused because of another operator's one, so that the input is not lost, and
// returns the error to answer with. Other errors pass through.
func (j *cfgJournalRuntime) keepRefused(err error, changes []cfgjournal.Entry, author string) error {
	switch {
	case errors.Is(err, changeset.ErrPath):
		err = removedError{err}
	case !errors.Is(err, cfgjournal.ErrConflict):
		return err
	}
	kept := make([]cfgjournal.Entry, len(changes))
	for i, c := range changes {
		c.Doc = cfgjournal.ConflictDoc(c.Doc)
		kept[i] = c
	}
	if _, kerr := j.forwardKept(cfgjournal.Meta{Author: author, Origin: 2, TimeMs: time.Now().UnixMilli()}, kept); kerr != nil {
		loglevel.Warnf("[CFGJOURNAL:ERROR] keep the refused change of %s: %v", author, kerr)
		return fmt.Errorf("%w; the refused change could not be kept: %v", err, kerr)
	}
	return err
}

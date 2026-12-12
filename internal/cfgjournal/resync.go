// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package cfgjournal

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"dnshived/internal/changeset"
)

var (
	// ErrResyncBrake means a resync would change more items than an automatic step may; a person decides.
	ErrResyncBrake = errors.New("cfgjournal: the resync would change too many items; it waits for a person")
	// ErrResyncSource means the offered copy cannot be used (not ahead, not on this journal's history, damaged).
	ErrResyncSource = errors.New("cfgjournal: the offered copy cannot be used")
)

// Snapshot is a document's content at a journal position as a core that applies the journal without errors holds it.
type Snapshot struct {
	Doc   string          `json:"doc"`
	Rev   uint64          `json:"rev"`
	Chain [32]byte        `json:"chain"`
	Sum   string          `json:"sum"` // over Tree as sent
	Tree  json.RawMessage `json:"tree"`
	// DecidedBy names the person who declared this copy the cluster's state (rebase); then no brake applies.
	DecidedBy string `json:"decided_by,omitempty"`
}

// Export is t's content and journal position; chainAt names the journal's chain hash at that position.
func Export(t Target, chainAt func(rev uint64) ([32]byte, bool)) (Snapshot, error) {
	tree, rev, _, err := t.Load()
	if err != nil {
		return Snapshot{}, err
	}
	if rev == 0 {
		return Snapshot{}, fmt.Errorf("%w: %s holds no journal position", ErrResyncSource, t.DocName())
	}
	chain, ok := chainAt(rev)
	if !ok {
		return Snapshot{}, fmt.Errorf("%w: no chain at revision %d", ErrResyncSource, rev)
	}
	raw, err := json.Marshal(tree)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Doc: t.DocName(), Rev: rev, Chain: chain, Sum: sum(raw), Tree: raw}, nil
}

// Export is the target's snapshot, read under the writer's lock so no replay or change of this document runs at the
// same time.
func (w *Writer) Export(chainAt func(rev uint64) ([32]byte, bool)) (Snapshot, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return Export(w.target, chainAt)
}

// ResyncResult describes a resync: the positions, the items that changed and the revision of the conflict-log entry
// that keeps this core's earlier values.
type ResyncResult struct {
	From, To  uint64
	Changed   []string
	Total     int
	KeptAtRev uint64
}

// Brake decides whether changed of total items may be replaced without a person.
type Brake func(changed, total int) bool

// DefaultBrake lets an automatic resync replace at most 10 items and at most a tenth of the document.
func DefaultBrake(changed, total int) bool {
	return changed <= 10 && changed*10 <= max(total, 10)
}

// Resync makes the target hold s, the content a healthy core holds at a later journal position, so the journal can
// be followed again after a conflict stopped it. Every item whose value here differs is first written to the
// conflict log with both values (this core's value is kept, never dropped); then the content is replaced through the
// target's stamped write, so a crash leaves either the old or the new content with a matching stamp. chainAt is this
// core's committed journal; s must lie on it. Nothing changes when brake refuses.
//
// keep stores the conflict-log entries (their Doc already names the conflict log) and returns the revision; nil
// appends them here, which only the leading core can.
func (w *Writer) Resync(s Snapshot, m Meta, chainAt func(rev uint64) ([32]byte, bool), brake Brake, keep func(Meta, []Entry) (uint64, error)) (ResyncResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s.Doc != w.target.DocName() {
		return ResyncResult{}, fmt.Errorf("%w: copy of %s offered for %s", ErrResyncSource, s.Doc, w.target.DocName())
	}
	if c, ok := chainAt(s.Rev); !ok || c != s.Chain {
		return ResyncResult{}, fmt.Errorf("%w: revision %d is not on this core's committed journal", ErrResyncSource, s.Rev)
	}
	if sum(s.Tree) != s.Sum {
		return ResyncResult{}, fmt.Errorf("%w: content does not match its sum", ErrResyncSource)
	}
	peer, err := decodeTree(s.Tree)
	if err != nil {
		return ResyncResult{}, fmt.Errorf("%w: %w", ErrResyncSource, err)
	}
	local, rev, localSum, err := w.target.Load()
	if err != nil {
		return ResyncResult{}, err
	}
	if s.Rev <= rev {
		return ResyncResult{}, fmt.Errorf("%w: revision %d is not ahead of %d", ErrResyncSource, s.Rev, rev)
	}
	res := ResyncResult{From: rev, To: s.Rev, Changed: changeset.Changes(local, peer), Total: countItems(peer)}
	if brake != nil && !brake(len(res.Changed), res.Total) {
		return res, fmt.Errorf("%w (%d of %d items)", ErrResyncBrake, len(res.Changed), res.Total)
	}
	if len(res.Changed) > 0 {
		kept, err := keptValues(w.target.DocName(), local, peer, res.Changed, s.Rev)
		if err != nil {
			return res, err
		}
		if keep == nil {
			keep = w.AppendKept
		}
		if res.KeptAtRev, err = keep(m, kept); err != nil {
			return res, fmt.Errorf("keep this core's values in the conflict log: %w", err)
		}
	}
	if err := w.target.Write(peer, rev, s.Rev, localSum, 1); err != nil {
		return res, err
	}
	return res, nil
}

// keptValues are the conflict-log entries for a resync: Old is the journal's value, New this core's own.
// countItems is the number of items of a tree as the brake sees them: every value that is not an object counts once.
func countItems(tree any) int {
	m, ok := tree.(map[string]any)
	if !ok {
		return 1
	}
	n := 0
	for _, v := range m {
		n += countItems(v)
	}
	return n
}

func keptValues(doc string, local, peer any, paths []string, base uint64) ([]Entry, error) {
	out := make([]Entry, 0, len(paths))
	for _, p := range paths {
		e := Entry{Doc: ConflictDoc(doc), Path: p, Base: base}
		var err error
		if e.Old, err = valueAt(peer, p); err != nil {
			return nil, err
		}
		if e.New, err = valueAt(local, p); err != nil {
			return nil, err
		}
		if e.Old == nil && e.New == nil {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func valueAt(tree any, path string) ([]byte, error) {
	v, ok := changeset.Get(tree, path)
	if !ok || v == nil {
		return nil, nil
	}
	return json.Marshal(v)
}

// AppendKept appends entries to conflict logs only (every Doc must name one); it never changes a document.
func (w *Writer) AppendKept(m Meta, entries []Entry) (uint64, error) {
	for _, e := range entries {
		if !strings.HasPrefix(e.Doc, ConflictDoc("")) {
			return 0, fmt.Errorf("%w: %s is not a conflict log", ErrEntry, e.Doc)
		}
	}
	return w.journal.Append(m, entries)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsrepl

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"dnshived/internal/dnsstore"
)

const pathState = "/state"

// StateReq asks a peer for its mark of revision At.
type StateReq struct {
	At uint64 `json:"at"`
}

// StateResp is the peer's mark of the revision asked for, or of its newest committed one if it has none for it.
type StateResp struct {
	Rev      uint64 `json:"rev"`
	KeyEpoch uint32 `json:"key_epoch"`
	Chain    []byte `json:"chain"`
	Manifest []byte `json:"manifest"`
}

// ErrNoStateRoute is what a peer of an older version answers.
var ErrNoStateRoute = errors.New("dnsrepl: the peer cannot be compared (older version)")

type stateTransport interface {
	State(ctx context.Context, peer string, req StateReq) (StateResp, error)
}

// State is the request for the mark of a revision.
func (t *HTTPTransport) State(ctx context.Context, peer string, req StateReq) (StateResp, error) {
	var out StateResp
	err := t.post(ctx, peer, pathState, req, &out)
	if olderPeer(err) {
		return out, ErrNoStateRoute
	}
	return out, err
}

// State answers a peer's comparison.
func (n *Node) State(req StateReq) StateResp {
	m, ok := n.st.MarkAt(req.At)
	if !ok {
		m = n.st.LastMark()
	}
	return StateResp{Rev: m.Rev, KeyEpoch: m.KeyEpoch, Chain: m.Chain[:], Manifest: m.Manifest[:]}
}

// The results of comparing this copy with one peer's.
const (
	PeerSame     = "same"
	PeerDiffers  = "differs"
	PeerBehind   = "behind"
	PeerAhead    = "ahead"
	PeerOlder    = "older version"
	PeerNoAnswer = "no answer"
)

// PeerCheck is the latest comparison with one peer. Differs stays until the two are seen equal again.
type PeerCheck struct {
	Result string `json:"result"`
	Rev    uint64 `json:"rev,omitempty"`
	At     int64  `json:"at"`
}

// CheckStatus is what the self-check of one store last found.
type CheckStatus struct {
	// DataAt is when this core's rows and files were last checked; DataError is empty if they were sound.
	DataAt    int64                `json:"data_at,omitempty"`
	DataError string               `json:"data_error,omitempty"`
	Peers     map[string]PeerCheck `json:"peers,omitempty"`
}

// CheckOptions sets how often the self-check runs; zero values take the defaults.
type CheckOptions struct {
	CompareAfter, CompareEvery, Recheck, VerifyAfter, VerifyEvery time.Duration
}

func (o *CheckOptions) defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	set(&o.CompareAfter, 2*time.Minute)
	set(&o.CompareEvery, 5*time.Minute)
	set(&o.Recheck, 30*time.Second)
	set(&o.VerifyAfter, 10*time.Minute)
	set(&o.VerifyEvery, time.Hour)
}

// StartSelfCheck compares this copy with the peers' and checks its own rows and files until the driver stops. It only
// reports: nothing is repaired or removed.
func (d *Driver) StartSelfCheck(o CheckOptions) {
	o.defaults()
	ctx, cancel := context.WithCancel(context.Background())
	d.wg.Add(2)
	go func() {
		defer d.wg.Done()
		<-d.stop
		cancel()
	}()
	go func() {
		defer d.wg.Done()
		// The cores do not all start their checks at the same moment.
		jitter := rand.N(o.CompareAfter/4 + 1)
		compare := time.NewTimer(o.CompareAfter + jitter)
		defer compare.Stop()
		verify := time.NewTimer(o.VerifyAfter + jitter)
		defer verify.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-compare.C:
				d.CheckPeers(ctx, o.Recheck)
				compare.Reset(o.CompareEvery)
			case <-verify.C:
				d.CheckData(ctx)
				verify.Reset(o.VerifyEvery)
			}
		}
	}()
}

// CheckData verifies this core's rows against their hashes and reads its files again.
func (d *Driver) CheckData(ctx context.Context) {
	start := time.Now()
	st := d.node.st
	err := st.Verify()
	if err == nil {
		err = st.VerifyDisk(ctx)
	}
	if ctx.Err() != nil || errors.Is(err, dnsstore.ErrBusy) || errors.Is(err, dnsstore.ErrClosed) {
		return
	}
	d.mu.Lock()
	d.check.DataAt = time.Now().Unix()
	d.check.DataError = ""
	if err != nil {
		d.check.DataError = err.Error()
	}
	d.mu.Unlock()
	if err != nil {
		d.cfg.Log("[DBCHECK:FAILED] %v", err)
		return
	}
	v := st.View()
	d.cfg.Log("[DBCHECK] rows and files are sound at revision %d (%d rows, %s)", v.Rev(), v.Len(), time.Since(start).Round(time.Millisecond))
}

// compareOnce asks one peer and compares the two marks of one revision.
func (d *Driver) compareOnce(ctx context.Context, tr stateTransport, peer string) PeerCheck {
	mine := d.node.st.LastMark()
	cctx, cancel := context.WithTimeout(ctx, d.cfg.RPCTimeout)
	defer cancel()
	resp, err := tr.State(cctx, peer, StateReq{At: mine.Rev})
	out := PeerCheck{At: time.Now().Unix()}
	switch {
	case errors.Is(err, ErrNoStateRoute):
		out.Result = PeerOlder
		return out
	case err != nil:
		out.Result = PeerNoAnswer
		return out
	}
	out.Rev = resp.Rev
	if resp.Rev != mine.Rev {
		m, ok := d.node.st.MarkAt(resp.Rev)
		if !ok {
			out.Result = PeerAhead
			if resp.Rev < mine.Rev {
				out.Result = PeerBehind
			}
			return out
		}
		mine = m
	}
	out.Result = PeerSame
	if resp.KeyEpoch != mine.KeyEpoch || !slices.Equal(resp.Chain, mine.Chain[:]) || !slices.Equal(resp.Manifest, mine.Manifest[:]) {
		out.Result = PeerDiffers
	}
	return out
}

// CheckPeers compares this copy with every peer's. A difference counts only when it is seen again after recheck.
func (d *Driver) CheckPeers(ctx context.Context, recheck time.Duration) {
	tr, ok := d.tr.(stateTransport)
	if !ok {
		return
	}
	for _, peer := range d.node.Peers() {
		d.mu.Lock()
		old := d.check.Peers[peer]
		d.mu.Unlock()
		got := d.compareOnce(ctx, tr, peer)
		if got.Result == PeerDiffers && old.Result != PeerDiffers {
			select {
			case <-ctx.Done():
				return
			case <-time.After(recheck):
			}
			got = d.compareOnce(ctx, tr, peer)
		}
		if ctx.Err() != nil {
			return
		}
		// Only seeing them equal takes a difference back.
		if old.Result == PeerDiffers && got.Result != PeerSame && got.Result != PeerDiffers {
			continue
		}
		d.mu.Lock()
		if d.check.Peers == nil {
			d.check.Peers = map[string]PeerCheck{}
		}
		d.check.Peers[peer] = got
		d.mu.Unlock()
		if got.Result == old.Result {
			continue
		}
		switch got.Result {
		case PeerDiffers:
			d.cfg.Log("[DBCHECK:FAILED] the copy on %s differs from this one at revision %d", peer, got.Rev)
		case PeerSame:
			d.cfg.Log("[DBCHECK] the copy on %s is the same as this one at revision %d", peer, got.Rev)
		default:
			d.cfg.Log("[DBCHECK] cannot compare with %s: %s (its revision %d)", peer, got.Result, got.Rev)
		}
	}
}

// CheckStatus is what the self-check last found.
func (d *Driver) CheckStatus() CheckStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.check
	out.Peers = make(map[string]PeerCheck, len(d.check.Peers))
	for p, c := range d.check.Peers {
		out.Peers[p] = c
	}
	return out
}

func (d *Driver) checkProblemsLocked() []string {
	var out []string
	if d.check.DataError != "" {
		out = append(out, "self-check failed: "+d.check.DataError)
	}
	for peer, c := range d.check.Peers {
		if c.Result == PeerDiffers {
			out = append(out, fmt.Sprintf("self-check: the copy differs from %s's at revision %d", peer, c.Rev))
		}
	}
	slices.Sort(out)
	return out
}

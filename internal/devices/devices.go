// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package devices keeps the shelved devices as rows of the replicated store, one per device, beside the configuration
// and not part of it. Every function that returns operations must be committed before the next one is planned.
package devices

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dnsstore"
)

const (
	TypeDevice uint8 = 18
	// TypeMarker is the one row saying that the devices, not the configuration, hold the shelf.
	TypeMarker uint8 = 19
	// TypeKept holds the earlier content of a device that was changed or removed, and entries that lost a clash.
	TypeKept uint8 = 20

	format = 1
)

var ErrRow = errors.New("devices: unreadable row")

var markerID = dnsstore.ID{'d', 'e', 'v', 'i', 'c', 'e', '-', 's', 't', 'o', 'r', 'e'}

// Device is one row. Names, Host and Assignments are part of the format; nothing writes them yet.
type Device struct {
	ID          dnsstore.ID        `json:"-"`
	Reservation config.Reservation `json:"reservation"`
	Origin      string             `json:"origin,omitempty"`
	CreatedMs   int64              `json:"created,omitempty"`
	ChangedMs   int64              `json:"changed,omitempty"`
	// Leaving names the scopes that must all hold the reservation before the device goes off the shelf.
	Leaving   []string `json:"leaving,omitempty"`
	LeavingMs int64    `json:"leaving_ms,omitempty"`

	raw map[string]json.RawMessage
}

type Marker struct {
	V       int    `json:"v"`
	MovedMs int64  `json:"moved_ms"`
	Author  string `json:"author,omitempty"`
}

// Kept is an earlier or refused content of a device.
type Kept struct {
	// ID is the row's, in hex; set when the entries are listed and not stored.
	ID     string          `json:"id,omitempty"`
	V      int             `json:"v"`
	Reason string          `json:"reason"`
	TimeMs int64           `json:"time_ms"`
	Author string          `json:"author,omitempty"`
	Body   json.RawMessage `json:"body"`
}

// Key is how a shelved entry is told apart: its MAC address, else its client id.
func Key(r config.Reservation) string {
	switch {
	case r.MAC != "":
		return strings.ToLower(r.MAC)
	case r.ClientID != "":
		return "cid:" + strings.ToLower(r.ClientID)
	}
	return "id:" + r.ID
}

// Same reports whether two entries say the same thing; the id is not part of it.
func Same(a, b config.Reservation) bool {
	a.ID, b.ID = "", ""
	if len(a.Names) == 0 {
		a.Names = nil
	}
	if len(b.Names) == 0 {
		b.Names = nil
	}
	return reflect.DeepEqual(a, b)
}

func (d Device) encode() ([]byte, error) {
	fields := maps.Clone(d.raw)
	if fields == nil {
		fields = map[string]json.RawMessage{}
	}
	delete(fields, "leaving")
	delete(fields, "leaving_ms")
	known, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var over map[string]json.RawMessage
	if err := json.Unmarshal(known, &over); err != nil {
		return nil, err
	}
	// An unchanged reservation keeps its stored text, with whatever a newer version added to it.
	if old, ok := fields["reservation"]; ok {
		var was config.Reservation
		if json.Unmarshal(old, &was) == nil && reflect.DeepEqual(was, d.Reservation) {
			delete(over, "reservation")
		}
	}
	maps.Copy(fields, over)
	fields["v"] = json.RawMessage(fmt.Sprint(format))
	macs := []string{}
	if d.Reservation.MAC != "" {
		macs = []string{strings.ToLower(d.Reservation.MAC)}
	}
	b, err := json.Marshal(macs)
	if err != nil {
		return nil, err
	}
	fields["macs"] = b
	return json.Marshal(fields)
}

func decode(id dnsstore.ID, body []byte) (Device, error) {
	d := Device{ID: id}
	if err := json.Unmarshal(body, &d.raw); err != nil {
		return d, fmt.Errorf("%w %x: %v", ErrRow, id, err)
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return d, fmt.Errorf("%w %x: %v", ErrRow, id, err)
	}
	return d, nil
}

// Moved reports whether the devices hold the shelf.
func Moved(v *dnsstore.View) (bool, error) {
	body, _, ok := v.Get(TypeMarker, markerID)
	if !ok {
		return false, nil
	}
	var m Marker
	if err := json.Unmarshal(body, &m); err != nil {
		return false, fmt.Errorf("%w: marker: %v", ErrRow, err)
	}
	if m.V > format {
		return false, fmt.Errorf("%w: device format %d, this version reads %d", ErrRow, m.V, format)
	}
	return true, nil
}

// List returns every device, ordered by key. An unreadable row is an error: a list with a hole would be taken for the
// whole shelf.
func List(v *dnsstore.View) ([]Device, error) {
	var out []Device
	var err error
	v.Range(TypeDevice, func(id dnsstore.ID, _ uint64, body []byte) bool {
		var d Device
		if d, err = decode(id, body); err != nil {
			return false
		}
		out = append(out, d)
		return true
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Device) int { return strings.Compare(Key(a.Reservation), Key(b.Reservation)) })
	return out, nil
}

func Reservations(list []Device) []config.Reservation {
	out := make([]config.Reservation, len(list))
	for i, d := range list {
		out[i] = d.Reservation
	}
	return out
}

// Put asks for an entry to be on the shelf. Was is the entry the writer saw and replaces, nil for a new one.
type Put struct {
	Res config.Reservation  `json:"res"`
	Was *config.Reservation `json:"was,omitempty"`
}

// Request is one write. The first entry that is there already wins; what is refused is reported.
type Request struct {
	Author string `json:"author"`
	Puts   []Put  `json:"puts,omitempty"`
	// Removes are the entries as the writer saw them.
	Removes []config.Reservation `json:"removes,omitempty"`
	// Leaving marks entries that go once every named scope holds them.
	Leaving []config.Reservation `json:"leaving,omitempty"`
	// Discard are entries that were never on the shelf and only have to be kept: left out of a scope.
	Discard []config.Reservation `json:"discard,omitempty"`
	Scopes  []string             `json:"scopes,omitempty"`
	Origin  string               `json:"origin,omitempty"`
	// KeepClashes stores a refused Put as a kept row, for writers with no person to answer to.
	KeepClashes bool `json:"keep_clashes,omitempty"`
}

type Answer struct {
	Done int      `json:"done"`
	Left []string `json:"left,omitempty"`
}

type planner struct {
	req  Request
	now  time.Time
	have map[string]Device
	ops  []dnsstore.Op
	ans  Answer
}

func newID() (id dnsstore.ID, err error) {
	_, err = rand.Read(id[:])
	return id, err
}

func (p *planner) keep(reason string, body []byte) error {
	id, err := newID()
	if err != nil {
		return err
	}
	b, err := json.Marshal(Kept{V: format, Reason: reason, TimeMs: p.now.UnixMilli(), Author: p.req.Author, Body: body})
	if err != nil {
		return err
	}
	p.ops = append(p.ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeKept, ID: id, Body: b})
	return nil
}

func (p *planner) write(v *dnsstore.View, d Device) error {
	b, err := d.encode()
	if err != nil {
		return err
	}
	if old, _, ok := v.Get(TypeDevice, d.ID); ok {
		if err := p.keep("replaced", old); err != nil {
			return err
		}
	}
	p.ops = append(p.ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeDevice, ID: d.ID, Body: b})
	p.have[Key(d.Reservation)] = d
	return nil
}

// drop keeps the row before it removes it; both belong to the same batch.
func (p *planner) drop(v *dnsstore.View, d Device, reason string) error {
	old, _, ok := v.Get(TypeDevice, d.ID)
	if ok {
		if err := p.keep(reason, old); err != nil {
			return err
		}
		p.ops = append(p.ops, dnsstore.Op{Kind: dnsstore.OpDel, Type: TypeDevice, ID: d.ID})
	}
	delete(p.have, Key(d.Reservation))
	return nil
}

// Plan turns req into the operations that carry it out against v.
func Plan(v *dnsstore.View, req Request, now time.Time) ([]dnsstore.Op, Answer, error) {
	list, err := List(v)
	if err != nil {
		return nil, Answer{}, err
	}
	p := &planner{req: req, now: now, have: make(map[string]Device, len(list))}
	ids := map[string]string{}
	for _, d := range list {
		p.have[Key(d.Reservation)] = d
		if d.Reservation.ID != "" {
			ids[d.Reservation.ID] = Key(d.Reservation)
		}
	}
	seen := map[string]bool{}
	for _, put := range req.Puts {
		key := Key(put.Res)
		label := key + ": "
		if seen[key] {
			p.ans.Left = append(p.ans.Left, label+"twice in one change, the first is taken")
			continue
		}
		seen[key] = true
		cur, exists := p.have[key]
		refused := ""
		switch {
		case exists && Same(cur.Reservation, put.Res):
			p.ans.Done++
			continue
		case exists && (put.Was == nil || !Same(cur.Reservation, *put.Was)):
			refused = "put on the shelf or changed there by someone else meanwhile, left as it is"
		case !exists && put.Was != nil:
			refused = "taken off the shelf by someone else meanwhile, not brought back"
		}
		if refused == "" {
			if err := config.ValidateShelf([]config.Reservation{put.Res}); err != nil {
				refused = err.Error()
			}
		}
		if refused != "" {
			p.ans.Left = append(p.ans.Left, label+refused)
			if req.KeepClashes {
				b, err := json.Marshal(Device{Reservation: put.Res, Origin: req.Origin})
				if err != nil {
					return nil, Answer{}, err
				}
				if err := p.keep("conflict", b); err != nil {
					return nil, Answer{}, err
				}
			}
			continue
		}
		res := put.Res
		if owner, taken := ids[res.ID]; res.ID != "" && taken && owner != key {
			res.ID = config.NewReservationID()
		}
		d := cur
		if !exists {
			if d.ID, err = newID(); err != nil {
				return nil, Answer{}, err
			}
			d.Origin, d.CreatedMs = req.Origin, now.UnixMilli()
		}
		d.Reservation, d.ChangedMs = res, now.UnixMilli()
		d.Leaving, d.LeavingMs = nil, 0
		if err := p.write(v, d); err != nil {
			return nil, Answer{}, err
		}
		if res.ID != "" {
			ids[res.ID] = key
		}
		p.ans.Done++
	}
	for _, want := range req.Removes {
		cur, exists := p.have[Key(want)]
		switch {
		case seen[Key(want)]:
			p.ans.Left = append(p.ans.Left, Key(want)+": written in the same change, not removed")
			continue
		case !exists:
		case !Same(cur.Reservation, want):
			p.ans.Left = append(p.ans.Left, Key(want)+": changed by someone else meanwhile, not removed")
			continue
		default:
			if err := p.drop(v, cur, "removed"); err != nil {
				return nil, Answer{}, err
			}
		}
		p.ans.Done++
	}
	for _, want := range req.Leaving {
		cur, exists := p.have[Key(want)]
		if !exists || !Same(cur.Reservation, want) || len(req.Scopes) == 0 {
			continue
		}
		cur.Leaving, cur.LeavingMs = slices.Clone(req.Scopes), now.UnixMilli()
		b, err := cur.encode()
		if err != nil {
			return nil, Answer{}, err
		}
		p.ops = append(p.ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeDevice, ID: cur.ID, Body: b})
		p.ans.Done++
	}
	for _, res := range req.Discard {
		b, err := json.Marshal(Device{Reservation: res, Origin: strings.Join(req.Scopes, ",")})
		if err != nil {
			return nil, Answer{}, err
		}
		if err := p.keep("left out", b); err != nil {
			return nil, Answer{}, err
		}
		p.ans.Done++
	}
	return p.ops, p.ans, nil
}

// MarkOp says the devices hold the shelf from the batch on that it belongs to.
func MarkOp(author string, now time.Time) (dnsstore.Op, error) {
	b, err := json.Marshal(Marker{V: format, MovedMs: now.UnixMilli(), Author: author})
	if err != nil {
		return dnsstore.Op{}, err
	}
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeMarker, ID: markerID, Body: b}, nil
}

// leaveWait is how long a mark may wait for its change to show up as pending.
const leaveWait = time.Minute

// Settle removes the marked entries whose scopes all hold them in the committed configuration c, and takes the mark
// off those whose change was discarded.
func Settle(v *dnsstore.View, c *config.Cluster, pending bool, now time.Time) ([]dnsstore.Op, error) {
	list, err := List(v)
	if err != nil {
		return nil, err
	}
	p := &planner{req: Request{Author: "dnshived"}, now: now, have: map[string]Device{}}
	for _, d := range list {
		if len(d.Leaving) == 0 {
			continue
		}
		held := true
		for _, name := range d.Leaving {
			held = held && slices.ContainsFunc(c.Scopes[name].Reservations, func(r config.Reservation) bool {
				return Key(r) == Key(d.Reservation)
			})
		}
		switch {
		case held:
			if err := p.drop(v, d, "assigned"); err != nil {
				return nil, err
			}
		case !pending && now.Sub(time.UnixMilli(d.LeavingMs)) > leaveWait:
			d.Leaving, d.LeavingMs = nil, 0
			b, err := d.encode()
			if err != nil {
				return nil, err
			}
			p.ops = append(p.ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeDevice, ID: d.ID, Body: b})
		}
	}
	return p.ops, nil
}

// KeptEntries returns what was changed, removed or refused, newest first, at most max of them.
func KeptEntries(v *dnsstore.View, max int) ([]Kept, error) {
	var out []Kept
	var err error
	v.Range(TypeKept, func(id dnsstore.ID, _ uint64, body []byte) bool {
		var k Kept
		if err = json.Unmarshal(body, &k); err != nil {
			err = fmt.Errorf("%w %x: %v", ErrRow, id, err)
			return false
		}
		k.ID = hex.EncodeToString(id[:])
		out = append(out, k)
		return true
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Kept) int { return cmp.Compare(b.TimeMs, a.TimeMs) })
	return out[:min(len(out), max)], nil
}

const (
	// KeptFor is how long an earlier content stays restorable.
	KeptFor = 90 * 24 * time.Hour
	// pruneAtOnce bounds one pass, so a clock that jumps ahead cannot take everything before it is noticed.
	pruneAtOnce = 500
)

// Prune removes kept rows older than KeptFor. An unreadable row stays.
func Prune(v *dnsstore.View, now time.Time) []dnsstore.Op {
	var ops []dnsstore.Op
	limit := now.Add(-KeptFor).UnixMilli()
	v.Range(TypeKept, func(id dnsstore.ID, _ uint64, body []byte) bool {
		var k Kept
		if json.Unmarshal(body, &k) == nil && k.TimeMs > 0 && k.TimeMs < limit {
			ops = append(ops, dnsstore.Op{Kind: dnsstore.OpDel, Type: TypeKept, ID: id})
		}
		return len(ops) < pruneAtOnce
	})
	return ops
}

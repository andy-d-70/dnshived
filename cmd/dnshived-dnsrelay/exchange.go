// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var errPoolClosed = errors.New("this resolver is no longer asked")

// upstreamPool is one resolver. Every lookup has a socket of its own, so that whoever wants to forge the answer has
// to guess its source port as well as the query ID (RFC 5452 9.2).
type upstreamPool struct {
	addr   *net.UDPAddr
	source string
	ctx    context.Context
	cancel context.CancelFunc

	queries, failures, answeredMicros atomic.Uint64

	silent    atomic.Int32 // lookups without an answer since the last one that had one
	lastProbe atomic.Int64
}

var replyBuffers = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

func (p *upstreamPool) dial() (net.Conn, error) {
	return sourceDialer("udp", p.source).DialContext(p.ctx, "udp", p.addr.String())
}

// newUpstreamPool checks that a socket to the resolver can be opened at all, so that a configuration naming an
// unusable source is refused.
func newUpstreamPool(addr *net.UDPAddr, source string, parent context.Context) (*upstreamPool, error) {
	ctx, cancel := context.WithCancel(parent)
	p := &upstreamPool{addr: addr, source: source, ctx: ctx, cancel: cancel}
	c, err := p.dial()
	if err != nil {
		cancel()
		return nil, err
	}
	return p, c.Close()
}

// close fails the lookups still waiting and every later one.
func (p *upstreamPool) close() { p.cancel() }

func (p *upstreamPool) query(modified []byte, timeout time.Duration) ([]byte, uint16, error) {
	start := time.Now()
	resp, id, err := p.exchange(modified, start.Add(timeout))
	p.count(time.Since(start), err)
	if err == nil {
		p.silent.Store(0)
	} else {
		p.silent.Add(1)
	}
	return resp, id, err
}

// exchange sends the query and reads until the reply that belongs to it arrives: anything else that reaches the
// socket is ignored and does not end the wait.
func (p *upstreamPool) exchange(query []byte, deadline time.Time) ([]byte, uint16, error) {
	if len(query) < 12 {
		return nil, 0, fmt.Errorf("query too short")
	}
	id := binary.BigEndian.Uint16(query)
	if p.ctx.Err() != nil {
		return nil, id, errPoolClosed
	}
	conn, err := p.dial()
	if err != nil {
		return nil, id, err
	}
	defer conn.Close()
	defer context.AfterFunc(p.ctx, func() { _ = conn.Close() })()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, id, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, id, err
	}
	name, qtype, qclass, asked := parseQuestion(query)
	buf := replyBuffers.Get().(*[]byte)
	defer replyBuffers.Put(buf)
	for {
		n, err := conn.Read(*buf)
		var timeout net.Error
		switch {
		case errors.As(err, &timeout) && timeout.Timeout():
			return nil, id, errUpstreamTimeout
		case err != nil && p.ctx.Err() != nil:
			return nil, id, errPoolClosed
		case err != nil:
			return nil, id, err
		}
		got := (*buf)[:n]
		if n < 12 || binary.BigEndian.Uint16(got) != id || asked && !validateDNSResponse(got, id, name, qtype, qclass) {
			continue
		}
		return append([]byte(nil), got...), id, nil
	}
}

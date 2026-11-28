// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"dnshived/internal/addrprobe"
)

// Probe methods of a scope or reservation.
const (
	ProbeAuto = ""
	ProbeOff  = "off"
	ProbeARP  = "arp"
	ProbeICMP = "icmp"
	ProbeBoth = "both"
)

const DefaultProbeTimeout = 500 * time.Millisecond

// ProbeRequest asks the server to check whether an address answers before it is offered.
type ProbeRequest struct {
	Scope  string
	IP     [4]byte
	Iface  string
	Method string
}

// Prober checks whether ip answers on the network. inUse is true only on a positive answer; an error means
// the check could not be made.
type Prober interface {
	Probe(ctx context.Context, method, iface string, ip [4]byte) (inUse bool, err error)
}

// NetProber probes with ARP (RFC 5227 probe with sender 0.0.0.0) and ICMP echo. ICMP uses an unprivileged
// datagram socket; ARP, and ICMP where the host forbids unprivileged sockets, go to Privileged, or are done
// locally (CAP_NET_RAW) when Privileged is nil. ProbeBoth runs both at once; the first "in use" answer wins.
type NetProber struct {
	Timeout    time.Duration
	Privileged Prober
}

func (p NetProber) Probe(ctx context.Context, method, iface string, ip [4]byte) (bool, error) {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch method {
	case ProbeARP:
		return p.arp(ctx, iface, ip)
	case ProbeICMP:
		return p.icmp(ctx, iface, ip)
	case ProbeBoth:
		return p.both(ctx, iface, ip)
	default:
		return false, fmt.Errorf("unknown probe method %q", method)
	}
}

func (p NetProber) arp(ctx context.Context, iface string, ip [4]byte) (bool, error) {
	if p.Privileged != nil {
		return p.Privileged.Probe(ctx, ProbeARP, iface, ip)
	}
	return addrprobe.ARP(ctx, iface, ip)
}

func (p NetProber) icmp(ctx context.Context, iface string, ip [4]byte) (bool, error) {
	inUse, err := addrprobe.ICMP(ctx, ip)
	if !errors.Is(err, addrprobe.ErrICMPNotPermitted) {
		return inUse, err
	}
	if p.Privileged != nil {
		return p.Privileged.Probe(ctx, ProbeICMP, iface, ip)
	}
	return addrprobe.RawICMP(ctx, ip)
}

func (p NetProber) both(ctx context.Context, iface string, ip [4]byte) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		inUse bool
		err   error
	}
	ch := make(chan result, 2)
	go func() { u, err := p.arp(ctx, iface, ip); ch <- result{u, err} }()
	go func() { u, err := p.icmp(ctx, iface, ip); ch <- result{u, err} }()
	var errs []error
	for range 2 {
		r := <-ch
		if r.inUse {
			return true, nil
		}
		if r.err != nil {
			errs = append(errs, r.err)
		}
	}
	return false, errors.Join(errs...)
}

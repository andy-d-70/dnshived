// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package loglevel

import (
	"bytes"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

const (
	logQueue     = 4096
	logWriteWait = 100 * time.Millisecond
)

type logItem struct {
	b    []byte
	done chan struct{}
}

type nonBlocking struct {
	w       io.Writer
	queue   chan logItem
	stalled atomic.Bool
	dropped atomic.Uint64
}

// NonBlocking keeps a log reader that stopped reading, such as a journal waiting for its disk, from stopping the
// program. A line is normally written before Write returns; while the reader stalls, lines are queued and, with the
// queue full, dropped and counted.
func NonBlocking(w io.Writer) io.Writer {
	n := &nonBlocking{w: w, queue: make(chan logItem, logQueue)}
	go n.run()
	return n
}

func (n *nonBlocking) Write(p []byte) (int, error) {
	it := logItem{b: bytes.Clone(p), done: make(chan struct{})}
	select {
	case n.queue <- it:
	default:
		n.dropped.Add(1)
		return len(p), nil
	}
	if n.stalled.Load() {
		return len(p), nil
	}
	t := time.NewTimer(logWriteWait)
	defer t.Stop()
	select {
	case <-it.done:
	case <-t.C:
		n.stalled.Store(true)
	}
	return len(p), nil
}

// run is the only writer of n.w and lives as long as the program.
func (n *nonBlocking) run() {
	for it := range n.queue {
		_, _ = n.w.Write(it.b) // there is nowhere left to report a failing log
		close(it.done)
		if len(n.queue) > 0 {
			continue
		}
		n.stalled.Store(false)
		if d := n.dropped.Swap(0); d > 0 {
			_, _ = fmt.Fprintf(n.w, "[LOG:DROPPED] %d line(s) dropped while the log was not being read\n", d)
		}
	}
}

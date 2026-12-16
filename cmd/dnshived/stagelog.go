// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/loglevel"
)

const (
	stageLogPaths  = 6
	stageLogReason = 400
)

// stageLog is what one request to put changes on Pending came to. Of the changes only the paths are logged; a refusal reason can quote a value.
type stageLog struct {
	via     string
	author  string
	changes []cfgjournal.Entry
	items   int
	own     bool
	status  int
	reason  any
	start   time.Time
}

func newStageLog(via string) *stageLog {
	return &stageLog{via: via, status: http.StatusOK, start: time.Now()}
}

func (l *stageLog) refuse(status int, reason any) {
	l.status, l.reason = status, reason
}

func (l *stageLog) write() {
	var b strings.Builder
	fmt.Fprintf(&b, "by %q via %s", l.author, l.via)
	if n := len(l.changes); n > 0 {
		paths := make([]string, 0, stageLogPaths)
		for _, c := range l.changes[:min(n, stageLogPaths)] {
			paths = append(paths, c.Path)
		}
		fmt.Fprintf(&b, ", %d change(s) sent %q", n, paths)
		if n > stageLogPaths {
			fmt.Fprintf(&b, " and %d more", n-stageLogPaths)
		}
	}
	took := time.Since(l.start).Round(time.Millisecond)
	if l.status != http.StatusOK {
		reason, err := json.Marshal(l.reason)
		if err != nil {
			reason = []byte(err.Error())
		}
		if len(reason) > stageLogReason {
			reason = reason[:stageLogReason]
		}
		if l.items > 0 {
			fmt.Fprintf(&b, ", after %d write(s) to Pending", l.items)
		}
		loglevel.Warnf("[PENDING:STAGE] refused (%d) after %s, %s: %s", l.status, took, b.String(), reason)
		return
	}
	switch {
	case l.items > 0 && l.own:
		loglevel.Infof("[PENDING:STAGE] Pending updated (%d write(s)) and this core's own fields staged in %s, %s", l.items, took, b.String())
	case l.items > 0:
		loglevel.Infof("[PENDING:STAGE] Pending updated (%d write(s)) in %s, %s", l.items, took, b.String())
	case l.own:
		loglevel.Infof("[PENDING:STAGE] this core's own fields staged in %s, %s", took, b.String())
	default:
		loglevel.Infof("[PENDING:STAGE] nothing to stage (the request changes nothing), %s, %s", took, b.String())
	}
}

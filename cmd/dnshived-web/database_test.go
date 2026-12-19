// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDatabaseVerdict(t *testing.T) {
	core := func(state string, rows int, err string) dbCoreRow {
		return dbCoreRow{Name: "core", dbCoreState: dbCoreState{State: state, Rows: rows, Error: err}}
	}
	for name, tc := range map[string]struct {
		cores       []dbCoreRow
		class, head string
	}{
		"all agree":   {[]dbCoreRow{core("database", 9, ""), core("database", 9, "")}, "ok", "Finished and verified"},
		"rows differ": {[]dbCoreRow{core("database", 9, ""), core("database", 8, "")}, "warn", "not verified"},
		"one silent":  {[]dbCoreRow{core("database", 9, ""), core("", 0, "timeout")}, "warn", "Not verified"},
		"running":     {[]dbCoreRow{core("copied", 0, ""), core("files", 0, "")}, "warn", "running"},
		"files":       {[]dbCoreRow{core("files", 0, "")}, "warn", "still in files"},
		"none answer": {[]dbCoreRow{core("", 0, "timeout")}, "crit", "No core reports"},
		"no cores":    {nil, "warn", "No core to ask"},
	} {
		t.Run(name, func(t *testing.T) {
			p := databaseVerdict(tc.cores)
			if p.Class != tc.class || !strings.Contains(p.Head, tc.head) {
				t.Errorf("%s %q", p.Class, p.Head)
			}
			w := httptest.NewRecorder()
			renderTemplate(w, databaseTmpl, p, "t")
			if !strings.Contains(w.Body.String(), "</table>") {
				t.Error("page not rendered to the end")
			}
		})
	}
}

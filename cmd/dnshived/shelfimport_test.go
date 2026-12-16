// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestApplyShelfImport(t *testing.T) {
	old := config.Reservation{ID: "a", MAC: "02:00:5e:00:00:01", IP: "10.0.0.1", Hostname: "old"}
	changed := old
	changed.Hostname = "new"
	theirs := old
	theirs.Hostname = "theirs"
	fresh := config.Reservation{ID: "b", MAC: "02:00:5e:00:00:02", IP: "10.0.0.2"}
	tests := []struct {
		name        string
		shelf       []config.Reservation
		item        shelfImportItem
		added, left int
		want        []string
	}{
		{"new entry", nil, shelfImportItem{Res: fresh}, 1, 0, []string{""}},
		{"same again", []config.Reservation{fresh}, shelfImportItem{Res: fresh}, 1, 0, []string{""}},
		{"replace what was seen", []config.Reservation{old}, shelfImportItem{Res: changed, Was: &old}, 1, 0, []string{"new"}},
		{"changed meanwhile", []config.Reservation{theirs}, shelfImportItem{Res: changed, Was: &old}, 0, 1, []string{"theirs"}},
		{"added meanwhile", []config.Reservation{theirs}, shelfImportItem{Res: changed}, 0, 1, []string{"theirs"}},
		{"deleted meanwhile", nil, shelfImportItem{Res: changed, Was: &old}, 0, 1, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &config.Cluster{ReservationShelf: tt.shelf}
			ans := applyShelfImport(c, []shelfImportItem{tt.item})
			if ans.Added != tt.added || len(ans.Left) != tt.left || len(c.ReservationShelf) != len(tt.want) {
				t.Fatalf("%+v shelf %+v", ans, c.ReservationShelf)
			}
			for i, h := range tt.want {
				if c.ReservationShelf[i].Hostname != h {
					t.Fatalf("shelf %+v", c.ReservationShelf)
				}
			}
		})
	}
}

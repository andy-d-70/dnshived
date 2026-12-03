// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestTrunkFilterKeeper(t *testing.T) {
	tests := []struct {
		name        string
		values      map[string]string
		repairWorks bool
		wantRepairs []string
		wantBlocked map[string]string
	}{
		{
			name:        "all off: nothing to do",
			values:      map[string]string{"all": "0", "t1": "0", "t2": "0"},
			wantBlocked: map[string]string{},
		},
		{
			name:        "reset trunk is repaired",
			values:      map[string]string{"all": "0", "t1": "2", "t2": "0"},
			repairWorks: true,
			wantRepairs: []string{"t1"},
			wantBlocked: map[string]string{},
		},
		{
			name:        "repair has no effect",
			values:      map[string]string{"all": "0", "t1": "1", "t2": "0"},
			wantRepairs: []string{"t1"},
			wantBlocked: map[string]string{"t1": "rp_filter=1 on the interface"},
		},
		{
			name:   "host-wide setting is reported, not repaired",
			values: map[string]string{"all": "2", "t1": "0", "t2": "0"},
			wantBlocked: map[string]string{
				"t1": "net.ipv4.conf.all.rp_filter=2, must be 0",
				"t2": "net.ipv4.conf.all.rp_filter=2, must be 0",
			},
		},
		{
			name:        "unreadable interface is left alone",
			values:      map[string]string{"all": "0", "t2": "0"},
			wantBlocked: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var repairs []string
			k := newTrunkFilterKeeper(
				func(iface string) string {
					if v, ok := tt.values[iface]; ok {
						return v
					}
					return "unknown"
				},
				func(iface string) error {
					repairs = append(repairs, iface)
					if tt.repairWorks {
						tt.values[iface] = "0"
						return nil
					}
					return errors.New("helper unavailable")
				})
			got := k.pass([]string{"t1", "t2"}, time.Unix(1000, 0))
			if !reflect.DeepEqual(repairs, tt.wantRepairs) {
				t.Errorf("repairs = %v, want %v", repairs, tt.wantRepairs)
			}
			if !reflect.DeepEqual(got, tt.wantBlocked) {
				t.Errorf("blocked = %v, want %v", got, tt.wantBlocked)
			}
		})
	}
}

func TestTrunkFilterKeeper_FailedRepairIsRetriedOncePerMinute(t *testing.T) {
	repairs := 0
	value := "2"
	k := newTrunkFilterKeeper(
		func(iface string) string {
			if iface == "all" {
				return "0"
			}
			return value
		},
		func(string) error { repairs++; return nil })

	start := time.Unix(1000, 0)
	for _, step := range []struct {
		after time.Duration
		want  int
	}{{0, 1}, {5 * time.Second, 1}, {59 * time.Second, 1}, {time.Minute, 2}} {
		k.pass([]string{"t1"}, start.Add(step.after))
		if repairs != step.want {
			t.Fatalf("after %s: %d repairs, want %d", step.after, repairs, step.want)
		}
	}

	value = "0"
	k.pass([]string{"t1"}, start.Add(61*time.Second))
	value = "2"
	k.pass([]string{"t1"}, start.Add(66*time.Second))
	if repairs != 3 {
		t.Fatalf("a new reset after recovery must be repaired at once: %d repairs, want 3", repairs)
	}
}

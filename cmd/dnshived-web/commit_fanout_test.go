// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "deadline exceeded" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var _ net.Error = timeoutErr{}

func TestCommitOnCores(t *testing.T) {
	t.Parallel()
	nodes := []NodeConfig{{Name: "core-1"}, {Name: "core-2"}, {Name: "core-3"}}
	const ok, down, slow, refused = "ok", "down", "slow", "refused"
	for name, tc := range map[string]struct {
		answers []string
		done    int
		problem string
		asked   int
	}{
		"all fine":                      {[]string{ok, ok, ok}, 3, "", 3},
		"refused by the first":          {[]string{refused, ok, ok}, 0, "Commit refused by core-1", 1},
		"refused after it is committed": {[]string{ok, refused, ok}, 2, "Committed.", 3},
		"no answer from the first":      {[]string{slow, ok, ok}, 0, "may or may not", 1},
		"no answer later":               {[]string{ok, slow, ok}, 2, "Committed.", 3},
		"first down":                    {[]string{down, ok, ok}, 2, "", 3},
		"nobody there":                  {[]string{down, down, down}, 0, "nothing was committed", 3},
	} {
		t.Run(name, func(t *testing.T) {
			asked := 0
			out := commitOnCores(nodes, func(n NodeConfig) (int, []byte, error) {
				a := tc.answers[asked]
				asked++
				switch a {
				case down:
					return 0, nil, errors.New("connection refused")
				case slow:
					return 0, nil, timeoutErr{}
				case refused:
					return 409, []byte(`{"error":"changed meanwhile"}`), nil
				}
				return 200, []byte(`{"ok":true}`), nil
			})
			if len(out.Done) != tc.done || asked != tc.asked || (tc.problem == "") != (out.Problem == "") || !strings.Contains(out.Problem, tc.problem) {
				t.Errorf("done %d asked %d problem %q", len(out.Done), asked, out.Problem)
			}
		})
	}
}

func TestStageEverywhere_NoAnswerInTimeStopsThere(t *testing.T) {
	t.Parallel()
	nodes := []NodeConfig{{Name: "core-1"}, {Name: "core-2"}, {Name: "core-3"}}
	var asked []string
	results := stageEverywhere(nodes, configPushPayload{}, func(n NodeConfig, _ []byte) (int, []byte, error) {
		asked = append(asked, n.Name)
		return 0, nil, timeoutErr{}
	})
	if !slices.Equal(asked, []string{"core-1"}) || !results[0].Unknown || !results[1].NotSent {
		t.Errorf("asked %v results %+v", asked, results)
	}
}

// Staging and commit grow with the configuration: the short client reported them failed while they went through.
func TestStagingClientAllowsALargeConfiguration(t *testing.T) {
	if bigDocHTTPClient.Timeout < 60*time.Second {
		t.Errorf("timeout %v", bigDocHTTPClient.Timeout)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// noAnswerInTime reports whether a request was sent but its outcome is unknown.
func noAnswerInTime(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type commitOutcome struct {
	// Done are the cores that committed (or found it committed) and saved their own fields.
	Done []NodeConfig
	// Problem is what to tell the operator; "" when every reachable core is done.
	Problem string
	// Away names the cores the committing core could not reach.
	Away []string
}

// awayWarning is what the operator is told after a commit that an unreachable core has not seen.
func awayWarning(away []string) string {
	if len(away) == 0 {
		return ""
	}
	return "Committed. Not reached: " + strings.Join(away, ", ") + ". A core that is cut off rather than down keeps serving its networks with the old settings until it is back."
}

// commitOnCores commits the staged items through the journal. The first core that answers commits them; the others
// then only save their own fields, so a later failure never means "not committed".
func commitOnCores(nodes []NodeConfig, post func(NodeConfig) (int, []byte, error)) commitOutcome {
	var out commitOutcome
	var late []string
	for _, n := range nodes {
		status, resp, err := post(n)
		why := ""
		switch {
		case err != nil && noAnswerInTime(err):
			why = "no answer in time"
			if len(out.Done) == 0 {
				out.Problem = fmt.Sprintf("%s did not answer in time: the commit may or may not have happened. Check what is still pending below before you commit again.", n.Name)
				return out
			}
		case err != nil && len(out.Done) == 0:
			continue
		case err != nil:
			why = err.Error()
		case status != http.StatusOK:
			var ans struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(resp, &ans)
			if ans.Error == "" {
				ans.Error = strings.TrimSpace(string(resp))
			}
			if len(out.Done) == 0 {
				out.Problem = "Commit refused by " + n.Name + ": " + ans.Error
				return out
			}
			why = ans.Error
		default:
			var ans struct {
				Away []string `json:"away"`
			}
			_ = json.Unmarshal(resp, &ans) // older cores send no list
			out.Away = append(out.Away, ans.Away...)
			out.Done = append(out.Done, n)
			continue
		}
		late = append(late, n.Name+": "+why)
	}
	switch {
	case len(out.Done) == 0:
		out.Problem = "No core could be reached; nothing was committed."
	case len(late) > 0:
		out.Problem = "Committed. These cores could not save their own settings (keys, certificates, interfaces): " + strings.Join(late, "; ")
	}
	return out
}

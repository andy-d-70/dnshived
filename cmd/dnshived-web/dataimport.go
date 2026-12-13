// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// importClient allows for a retry, which runs the whole import before it answers.
var importClient = &http.Client{Timeout: 45 * time.Second, Transport: httpClient.Transport}

// importNotice is the overview's notice about the move of the configuration into the database.
type importNotice struct {
	Class, Head, Detail, Estimate string
	Done, Failed                  bool
}

type importState struct {
	Phase   string  `json:"phase"`
	Reason  string  `json:"reason"`
	Entries int     `json:"entries"`
	Seconds float64 `json:"seconds"`
}

// fetchImportNotice asks this web host's core first; nil when there is nothing to say, or no core knows the question.
func fetchImportNotice(cfg *WebConfig) *importNotice {
	for _, node := range nodesIncludingSelf(cfg) {
		s, err := getImportState(node)
		if err != nil {
			continue
		}
		return noticeFor(s)
	}
	return nil
}

func getImportState(node NodeConfig) (importState, error) {
	var s importState
	req, err := http.NewRequest(http.MethodGet, node.baseURL()+"/api/v1/data-import", nil)
	if err != nil {
		return s, err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return s, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return s, json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&s)
}

func noticeFor(s importState) *importNotice {
	estimate := ""
	if s.Entries > 0 {
		estimate = fmt.Sprintf("about %d s for %s entries", int(math.Max(1, math.Ceil(s.Seconds))), thousands(s.Entries))
	}
	switch s.Phase {
	case "waiting":
		return &importNotice{Class: "warn", Head: "Move to the database is waiting.", Detail: s.Reason + ".", Estimate: estimate}
	case "running":
		return &importNotice{Class: "warn", Head: "Moving your configuration into the database.", Detail: "DNS and DHCP keep running; configuration changes wait.", Estimate: estimate}
	case "done":
		return &importNotice{Class: "ok", Done: true, Head: "Your configuration is now in the database.",
			Detail: fmt.Sprintf("%s entries moved in %.1f s; a backup from before is on every core.", thousands(s.Entries), s.Seconds)}
	case "failed":
		return &importNotice{Class: "crit", Failed: true, Head: "Move to the database failed; your files stay in use.", Detail: s.Reason}
	}
	return nil
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// handleDataImport passes "retry" or "dismiss" on to a core; the core hands it to the one that leads.
func handleDataImport(ref *configRef, what string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := ref.Load()
		errText := "no core answered"
		for _, node := range nodesIncludingSelf(cfg) {
			code, body, err := postNodeJSONWith(importClient, node, "/api/v1/data-import/"+what, []byte("{}"))
			if err != nil {
				errText = node.Name + ": " + err.Error()
				continue
			}
			if code == http.StatusOK {
				errText = ""
			} else {
				var out struct {
					Error string `json:"error"`
				}
				_ = json.Unmarshal(body, &out)
				errText = out.Error
			}
			break
		}
		target := "/"
		if errText != "" {
			target += "?" + url.Values{"import_error": {errText}}.Encode()
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
}

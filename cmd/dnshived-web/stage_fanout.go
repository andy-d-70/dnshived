// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"sync"
)

type candidateSaveResult struct {
	Node          NodeConfig
	Unreachable   bool
	CheckOK       bool
	CheckErrors   []string
	CheckWarnings []string
	RawBody       string
	// NotSent: nothing was sent, because an earlier core refused or did not answer.
	NotSent bool
	// Unknown: the request was sent and no answer came in time.
	Unknown bool
}

type stagePush func(n NodeConfig, body []byte) (status int, respBody []byte, err error)

func stageOnNode(n NodeConfig, payload configPushPayload, push stagePush) (res candidateSaveResult, journal bool) {
	res = candidateSaveResult{Node: n}
	body, err := json.Marshal(payloadForNode(payload, n))
	if err != nil {
		res.Unreachable, res.RawBody = true, err.Error()
		return res, false
	}
	status, respBody, err := push(n, body)
	if err != nil {
		res.Unreachable, res.Unknown, res.RawBody = true, noAnswerInTime(err), err.Error()
		return res, false
	}
	var check configCheckResponse
	if jsonErr := json.Unmarshal(respBody, &check); jsonErr != nil {
		res.RawBody = string(respBody)
		return res, false
	}
	res.CheckErrors, res.CheckWarnings = append(check.Errors, check.refusal()...), check.Warnings
	res.CheckOK = status == http.StatusOK && check.OK
	return res, check.Journal
}

// stageEverywhere stages one change on every core. One core goes first. With the configuration journal the pending
// list is shared, so that core stages the change and the others only save their own secret and identity fields:
// sending the whole change to all of them at once made them collide with each other. Without the journal every core
// keeps its own pending file and gets the whole change. A refusal by the first core stops there.
func stageEverywhere(nodes []NodeConfig, payload configPushPayload, push stagePush) []candidateSaveResult {
	results := make([]candidateSaveResult, len(nodes))
	first, journal := -1, false
	for i, n := range nodes {
		results[i], journal = stageOnNode(n, payload, push)
		if !results[i].Unreachable || results[i].Unknown {
			first = i
			break
		}
	}
	if first < 0 {
		return results
	}
	rest := nodes[first+1:]
	if !results[first].CheckOK {
		for i, n := range rest {
			results[first+1+i] = candidateSaveResult{Node: n, NotSent: true}
		}
		return results
	}
	payload.OwnOnly = journal
	var wg sync.WaitGroup
	for i, n := range rest {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[first+1+i], _ = stageOnNode(n, payload, push)
		}()
	}
	wg.Wait()
	return results
}

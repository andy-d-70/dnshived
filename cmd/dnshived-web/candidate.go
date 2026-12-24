// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/webauth"
)

// candidateResponse mirrors cmd/dnshived's GET /api/v1/candidate wire
// shape.
type candidateResponse struct {
	Exists    bool           `json:"exists"`
	Candidate config.Cluster `json:"candidate"`
	// Authors is nil when the daemon does not report who changed what.
	Authors map[string]string `json:"authors"`
}

// fetchCandidateResponse reads one node's staged candidate with its author
// journal.
func fetchCandidateResponse(node NodeConfig) (candidateResponse, error) {
	_, stamp := fetchStamps(node)
	if stamp == "" {
		return fetchCandidateResponseFresh(node)
	}
	e := candidateCacheEntry(node.Addr)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stamp == stamp {
		return cloneCandidateResponse(e.resp), nil
	}
	cr, size, err := fetchCandidateSized(node)
	if err != nil {
		return cr, err
	}
	e.stamp, e.resp, e.size = "", candidateResponse{}, 0
	cacheBytes.Add(int64(-e.sizeWas))
	e.sizeWas = 0
	if cacheBytes.Add(int64(size)) <= cacheBudget {
		e.stamp, e.resp, e.size, e.sizeWas = stamp, cr, size, size
	} else {
		cacheBytes.Add(int64(-size))
	}
	return cloneCandidateResponse(cr), nil
}

type cachedCandidate struct {
	mu      sync.Mutex
	stamp   string
	resp    candidateResponse
	size    int
	sizeWas int
}

var candidateCaches sync.Map

func candidateCacheEntry(addr string) *cachedCandidate {
	if e, ok := candidateCaches.Load(addr); ok {
		return e.(*cachedCandidate)
	}
	e, _ := candidateCaches.LoadOrStore(addr, &cachedCandidate{})
	return e.(*cachedCandidate)
}

func cloneCandidateResponse(cr candidateResponse) candidateResponse {
	cr.Candidate = cr.Candidate.Clone()
	cr.Authors = maps.Clone(cr.Authors)
	return cr
}

func fetchCandidateResponseFresh(node NodeConfig) (candidateResponse, error) {
	cr, _, err := fetchCandidateSized(node)
	return cr, err
}

func fetchCandidateSized(node NodeConfig) (candidateResponse, int, error) {
	req, err := http.NewRequest(http.MethodGet, node.baseURL()+"/api/v1/candidate", nil)
	if err != nil {
		return candidateResponse{}, 0, err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := bigDocHTTPClient.Do(req)
	if err != nil {
		return candidateResponse{}, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return candidateResponse{}, 0, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return candidateResponse{}, 0, err
	}
	var cr candidateResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return candidateResponse{}, 0, err
	}
	return cr, len(raw), nil
}

// fetchCandidate reads one node's staged, not-yet-applied candidate —
// exists is false (Candidate zero-valued) when nothing is pending there.
func fetchCandidate(node NodeConfig) (config.Cluster, bool, error) {
	cr, err := fetchCandidateResponse(node)
	if err != nil {
		return config.Cluster{}, false, err
	}
	return cr.Candidate, cr.Exists, nil
}

// firstReachableCandidateResponse returns the first reachable node's answer
// that holds a candidate, else the first reachable node's answer.
func firstReachableCandidateResponse(nodes []NodeConfig) (cr candidateResponse, node NodeConfig, err error) {
	var lastErr error
	haveEmpty := false
	var empty candidateResponse
	var emptyNode NodeConfig
	for _, n := range nodes {
		got, cerr := fetchCandidateResponse(n)
		if cerr != nil {
			lastErr = cerr
			continue
		}
		if got.Exists {
			return got, n, nil
		}
		if !haveEmpty {
			haveEmpty, empty, emptyNode = true, got, n
		}
	}
	if haveEmpty {
		return empty, emptyNode, nil
	}
	return candidateResponse{}, NodeConfig{}, fmt.Errorf("no node reachable, last error: %w", lastErr)
}

// firstReachableCandidate returns the first reachable node's candidate and
// whether one actually exists there — the Pending Changes page's own
// read path.
func firstReachableCandidate(nodes []NodeConfig) (c config.Cluster, exists bool, node NodeConfig, err error) {
	cr, n, err := firstReachableCandidateResponse(nodes)
	if err != nil {
		return config.Cluster{}, false, NodeConfig{}, err
	}
	if !cr.Exists {
		return config.Cluster{}, false, n, nil
	}
	return cr.Candidate, true, n, nil
}

// currentEditableConfig is what every edit FORM reads its baseline from.
func currentEditableConfig(nodes []NodeConfig) (c config.Cluster, node NodeConfig, isPending bool, err error) {
	// A core refuses a staging request without scopes, and an empty map read back from one is nil.
	defer func() {
		if err == nil && c.Scopes == nil {
			c.Scopes = map[string]config.ScopeConfig{}
		}
	}()
	var lastErr error
	liveFallback, haveLiveFallback := config.Cluster{}, false
	var liveNode NodeConfig
	for _, n := range nodes {
		cand, exists, cerr := fetchCandidate(n)
		if cerr != nil {
			lastErr = cerr
			continue
		}
		if exists {
			live, lerr := fetchConfig(n)
			if lerr == nil {
				hasRealDiff := len(diffClusterFields(live, cand)) > 0 ||
					len(diffScopes(live.Scopes, cand.Scopes, cand.GlobalDNSRecords, cand.DefaultDHCPOptions)) > 0
				if hasRealDiff {
					return cand, n, true, nil
				}
				if !haveLiveFallback {
					liveFallback, liveNode, haveLiveFallback = live, n, true
				}
				continue
			}
			return cand, n, true, nil
		}
		if !haveLiveFallback {
			live, lerr := fetchConfig(n)
			if lerr != nil {
				lastErr = lerr
				continue
			}
			liveFallback, liveNode, haveLiveFallback = live, n, true
		}
	}
	if haveLiveFallback {
		return liveFallback, liveNode, false, nil
	}
	return config.Cluster{}, NodeConfig{}, false, fmt.Errorf("no node reachable, last error: %w", lastErr)
}

// pushCandidate calls POST /api/v1/candidate on node — the staged-save
// half of the workflow, mirroring pushConfig exactly except for the target
// path.
func pushCandidate(node NodeConfig, payload []byte) (status int, respBody []byte, err error) {
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/candidate", bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := bigDocHTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err = io.ReadAll(resp.Body)
	return resp.StatusCode, respBody, err
}

// discardCandidate calls DELETE /api/v1/candidate on node — reverts
// every pending change on that one node at once.
func discardCandidate(node NodeConfig) error {
	req, err := http.NewRequest(http.MethodDelete, node.baseURL()+"/api/v1/candidate", nil)
	if err != nil {
		return err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := bigDocHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// discardCandidateScope calls DELETE /api/v1/candidate/scopes/<name> on
// node — reverts just one scope's pending edit back to its live value.
func discardCandidateScope(node NodeConfig, scope string) error {
	req, err := http.NewRequest(http.MethodDelete, node.baseURL()+"/api/v1/candidate/scopes/"+url.PathEscape(scope), nil)
	if err != nil {
		return err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// pushCandidateAndRenderResult is pushConfigAndRenderResult's staged-save
// counterpart.
// pageNotice is a line about another part of the same action, shown above the node table; Class is ok or crit.
type pageNotice struct{ Class, Text string }

func pushCandidateAndRenderResult(w http.ResponseWriter, cfg *WebConfig, payload configPushPayload, user webauth.User, backLink, backText string, notices ...pageNotice) (staged bool) {
	// The link can carry a name from the request path; backText is our own markup.
	backLink = template.HTMLEscapeString(backLink)
	nodes := nodesIncludingSelf(cfg)
	payload.Author = user.Name

	done := webJobs.begin("staging", len(nodes))
	results := stageEverywhere(nodes, payload, func(n NodeConfig, body []byte) (int, []byte, error) {
		start := time.Now()
		status, resp, err := pushCandidate(n, body)
		webJobs.answer(n.Name, time.Since(start), status, err)
		return status, resp, err
	})
	problem := ""
	for _, res := range results {
		if res.Unreachable || !res.CheckOK {
			problem = "not staged on every core, see the result page"
		}
	}
	done(problem)
	for _, res := range results {
		if res.Unreachable || res.NotSent || res.RawBody != "" {
			continue
		}
		summary := "staged a pending config change via dnshived-web"
		if !res.CheckOK {
			summary += " — REJECTED by config check"
		}
		pushAudit(res.Node, user.Name, "candidate.save", summary)
	}

	allOK := true
	for _, res := range results {
		if res.Unreachable || !res.CheckOK {
			allOK = false
			break
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><title>dnshived-web — pending change saved</title>\n"+styleHTML+navFor(w)+"\n")
	if allOK {
		fmt.Fprintf(w, "<h1 class=\"ok\">Staged on all %d node(s) — nothing applied yet</h1>\n"+
			"<p>Review and commit (or discard) from <a href=\"/pending\">Pending changes</a>.</p>\n", len(nodes))
	} else {
		staged, unknown := 0, 0
		for _, res := range results {
			if res.CheckOK {
				staged++
			}
			if res.Unknown {
				unknown++
			}
		}
		if staged == 0 && unknown > 0 {
			fmt.Fprint(w, "<h1 class=\"crit\">No answer in time</h1>\n<p>The change may or may not be staged. "+
				"Check <a href=\"/pending\">Pending changes</a> before you submit it again.</p>\n")
		} else if staged == 0 {
			fmt.Fprint(w, "<h1 class=\"crit\">Not staged</h1>\n<p>The change was refused or no core could be reached. Nothing was changed. "+
				"See the reasons below, correct the entry and submit it again.</p>\n")
		} else {
			fmt.Fprintf(w, "<h1 class=\"crit\">Staged on %d of %d node(s) only</h1>\n"+
				"<p>Nothing is applied until you commit. Check <a href=\"/pending\">Pending changes</a> before you submit again: "+
				"the change may already be listed there.</p>\n", staged, len(nodes))
		}
	}
	for _, n := range notices {
		fmt.Fprintf(w, "<p class=\"%s\">%s</p>\n", template.HTMLEscapeString(n.Class), template.HTMLEscapeString(n.Text))
	}
	fmt.Fprintf(w, "<p><a href=\"%s\">%s</a> &nbsp;|&nbsp; <a href=\"/pending\">go to pending changes &rarr;</a></p>\n", backLink, backText)
	fmt.Fprint(w, `<table border="1" cellpadding="4"><tr><th>Node</th><th>Result</th></tr>`+"\n")
	for _, res := range results {
		cell := `<span class="ok">staged</span>`
		switch {
		case res.NotSent:
			cell = `<span class="dim">not sent: refused before</span>`
		case res.Unreachable:
			cell = fmt.Sprintf(`<span class="crit">unreachable: %s</span>`, template.HTMLEscapeString(res.RawBody))
		case len(res.CheckErrors) > 0:
			var b strings.Builder
			b.WriteString(`<span class="crit">rejected:</span><ul>`)
			for _, e := range res.CheckErrors {
				fmt.Fprintf(&b, "<li>%s</li>", template.HTMLEscapeString(e))
			}
			b.WriteString("</ul>")
			cell = b.String()
		case res.RawBody != "":
			cell = fmt.Sprintf(`<span class="warn">unexpected response: %s</span>`, template.HTMLEscapeString(res.RawBody))
		}
		if len(res.CheckWarnings) > 0 {
			var b strings.Builder
			b.WriteString(cell + `<br><span class="warn">warnings:</span><ul>`)
			for _, wtext := range res.CheckWarnings {
				fmt.Fprintf(&b, "<li>%s</li>", template.HTMLEscapeString(wtext))
			}
			b.WriteString("</ul>")
			cell = b.String()
		}
		fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td></tr>\n", template.HTMLEscapeString(res.Node.Name), cell)
	}
	fmt.Fprintf(w, "</table>\n<p><a href=\"%s\">%s</a> &nbsp;|&nbsp; <a href=\"/pending\">go to pending changes &rarr;</a></p>\n", backLink, backText)
	return allOK
}

const pendingBannerHTML = `{{if .Pending}}<p class="warn">Editing a PENDING change, not what's currently live — see <a href="/pending">pending changes</a> to review, discard, or commit it.</p>{{end}}`

// postNodeJSON sends a JSON body to node with its admin token and returns the answer.
func postNodeJSON(node NodeConfig, path string, body []byte) (status int, respBody []byte, err error) {
	return postNodeJSONWith(httpClient, node, path, body)
}

// postNodeJSONWith is postNodeJSON with a client chosen for how long the call may take.
func postNodeJSONWith(client *http.Client, node NodeConfig, path string, body []byte) (status int, respBody []byte, err error) {
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, respBody, err
}

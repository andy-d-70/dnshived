// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/repldoc"
)

const draftsPath = "/internal/docs/drafts"

// draftPushWait is how long a save waits for another instance before it says the draft is on this core only.
const draftPushWait = 1500 * time.Millisecond

// draftStageMu keeps one instance from staging the same drafts twice at once.
var draftStageMu sync.Mutex

// handleDraftsSync takes a sibling's drafts and answers with the merged list, so one request brings both up to date.
func handleDraftsSync(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkSharedToken(ref.Load(), r) {
			writeJSONWeb(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing token"})
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDraftsBytes))
		if err != nil {
			writeJSONWeb(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if dnsDrafts == nil {
			writeJSONWeb(w, http.StatusServiceUnavailable, map[string]string{"error": errDraftsUnavailable.Error()})
			return
		}
		if err := dnsDrafts.merge(raw); err != nil {
			code := http.StatusInternalServerError
			if isInvalidDoc(err) {
				code = http.StatusBadRequest
			}
			writeJSONWeb(w, code, map[string]string{"error": err.Error()})
			return
		}
		out, err := dnsDrafts.marshal()
		if err != nil {
			writeJSONWeb(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(out)
	}
}

func exchangeDrafts(cfg *WebConfig, n NodeConfig) error {
	data, err := dnsDrafts.marshal()
	if err != nil {
		return err
	}
	out, err := siblingRequest(cfg, n, http.MethodPost, draftsPath, data)
	if err != nil {
		return err
	}
	if !json.Valid(out) {
		return errNoDraftsThere
	}
	return dnsDrafts.merge(out)
}

// errNoDraftsThere is what an instance from before the drafts gets: it answers the unknown path with a page.
var errNoDraftsThere = errors.New("no draft list there; it probably runs an older version")

// handleDraftsMeta answers the checksum of the drafts.
func handleDraftsMeta(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkSharedToken(ref.Load(), r) {
			writeJSONWeb(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing token"})
			return
		}
		if dnsDrafts == nil {
			writeJSONWeb(w, http.StatusServiceUnavailable, map[string]string{"error": errDraftsUnavailable.Error()})
			return
		}
		if err := dnsDrafts.expire(); err != nil {
			log.Printf("[DRAFTS] %v", err)
		}
		writeJSONWeb(w, http.StatusOK, repldoc.Meta{Hash: dnsDrafts.checksum()})
	}
}

// compareDrafts exchanges the lists only when the sibling's differs.
func compareDrafts(cfg *WebConfig, n NodeConfig) error {
	if err := dnsDrafts.expire(); err != nil {
		return err
	}
	raw, err := siblingRequest(cfg, n, http.MethodGet, draftsPath+"/meta", nil)
	if err != nil {
		return err
	}
	if !json.Valid(raw) {
		return errNoDraftsThere
	}
	m, err := decodeMeta(raw)
	if err != nil {
		return err
	}
	if m.Hash == dnsDrafts.checksum() {
		return nil
	}
	return exchangeDrafts(cfg, n)
}

// pushDrafts sends the drafts to the other instances. It reports false when there are others and none confirmed
// within the wait; the periodic exchange brings them up to date later.
func pushDrafts(cfg *WebConfig) bool {
	siblings := siblingNodes(cfg)
	if dnsDrafts == nil || len(siblings) == 0 {
		return true
	}
	done := make(chan bool, len(siblings))
	for _, n := range siblings {
		go func() {
			err := exchangeDrafts(cfg, n)
			if err != nil {
				log.Printf("[DRAFTS] %s: %v", n.Name, err)
			}
			done <- err == nil
		}()
	}
	wait := time.NewTimer(draftPushWait)
	defer wait.Stop()
	for range siblings {
		select {
		case ok := <-done:
			if ok {
				return true
			}
		case <-wait.C:
			return false
		}
	}
	return false
}

func runDraftsSync(ctx context.Context, ref *configRef) {
	go func() {
		t := time.NewTicker(authSyncInterval)
		defer t.Stop()
		failing := map[string]bool{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			cfg := ref.Load()
			for _, n := range siblingNodes(cfg) {
				err := compareDrafts(cfg, n)
				if err != nil && !failing[n.Name] {
					log.Printf("[DRAFTS] %s: %v", n.Name, err)
				}
				failing[n.Name] = err != nil
			}
		}
	}()
}

// draftBack returns to the editor with the list position the request came from.
func draftBack(r *http.Request, domain string, set url.Values) string {
	q := url.Values{}
	if u, err := url.Parse(r.Referer()); err == nil && u.Path == "/config/domains" && u.Query().Get("d") == domain {
		q = u.Query()
		for _, k := range []string{"err", "done", "added", "only", "addname", "addtype"} {
			q.Del(k)
		}
	}
	q.Set("d", domain)
	for k, v := range set {
		q[k] = v
	}
	return "/config/domains?" + q.Encode()
}

func draftOwner(drafts []dnsDraft, domain string, match func(dnsDraft) bool) string {
	for _, d := range drafts {
		if d.Domain == domain && match(d) {
			return d.Author
		}
	}
	return ""
}

func draftHost(line string) string {
	h, err := parseDomainHostLine(line)
	if err != nil {
		return ""
	}
	return strings.ToLower(domHostLabel(h.Host))
}

// checkOtherDrafts refuses a draft that clashes with an unstaged edit of somebody else.
func checkOtherDrafts(mine []config.LocalDomain, others []dnsDraft, d dnsDraft) error {
	if d.Old != "" {
		if who := draftOwner(others, d.Domain, func(o dnsDraft) bool { return o.Old == d.Old }); who != "" {
			return fmt.Errorf("%s has an unstaged change of this record", who)
		}
	}
	if d.New == "" {
		return nil
	}
	all := applyDrafts(mine, others).Domains
	i := slices.IndexFunc(all, func(x config.LocalDomain) bool { return x.Name == d.Domain })
	if i < 0 {
		return nil
	}
	h, err := parseDomainHostLine(d.New)
	if err != nil {
		return err
	}
	skip := -1
	if d.Old != "" {
		skip = findRecordByLine(all[i].Records, d.Old)
	}
	if err := precheckRecord(all[i].Records, h, skip); err != nil {
		host := strings.ToLower(domHostLabel(h.Host))
		if who := draftOwner(others, d.Domain, func(o dnsDraft) bool { return draftHost(o.New) == host }); who != "" {
			return fmt.Errorf("%w (in the unstaged edits of %s)", err, who)
		}
		return err
	}
	return nil
}

// reservedNameUse refuses a new address name that a reservation or shelf entry already answers to.
func reservedNameUse(ref *configRef, nodes []NodeConfig, d dnsDraft) error {
	h, err := parseDomainHostLine(d.New)
	if err != nil {
		return err
	}
	switch strings.ToUpper(h.Type) {
	case "A", "AAAA", "CNAME":
	default:
		return nil
	}
	host := strings.ToLower(domHostLabel(h.Host))
	if d.Old != "" && draftHost(d.Old) == host {
		return nil
	}
	used, domain, err := usedNamesNow(ref, nodes)
	if err != nil {
		return fmt.Errorf("the reservations could not be checked: %w", err)
	}
	name := fullName(domRowFQDN(host, d.Domain, false), domain)
	if who := used[name]; strings.HasPrefix(who, "the reservation") || strings.HasPrefix(who, "the shelf") {
		return fmt.Errorf("the name %s is already used by %s", name, who)
	}
	return nil
}

// withoutReservedNames repeats the name check of a save against a fresh view, because a reservation or shelf entry
// may have taken a name since. taken says which drafts are left out and why.
func withoutReservedNames(ref *configRef, nodes []NodeConfig, drafts []dnsDraft) (free []dnsDraft, taken []string, err error) {
	forgetUsedNames()
	if _, _, err := usedNamesNow(ref, nodes); err != nil {
		return nil, nil, fmt.Errorf("the reservations could not be checked: %w", err)
	}
	for _, d := range drafts {
		if d.New != "" {
			if err := reservedNameUse(ref, nodes, d); err != nil {
				taken = append(taken, d.text()+" — "+err.Error())
				continue
			}
		}
		free = append(free, d)
	}
	return free, taken, nil
}

// saveDraft keeps one record edit as a draft. build sees the domain's records as the user sees them.
func saveDraft(ref *configRef, w http.ResponseWriter, r *http.Request, name string, build func(records []config.LocalDomainHost) (dnsDraft, error)) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
		return
	}
	cfg := ref.Load()
	nodes := nodesIncludingSelf(cfg)
	current, _, _, err := currentEditableConfig(nodes)
	if err != nil {
		http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
		return
	}
	byName := func(x config.LocalDomain) bool { return x.Name == name }
	i := slices.IndexFunc(current.LocalDomains, byName)
	if i < 0 {
		http.Error(w, fmt.Sprintf("domain %q not found", name), http.StatusNotFound)
		return
	}
	refuse := func(err error) {
		http.Redirect(w, r, draftBack(r, name, url.Values{"err": {err.Error()}}), http.StatusSeeOther)
	}
	if from := current.LocalDomains[i].ForkedFrom; from != "" {
		refuse(errors.New("this domain is linked to " + from + "; edit the original, the change is copied to the link"))
		return
	}
	user, _ := userFromContext(r)
	own, others := draftsBy(dnsDrafts.open(), user.Name)
	mine := applyDrafts(current.LocalDomains, own).Domains
	d, err := build(mine[slices.IndexFunc(mine, byName)].Records)
	if err != nil {
		refuse(err)
		return
	}
	d.Domain, d.Author = name, user.Name
	if err := checkOtherDrafts(mine, others, d); err != nil {
		refuse(err)
		return
	}
	if d.New != "" {
		if err := reservedNameUse(ref, nodes, d); err != nil {
			refuse(err)
			return
		}
	}
	if err := dnsDrafts.add(d); err != nil {
		refuse(err)
		return
	}
	set := url.Values{}
	if d.Op == draftAdd {
		set.Set("added", "1")
	}
	if !pushDrafts(cfg) {
		set.Set("only", "1")
	}
	http.Redirect(w, r, draftBack(r, name, set), http.StatusSeeOther)
}

// handleDraftsStage puts every draft of the user on Pending changes in one step.
func handleDraftsStage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		draftStageMu.Lock()
		defer draftStageMu.Unlock()
		domain := r.PostForm.Get("d")
		back := func(msg string) {
			http.Redirect(w, r, draftBack(r, domain, url.Values{"err": {msg}}), http.StatusSeeOther)
		}
		cfg := ref.Load()
		user, _ := userFromContext(r)
		own, _ := draftsBy(dnsDrafts.open(), user.Name)
		if len(own) == 0 {
			back("there is nothing to stage")
			return
		}
		current, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		free, taken, err := withoutReservedNames(ref, nodesIncludingSelf(cfg), own)
		if err != nil {
			back(err.Error())
			return
		}
		res := applyDrafts(current.LocalDomains, free)
		if len(res.Applied) == 0 {
			if len(taken) > 0 {
				back(taken[0])
				return
			}
			back("no edit can be staged; see the list above the table")
			return
		}
		payload := clusterPushPayloadFrom(current)
		payload.Scopes = current.Scopes
		payload.LocalDomains = res.Domains
		var notices []pageNotice
		for _, why := range taken {
			notices = append(notices, pageNotice{Class: "crit", Text: "Not staged, kept as a draft: " + why})
		}
		if len(res.Refused) > 0 {
			notices = append(notices, pageNotice{Class: "warn", Text: fmt.Sprintf("%d edit(s) could not be staged and stay as drafts.", len(res.Refused))})
		}
		if !pushCandidateAndRenderResult(w, cfg, payload, user, "/config/domains?d="+url.QueryEscape(domain), "back to the records", notices...) {
			return
		}
		if err := dnsDrafts.end(res.Applied, draftStaged, user.Name); err != nil {
			log.Printf("[DRAFTS] staged, but the drafts could not be marked: %v", err)
			return
		}
		pushDrafts(cfg)
	}
}

// handleDraftsDiscard drops one draft, or all of the user's own.
func handleDraftsDiscard(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		user, _ := userFromContext(r)
		id, all := r.PostForm.Get("id"), r.PostForm.Get("all") == "1"
		var ids []string
		var others []dnsDraft
		for _, d := range dnsDrafts.open() {
			if (all && d.Author == user.Name) || (!all && d.ID == id) {
				ids = append(ids, d.ID)
				if d.Author != user.Name {
					others = append(others, d)
				}
			}
		}
		domain := r.PostForm.Get("d")
		if err := dnsDrafts.end(ids, draftDiscarded, user.Name); err != nil {
			http.Redirect(w, r, draftBack(r, domain, url.Values{"err": {err.Error()}}), http.StatusSeeOther)
			return
		}
		for _, d := range others {
			msg := fmt.Sprintf("discarded an unstaged edit of %s: %s", d.Author, d.text())
			log.Printf("[DRAFTS] %s %q", user.Name, msg)
			go auditAll(ref.Load(), user.Name, "dns.draft.discard", msg)
		}
		pushDrafts(ref.Load())
		http.Redirect(w, r, draftBack(r, domain, nil), http.StatusSeeOther)
	}
}

// handleDraftsCheck answers, while a name is typed, who already uses it.
func handleDraftsCheck(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		domain, host := r.PathValue("name"), strings.ToLower(domHostLabel(strings.TrimSpace(r.URL.Query().Get("host"))))
		note := ""
		for _, d := range dnsDrafts.open() {
			if d.Domain == domain && d.New != "" && draftHost(d.New) == host {
				note = fmt.Sprintf("%s is already in the unstaged edits of %s: %s", host, d.Author, d.New)
				break
			}
		}
		if note == "" && host != "@" {
			used, local, err := usedNamesNow(ref, nodesIncludingSelf(ref.Load()))
			name := fullName(domRowFQDN(host, domain, false), local)
			if who := used[name]; err == nil && who != "" {
				note = name + " is already used by " + who
			}
		}
		writeJSONWeb(w, http.StatusOK, map[string]string{"note": note})
	}
}

type draftNote struct{ ID, Text string }

type draftBar struct {
	Here, Total     int
	Refused, Others []draftNote
}

type draftMark struct{ ID, Label, Class, Tip string }

type draftView struct {
	Cluster config.Cluster
	// Marks is per domain and record line.
	Marks map[string]map[string]draftMark
	Bar   *draftBar
}

func (d dnsDraft) text() string {
	switch d.Op {
	case draftDelete:
		return d.Domain + ": delete " + d.Old
	case draftEdit:
		return d.Domain + ": " + d.Old + " → " + d.New
	}
	return d.Domain + ": add " + d.New
}

func canonicalLine(line string) string {
	h, err := parseDomainHostLine(line)
	if err != nil {
		return line
	}
	return formatDomainHostLine(h)
}

// sameNameLines are the records with the name and type of line: what became of a record a draft names.
func sameNameLines(x *draftIndex, line string) []string {
	h, err := parseDomainHostLine(line)
	if line == "" || err != nil || x == nil {
		return nil
	}
	var out []string
	for _, r := range x.named(h.Host) {
		if strings.EqualFold(r.Type, h.Type) {
			out = append(out, formatDomainHostLine(r))
		}
	}
	return out
}

// viewDrafts is the configuration as the editor shows it to user: own drafts applied, records drafted for deletion
// still listed, and the edits of others marked.
func viewDrafts(cluster config.Cluster, user, domain string) draftView {
	v := draftView{Cluster: cluster, Marks: map[string]map[string]draftMark{}}
	own, others := draftsBy(dnsDrafts.open(), user)
	if len(own)+len(others) == 0 {
		return v
	}
	v.Bar = &draftBar{}
	mark := func(dom, line string, m draftMark) {
		if v.Marks[dom] == nil {
			v.Marks[dom] = map[string]draftMark{}
		}
		v.Marks[dom][line] = m
	}
	for _, o := range others {
		v.Bar.Others = append(v.Bar.Others, draftNote{o.ID, o.Author + " · " + o.text()})
		if o.Old != "" {
			mark(o.Domain, o.Old, draftMark{Label: o.Author + " is editing", Class: "oth", Tip: "Not staged: " + o.text()})
		}
	}
	res := applyDrafts(cluster.LocalDomains, own)
	indexes := map[string]*draftIndex{}
	index := func(name string) *draftIndex {
		if x, ok := indexes[name]; ok {
			return x
		}
		var x *draftIndex
		if i := slices.IndexFunc(res.Domains, func(d config.LocalDomain) bool { return d.Name == name }); i >= 0 {
			x = newDraftIndex(res.Domains[i].Records)
		}
		indexes[name] = x
		return x
	}
	for _, d := range own {
		if err := res.Refused[d.ID]; err != nil {
			v.Bar.Refused = append(v.Bar.Refused, draftNote{d.ID, d.text() + " — " + err.Error()})
			label := "not stageable"
			if errors.Is(err, errRecordMoved) {
				label = "changed meanwhile"
			}
			for _, line := range sameNameLines(index(d.Domain), d.Old) {
				mark(d.Domain, line, draftMark{ID: d.ID, Label: label, Class: "bad", Tip: "Your edit is kept but not staged: " + d.text()})
			}
			continue
		}
		v.Bar.Total++
		if d.Domain == domain {
			v.Bar.Here++
		}
		if d.Op == draftDelete {
			line := canonicalLine(d.Old)
			if h, err := parseDomainHostLine(d.Old); err == nil {
				if x := index(d.Domain); x != nil && x.find(line) < 0 {
					x.add(h)
				}
			}
			mark(d.Domain, line, draftMark{ID: d.ID, Label: "delete", Class: "del", Tip: "Not staged: deleted when you stage"})
			continue
		}
		line := canonicalLine(d.New)
		m := draftMark{ID: d.ID, Label: "new", Class: "new", Tip: "Not staged yet"}
		if d.Op == draftEdit && v.Marks[d.Domain][d.Old].Label != "new" {
			m.Label, m.Tip = "changed", "Not staged. Was "+d.Old
		}
		delete(v.Marks[d.Domain], d.Old)
		mark(d.Domain, line, m)
	}
	for i, d := range res.Domains {
		if x := indexes[d.Name]; x != nil {
			res.Domains[i].Records = x.records()
		}
	}
	v.Cluster.LocalDomains = res.Domains
	return v
}

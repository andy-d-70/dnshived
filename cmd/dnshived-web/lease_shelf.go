package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"dnshived/internal/config"
)

// leaseShelfRows turns leases into shelf import rows. A shelved or reserved entry is never replaced by a lease, and a
// name the shelf cannot take is left off.
func leaseShelfRows(c config.Cluster, scope string, leases []leaseRow) (rows []resImportRow, left []string) {
	onShelf, names := map[string]bool{}, map[string]bool{}
	for _, r := range shelfAll(c) {
		onShelf[strings.ToLower(r.MAC)] = true
		for _, n := range r.DNSNames() {
			names[strings.ToLower(n)] = true
		}
	}
	sc := c.Scopes[scope]
	for _, l := range leases {
		label := l.IP + " " + l.MAC
		switch {
		case onShelf[strings.ToLower(l.MAC)]:
			left = append(left, label+": on the shelf already")
			continue
		case reservationExists(sc, l.MAC):
			left = append(left, label+": this MAC has a reservation already")
			continue
		}
		host := l.Hostname
		switch {
		case host == "":
		case !hostLabelRe.MatchString(host):
			left, host = append(left, label+": added without its name, it is not a valid host name"), ""
		case names[strings.ToLower(host)]:
			left, host = append(left, label+": added without its name, the name is taken on the shelf"), ""
		}
		if host != "" {
			names[strings.ToLower(host)] = true
		}
		rows = append(rows, resImportRow{Line: len(rows) + 1, IP: l.IP, MAC: l.MAC, Host: host})
	}
	return rows, left
}

func leasesToShelf(w http.ResponseWriter, r *http.Request, cfg *WebConfig, scope string, leases []leaseRow) {
	nodes := nodesIncludingSelf(cfg)
	direct := journalActive(nodes)
	var c config.Cluster
	var err error
	if direct {
		c, _, err = firstReachableConfig(nodes)
	} else {
		c, _, _, err = currentEditableConfig(nodes)
	}
	if err != nil {
		http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
		return
	}
	if _, ok := c.Scopes[scope]; !ok {
		http.Error(w, "scope not present in cluster config: "+scope, http.StatusNotFound)
		return
	}
	if direct {
		if c, _, err = shelfView(nodes, c); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
	}
	rows, left := leaseShelfRows(c, scope, leases)
	take := make(map[int]bool, len(rows))
	for i := range rows {
		take[i] = true
	}
	base := replicatedBase(c)
	before := shelfAll(c)
	next, added, refused := resApplyToShelf(c, resCheckImportTo(c, "", rows, true), take, config.NewReservationID)
	left = append(left, refused...)
	if added == 0 {
		renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: scope, Title: "Nothing added to the shelf", Note: strings.Join(left, "; ")}, "leases")
		return
	}
	user, _ := userFromContext(r)
	done := fmt.Sprintf("%d lease(s) staged for the reservation shelf", added)
	if direct {
		if refuseOutsideRights(w, cfg, user, next, "add to the shelf") {
			return
		}
		saved, meanwhile, node, err := postShelfImport(nodes, user.Name, shelfImportItems(before, shelfAll(next)))
		if err != nil {
			http.Error(w, "nothing was added to the shelf: "+err.Error(), http.StatusBadGateway)
			return
		}
		pushAudit(node, user.Name, "shelf.add-leases", fmt.Sprintf("added %d lease(s) of scope %s to the reservation shelf", saved, scope))
		done = fmt.Sprintf("%d lease(s) added to the reservation shelf", saved)
		left = append(left, meanwhile...)
	}
	id, err := bulkResults.put(bulkResult{user: user.Name, Done: done, Skipped: left})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	back := "/scopes/" + url.PathEscape(scope) + "?bulk=" + id
	if direct {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	pushCandidateAndRenderResult(w, cfg, clusterPushPayloadOn(base, next), user, back, "back to the scope")
}

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"dnshived/internal/config"
)

type shelfImportItem struct {
	Res config.Reservation  `json:"res"`
	Was *config.Reservation `json:"was,omitempty"`
}

// shelfImportItems is what an import changes on the shelf: the new entries, and the replaced ones with what they were.
func shelfImportItems(before, after []config.Reservation) []shelfImportItem {
	was := make(map[string]config.Reservation, len(before))
	for _, r := range before {
		was[strings.ToLower(r.MAC)] = r
	}
	var out []shelfImportItem
	for _, r := range after {
		old, ok := was[strings.ToLower(r.MAC)]
		switch {
		case !ok:
			out = append(out, shelfImportItem{Res: r})
		case !reflect.DeepEqual(old, r):
			out = append(out, shelfImportItem{Res: r, Was: &old})
		}
	}
	return out
}

// postShelfImport asks the cores in order to put items on the shelf. Asking a second core after a lost answer is
// safe: an entry that is there as asked counts as done.
func postShelfImport(nodes []NodeConfig, author string, items []shelfImportItem) (int, []string, NodeConfig, error) {
	return postShelfChange(nodes, map[string]any{"author": author, "items": items})
}

// postShelfChange saves a shelf change at once and returns how many entries it did and why the others were left.
func postShelfChange(nodes []NodeConfig, change map[string]any) (int, []string, NodeConfig, error) {
	body, err := json.Marshal(change)
	if err != nil {
		return 0, nil, NodeConfig{}, err
	}
	last := fmt.Errorf("no core is configured")
	for _, n := range nodes {
		status, resp, err := postNodeJSONWith(bigDocHTTPClient, n, "/api/v1/shelf/import", body)
		if err != nil {
			last = fmt.Errorf("%s: %w", n.Name, err)
			continue
		}
		switch status {
		case http.StatusOK:
			var ans struct {
				Added int      `json:"added"`
				Left  []string `json:"left"`
			}
			if err := json.Unmarshal(resp, &ans); err != nil {
				return 0, nil, n, fmt.Errorf("%s: unexpected answer: %w", n.Name, err)
			}
			return ans.Added, ans.Left, n, nil
		case http.StatusNotFound, http.StatusMethodNotAllowed:
			last = fmt.Errorf("%s does not know this yet: update the cores to 0.9.8.13~dev-20 or newer", n.Name)
		default:
			last = fmt.Errorf("%s: %s", n.Name, strings.TrimSpace(string(resp)))
		}
	}
	return 0, nil, NodeConfig{}, last
}

// importOntoShelfNow handles a shelf import on a cluster with the configuration journal: saved at once.
func importOntoShelfNow(w http.ResponseWriter, r *http.Request, cfg *WebConfig, rows []resImportRow, take map[int]bool) {
	nodes := nodesIncludingSelf(cfg)
	live, _, err := firstReachableConfig(nodes)
	if err != nil {
		http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
		return
	}
	if live, _, err = shelfView(nodes, live); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	before := shelfAll(live)
	next, _, left := resApplyToShelf(live, resCheckImportTo(live, "", rows, true), take, config.NewReservationID)
	items := shelfImportItems(before, shelfAll(next))
	if len(items) == 0 {
		renderTemplate(w, scopeNoticeTmpl, scopeNotice{Title: "Nothing imported",
			Note: "No line was ticked, or none could be taken. " + strings.Join(left, "; ")}, "import")
		return
	}
	user, _ := userFromContext(r)
	if refuseOutsideRights(w, cfg, user, next, "import") {
		return
	}
	added, meanwhile, node, err := postShelfImport(nodes, user.Name, items)
	if err != nil {
		http.Error(w, "the import was not saved: "+err.Error(), http.StatusBadGateway)
		return
	}
	pushAudit(node, user.Name, "shelf.import", fmt.Sprintf("imported %d reservation(s) onto the shelf", added))
	id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d reservation(s) imported onto the shelf", added), Skipped: append(left, meanwhile...)})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/shelf?bulk="+id, http.StatusSeeOther)
}

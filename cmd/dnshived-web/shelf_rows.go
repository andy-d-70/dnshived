// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/devices"
)

type shelfRows struct {
	Moved   bool                 `json:"moved"`
	Entries []config.Reservation `json:"entries"`
}

// fetchShelfRows asks a core whether the devices hold the shelf. A core that does not know the question keeps it in
// the configuration. An unreachable cluster is an error: an empty shelf must not be shown in its place.
func fetchShelfRows(nodes []NodeConfig) (shelfRows, error) {
	last := fmt.Errorf("no core is configured")
	for _, n := range nodes {
		req, err := http.NewRequest(http.MethodGet, n.baseURL()+"/api/v1/shelf", nil)
		if err != nil {
			return shelfRows{}, err
		}
		if n.AdminToken != "" {
			req.Header.Set("Authorization", "Bearer "+n.AdminToken)
		}
		resp, err := bigDocHTTPClient.Do(req)
		if err != nil {
			last = fmt.Errorf("%s: %w", n.Name, err)
			continue
		}
		var out shelfRows
		switch resp.StatusCode {
		case http.StatusOK:
			err = json.NewDecoder(http.MaxBytesReader(nil, resp.Body, maxShelfAnswer)).Decode(&out)
		case http.StatusNotFound:
		default:
			err = fmt.Errorf("answered %s", resp.Status)
		}
		_ = resp.Body.Close()
		if err == nil {
			return out, nil
		}
		last = fmt.Errorf("%s: %w", n.Name, err)
	}
	return shelfRows{}, fmt.Errorf("read the shelf: %w", last)
}

const maxShelfAnswer = 16 << 20

// stageOnlyShelfChanges drops from a restore the entries that are on the shelf as they are: the configuration no
// longer lists a shelf kept as device rows, so every entry of a backup would count as added. It compares with the
// rows alone, so entries an earlier restore staged stay staged.
func stageOnlyShelfChanges(nodes []NodeConfig, p *configPushPayload) error {
	if p.ReservationShelf == nil {
		return nil
	}
	rows, err := fetchShelfRows(nodes)
	if err != nil || !rows.Moved {
		return err
	}
	same := func(r config.Reservation) string {
		r.MAC = strings.ToLower(r.MAC)
		b, _ := json.Marshal(r)
		return string(b)
	}
	have := make(map[string]bool, len(rows.Entries))
	for _, r := range rows.Entries {
		have[same(r)] = true
	}
	changed := []config.Reservation{}
	for _, r := range *p.ReservationShelf {
		if !have[same(r)] {
			changed = append(changed, r)
		}
	}
	p.ReservationShelf = &changed
	return nil
}

// shelfView is c with the whole shelf in its list, wherever the cluster keeps it. It is for reading and computing: a
// change that is staged must carry c's own list, see moved.
func shelfView(nodes []NodeConfig, c config.Cluster) (view config.Cluster, moved bool, err error) {
	rows, err := fetchShelfRows(nodes)
	if err != nil || !rows.Moved {
		return c, false, err
	}
	all := rows.Entries
	seen := map[string]bool{}
	for _, r := range all {
		seen[strings.ToLower(r.MAC)] = true
	}
	// Entries a restore just put into the configuration are about to be taken over.
	for _, r := range c.Shelf() {
		if !seen[strings.ToLower(r.MAC)] {
			all = append(all, r)
		}
	}
	c.ReservationShelf = all
	return c, true, nil
}

// shelveNow takes the reservations with the given addresses out of the scope onto the shelf. Once the devices hold the
// shelf they are saved there first and only then is the removal from the scope staged: discarding the change leaves a
// duplicate, never a loss. What the shelf did not take stays in the scope.
func shelveNow(nodes []NodeConfig, author string, c config.Cluster, scope string, ips []string) (config.Cluster, int, []string, error) {
	view, moved, err := shelfView(nodes, c)
	if err != nil {
		return c, 0, nil, err
	}
	if !moved {
		next, n := shelve(c, scope, ips)
		return next, n, nil, nil
	}
	sc := c.Scopes[scope]
	kept, picked := withoutReservations(sc.Reservations, ips)
	onShelf := map[string]config.Reservation{}
	for _, r := range view.ReservationShelf {
		onShelf[strings.ToLower(r.MAC)] = r
	}
	items := make([]shelfImportItem, len(picked))
	for i, r := range picked {
		items[i] = shelfImportItem{Res: r}
		if was, ok := onShelf[strings.ToLower(r.MAC)]; ok {
			items[i].Was = &was
		}
	}
	_, left, node, err := postShelfImport(nodes, author, items)
	if err != nil {
		return c, 0, nil, err
	}
	refused := map[string]bool{}
	for _, l := range left {
		key, _, _ := strings.Cut(l, ": ")
		refused[key] = true
	}
	n := 0
	for _, r := range picked {
		if refused[devices.Key(r)] {
			kept = append(kept, r)
		} else {
			n++
		}
	}
	pushAudit(node, author, "shelf.shelve", fmt.Sprintf("put %d reservation(s) of scope %s on the shelf", n, scope))
	sc.Reservations = kept
	next := c
	next.Scopes = maps.Clone(c.Scopes)
	next.Scopes[scope] = sc
	return next, n, left, nil
}

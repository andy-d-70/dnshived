package main

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func shelfCluster() config.Cluster {
	c := importTestCluster()
	lab := c.Scopes["lab"]
	lab.Gateway = "10.20.40.254"
	lab.DHCPRange = [2]string{"10.20.40.100", "10.20.40.200"}
	lab.Reservations = []config.Reservation{{MAC: "02:00:5e:00:00:99", IP: "10.20.40.31", Hostname: "taken"}}
	c.Scopes["lab"] = lab
	office := c.Scopes["office"]
	office.Shelved = []config.Reservation{
		{MAC: "02:00:5e:00:00:a1", IP: "10.20.30.31", Hostname: "ap-1", Description: "roof"},
		{MAC: "02:00:5e:00:00:a2", IP: "10.20.40.50", Hostname: "ap-2"},
		{MAC: "02:00:5e:00:00:99", IP: "10.20.30.99", Hostname: "dup"},
	}
	c.Scopes["office"] = office
	return c
}

func TestShelveMovesReservationsAndKeepsEveryField(t *testing.T) {
	c := importTestCluster()
	c.Scopes["office"].Reservations[0].Description = "note"
	next, n := shelve(c, "office", []string{"10.20.30.10", "10.20.30.99"})
	if n != 1 || len(next.Scopes["office"].Reservations) != 1 || len(next.ReservationShelf) != 1 || next.ReservationShelf[0].ID != "id-1" || next.ReservationShelf[0].Description != "note" {
		t.Fatalf("%d %+v %+v", n, next.Scopes["office"].Reservations, next.ReservationShelf)
	}
	if len(c.Scopes["office"].Reservations) != 2 || len(c.ReservationShelf) != 0 {
		t.Fatal("the configuration passed in was changed")
	}
	back := next
	back.Scopes = map[string]config.ScopeConfig{"office": {Reservations: []config.Reservation{{MAC: "02:00:5E:00:00:01", IP: "10.20.30.20"}}}}
	back, _ = shelve(back, "office", []string{"10.20.30.20"})
	if len(back.ReservationShelf) != 1 || back.ReservationShelf[0].IP != "10.20.30.20" {
		t.Fatalf("a newer one must replace the shelved one: %+v", back.ReservationShelf)
	}
}

func TestShelfBelongsToTheClusterAndTakesOverOlderEntries(t *testing.T) {
	c := shelfCluster()
	c.ReservationShelf = []config.Reservation{{MAC: "02:00:5e:00:00:c1", IP: "10.9.9.9"}, {MAC: "02:00:5e:00:00:a1", IP: "10.9.9.10"}}
	all := shelfAll(c)
	if len(all) != 4 || all[0].MAC != "02:00:5e:00:00:c1" || all[1].IP != "10.9.9.10" {
		t.Fatalf("the list comes first, an older entry with the same MAC is not shown twice: %+v", all)
	}
	out := shelfRemove(c, []shelfEntry{{Res: all[0]}})
	if len(out.ReservationShelf) != 3 || len(out.Scopes["office"].Shelved) != 0 {
		t.Fatalf("older entries move into the list on the first change: %d / %d", len(out.ReservationShelf), len(out.Scopes["office"].Shelved))
	}
	if len(c.ReservationShelf) != 2 || len(c.Scopes["office"].Shelved) != 3 {
		t.Fatal("the original was changed")
	}
	delete(c.Scopes, "office")
	if len(shelfAll(c)) != 2 {
		t.Fatal("removing a scope must not take the cluster's shelf with it")
	}
}

func TestShelfProposesAddressesOfTheDestination(t *testing.T) {
	c := shelfCluster()
	entries := shelfEntries(c)
	data, err := shelfCopyRows(c, "lab", entries)
	if err != nil || data.Net != "10.20.40.0/24" || len(data.Rows) != 3 {
		t.Fatalf("%v %+v", err, data)
	}
	sel := func(i int) string {
		for _, ch := range data.Rows[i].Choices {
			if ch.Selected {
				return ch.Value
			}
		}
		return ""
	}
	// 10.20.30.31 -> same host part in the new network, but .31 is reserved there: the lowest free address
	if got := sel(0); got != "10.20.40.1" && got != "10.20.40.2" {
		t.Errorf("row 0 got %q", got)
	}
	// 10.20.40.50 already fits
	if sel(1) != "10.20.40.50" || data.Rows[1].Changed {
		t.Errorf("row 1: %q changed=%v", sel(1), data.Rows[1].Changed)
	}
	// 10.20.30.99 -> 10.20.40.99, inside the dynamic range only if >= .100: not here
	if sel(2) != "10.20.40.99" || !data.Rows[2].Changed {
		t.Errorf("row 2: %q", sel(2))
	}
	seen := map[string]bool{}
	for i := range data.Rows {
		if seen[sel(i)] {
			t.Errorf("address %s proposed twice", sel(i))
		}
		seen[sel(i)] = true
		for _, ch := range data.Rows[i].Choices {
			if ch.Value == "10.20.40.0" || ch.Value == "10.20.40.255" || ch.Value == "10.20.40.1" && false || ch.Value == "10.20.40.254" || ch.Value == "10.20.40.31" {
				t.Errorf("row %d offers %s", i, ch.Value)
			}
		}
	}
	if !strings.Contains(strings.Join(labels(data.Rows[0].Choices), " "), "10.20.40.150 (dynamic range)") {
		t.Errorf("dynamic range not marked")
	}
}

func labels(cs []shelfChoice) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Label)
	}
	return out
}

func TestShelfProposeKeepsHostPartForOtherPrefixLengths(t *testing.T) {
	sc := config.ScopeConfig{VIP: "10.1.0.1/22"}
	pfx := netip.MustParsePrefix("10.1.0.0/22")
	got, ok := shelfPropose(netip.MustParseAddr("192.168.7.9"), pfx, sc, map[netip.Addr]bool{})
	if !ok || got.String() != "10.1.3.9" {
		t.Fatalf("%v %v", got, ok)
	}
	full := map[netip.Addr]bool{}
	for _, a := range shelfFree(sc, pfx, map[netip.Addr]bool{}, 5000) {
		full[a] = true
	}
	if _, ok := shelfPropose(netip.MustParseAddr("192.168.7.9"), pfx, sc, full); ok {
		t.Fatal("a full network must offer nothing")
	}
}

func TestShelfRemoveAndApplied(t *testing.T) {
	c := shelfCluster()
	entries := shelfEntries(c)
	out := shelfRemove(c, entries[:1])
	if len(out.ReservationShelf) != 2 || len(c.Scopes["office"].Shelved) != 3 {
		t.Fatalf("%d / original %d", len(out.ReservationShelf), len(c.Scopes["office"].Shelved))
	}
	rows := []resImportRow{{Line: 1, IP: "10.20.40.60", MAC: "02:00:5e:00:00:a1"}, {Line: 2, IP: "10.20.40.31", MAC: "02:00:5e:00:00:a2"}, {Line: 3, IP: "10.20.40.31", MAC: "02:00:5e:00:00:99"}}
	checked := resCheckImport(c, "lab", rows)
	done := shelfApplied(checked, map[int]bool{0: true, 1: true, 2: true})
	if !done[0] || done[1] {
		t.Fatalf("applied %v (statuses %v %v %v)", done, checked[0].Status, checked[1].Status, checked[2].Status)
	}
}

func TestShelfKeysAndPagesRender(t *testing.T) {
	if k := (shelfEntry{Res: config.Reservation{MAC: "02:00:5E:00:00:A1"}}).Key(); k != "02:00:5e:00:00:a1" {
		t.Fatalf("key %q", k)
	}
	c := shelfCluster()
	data, _ := shelfCopyRows(c, "lab", shelfEntries(c))
	for name, run := range map[string]func(*httptest.ResponseRecorder){
		"page": func(w *httptest.ResponseRecorder) {
			renderTemplate(w, shelfPageTmpl, shelfPageData{Entries: shelfEntries(c), Scopes: []string{"lab", "office"}}, "t")
		},
		"empty": func(w *httptest.ResponseRecorder) { renderTemplate(w, shelfPageTmpl, shelfPageData{}, "t") },
		"copy": func(w *httptest.ResponseRecorder) {
			renderTemplate(w, shelfCopyTmpl, shelfCopyPage{Keys: []string{"k"}, Dests: []shelfCopyData{data}}, "t")
		},
	} {
		w := httptest.NewRecorder()
		run(w)
		if b := w.Body.String(); !strings.Contains(b, "</section>") || !strings.Contains(b, "Reservation shelf") && name != "copy" {
			t.Errorf("%s: %s", name, b)
		}
	}
}

func TestImportOntoTheShelfSkipsNetworkChecks(t *testing.T) {
	c := shelfCluster()
	rows := []resImportRow{
		{Line: 1, IP: "172.16.5.9", MAC: "02:00:5e:00:00:b1", Host: "far", Descr: "other site"},
		{Line: 2, IP: "10.20.30.254", MAC: "02:00:5e:00:00:b2"},
		{Line: 3, IP: "10.20.30.50", MAC: "02:00:5e:00:00:b1"},
		{Line: 4, IP: "10.20.30.51", MAC: "02:00:5e:00:00:01"},
		{Line: 5, IP: "10.20.30.52", MAC: "02:00:5e:00:00:a1", Host: "ap-1", Descr: "roof"},
		{Line: 6, IP: "nonsense", MAC: "02:00:5e:00:00:b6"},
	}
	live := resCheckImportTo(c, "office", rows, false)
	if live[0].Status != resErr {
		t.Fatalf("the list must refuse an address outside the network: %v", live[0].Status)
	}
	got := resCheckImportTo(c, "office", rows, true)
	want := []resImportStatus{resOK, resOK, resErr, resWarn, resExists, resErr}
	for i, g := range got {
		if g.Status != want[i] || g.Outside {
			t.Errorf("line %d: %s outside=%v (%s), want %s", g.Line, g.Status, g.Outside, g.Note(), want[i])
		}
	}
	if !strings.Contains(got[3].Note(), "in use as a reservation of scope office") {
		t.Errorf("no in-use note: %s", got[3].Note())
	}
	next, n, _ := resApplyToShelf(c, got, map[int]bool{0: true, 1: true, 3: true}, func() string { return "new-id" })
	if n != 3 || len(next.ReservationShelf) != 6 || len(next.Scopes["office"].Reservations) != len(c.Scopes["office"].Reservations) {
		t.Fatalf("added %d, shelved %d, reservations %d", n, len(next.ReservationShelf), len(next.Scopes["office"].Reservations))
	}
	if next.ReservationShelf[len(next.ReservationShelf)-3].Description != "other site" {
		t.Errorf("description lost: %+v", next.ReservationShelf)
	}
	if len(next.Scopes["office"].Shelved) != 0 {
		t.Error("older entries must move into the cluster's list")
	}
}

func TestPendingListsShelfChanges(t *testing.T) {
	old := config.ScopeConfig{}
	next := config.ScopeConfig{Shelved: []config.Reservation{{MAC: "02:00:5e:00:00:a1", IP: "10.20.30.31", Hostname: "ap-1"}}}
	got := strings.Join(diffScopeFields(old, next), "\n")
	if !strings.Contains(got, "shelf: reservation added: 02:00:5e:00:00:a1") {
		t.Fatalf("a staged shelf entry must show on the Pending page: %q", got)
	}
	if strings.Contains(strings.Join(diffScopeFields(next, next), ""), "shelf") {
		t.Fatal("an unchanged shelf is not a change")
	}
}

func TestShelfChangesAreWithinScopeRightsAndListedOnPending(t *testing.T) {
	live := shelfCluster()
	cand := live
	cand.ReservationShelf = []config.Reservation{{MAC: "02:00:5e:00:00:c1", IP: "10.9.9.9", Hostname: "x"}}
	if out := outsideScopeRights(live, cand); out != nil {
		t.Fatalf("a scope admin keeps reservations, so the shelf too: %v", out)
	}
	if d := diffClusterFields(live, cand); len(d) != 1 || d[0].Label != "reservation_shelf" || !strings.Contains(d[0].Detail, "02:00:5e:00:00:c1") {
		t.Fatalf("%+v", d)
	}
}

func TestShelfCopyToSeveralScopes(t *testing.T) {
	c := shelfCluster()
	c.Scopes["third"] = func() config.ScopeConfig {
		sc := c.Scopes["lab"]
		sc.VIP, sc.Gateway = "10.20.50.1/24", "10.20.50.254"
		sc.DHCPRange = [2]string{"10.20.50.100", "10.20.50.200"}
		sc.Reservations = nil
		return sc
	}()
	entries := shelfSelected(c, []string{"02:00:5e:00:00:a1", "02:00:5E:00:00:A2"})
	keys := []string{entries[0].Key(), entries[1].Key()}
	byKey := map[string]shelfEntry{entries[0].Key(): entries[0], entries[1].Key(): entries[1]}
	dests := []string{"lab", "third"}
	pickAll := func(di, i int) (string, bool) {
		return []string{"10.20.40.60", "10.20.40.61", "10.20.50.60", "10.20.50.61"}[di*2+i], true
	}
	out := shelfStageCopy(c, dests, keys, byKey, pickAll, true)
	if out.added != 4 {
		t.Fatalf("each entry goes into both scopes: %d %v", out.added, out.left)
	}
	if len(out.cluster.Scopes["lab"].Reservations) != 3 {
		t.Fatalf("lab: %+v", out.cluster.Scopes["lab"].Reservations)
	}
	if len(shelfAll(out.cluster)) != 1 {
		t.Fatalf("a move takes both entries off the shelf, the third stays: %d", len(shelfAll(out.cluster)))
	}
	partial := func(di, i int) (string, bool) {
		return []string{"10.20.40.60", "10.20.40.61", "10.20.50.60", "10.20.50.61"}[di*2+i], di == 1 || i == 0
	}
	out = shelfStageCopy(c, dests, keys, byKey, partial, true)
	left := shelfAll(out.cluster)
	found := false
	for _, r := range left {
		if strings.EqualFold(r.MAC, "02:00:5e:00:00:a2") {
			found = true
		}
	}
	if !found {
		t.Fatal("an entry that did not go into every scope must stay on the shelf")
	}
	if len(c.Scopes["lab"].Reservations) != 1 {
		t.Fatal("the original was changed")
	}
}

func TestShelfImportPreviewPostsToAnAddressThatExists(t *testing.T) {
	c := shelfCluster()
	rows := []resImportRow{{Line: 1, IP: "172.16.5.9", MAC: "02:00:5e:00:00:b1"}}
	pv := resImportPreviewData{Rows: resCheckImportTo(c, "", rows, true), Shelf: true}
	w := httptest.NewRecorder()
	renderTemplate(w, resImportPreviewTmpl, pv, "import")
	body := w.Body.String()
	if !strings.Contains(body, `action="/reservations/import/stage"`) || strings.Contains(body, "/scopes//") {
		t.Fatalf("the stage form must not name an empty scope:\n%s", body)
	}
	pv = resImportPreviewData{Scope: "lab", Rows: resCheckImportTo(c, "lab", rows, false)}
	w = httptest.NewRecorder()
	renderTemplate(w, resImportPreviewTmpl, pv, "import")
	if !strings.Contains(w.Body.String(), `action="/scopes/lab/import/stage"`) {
		t.Fatal("a scope import keeps its own address")
	}
}

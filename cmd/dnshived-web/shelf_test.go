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
	sc := c.Scopes["office"]
	sc.Reservations[0].Description = "note"
	next, n := shelve(sc, []string{"10.20.30.10", "10.20.30.99"})
	if n != 1 || len(next.Reservations) != 1 || len(next.Shelved) != 1 || next.Shelved[0].ID != "id-1" || next.Shelved[0].Description != "note" {
		t.Fatalf("%d %+v %+v", n, next.Reservations, next.Shelved)
	}
	if len(sc.Reservations) != 2 || len(sc.Shelved) != 0 {
		t.Fatal("the scope passed in was changed")
	}
	back, _ := shelve(config.ScopeConfig{Reservations: []config.Reservation{{MAC: "02:00:5E:00:00:01", IP: "10.20.30.20"}}, Shelved: next.Shelved}, []string{"10.20.30.20"})
	if len(back.Shelved) != 1 || back.Shelved[0].IP != "10.20.30.20" {
		t.Fatalf("a newer one must replace the shelved one: %+v", back.Shelved)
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
	out := shelfRemove(c.Scopes, entries[:1])
	if len(out["office"].Shelved) != 2 || len(c.Scopes["office"].Shelved) != 3 {
		t.Fatalf("%d / original %d", len(out["office"].Shelved), len(c.Scopes["office"].Shelved))
	}
	rows := []resImportRow{{Line: 1, IP: "10.20.40.60", MAC: "02:00:5e:00:00:a1"}, {Line: 2, IP: "10.20.40.31", MAC: "02:00:5e:00:00:a2"}, {Line: 3, IP: "10.20.40.31", MAC: "02:00:5e:00:00:99"}}
	checked := resCheckImport(c, "lab", rows)
	done := shelfApplied(checked, map[int]bool{0: true, 1: true, 2: true})
	if !done[0] || done[1] {
		t.Fatalf("applied %v (statuses %v %v %v)", done, checked[0].Status, checked[1].Status, checked[2].Status)
	}
}

func TestShelfKeysAndPagesRender(t *testing.T) {
	if s, m, ok := splitShelfKey("my|scope|02:00:5e:00:00:a1"); !ok || s != "my|scope" || m != "02:00:5e:00:00:a1" {
		t.Fatalf("%q %q %v", s, m, ok)
	}
	if _, _, ok := splitShelfKey("nobar"); ok {
		t.Fatal("accepted")
	}
	c := shelfCluster()
	data, _ := shelfCopyRows(c, "lab", shelfEntries(c))
	for name, run := range map[string]func(*httptest.ResponseRecorder){
		"page": func(w *httptest.ResponseRecorder) {
			renderTemplate(w, shelfPageTmpl, shelfPageData{Entries: shelfEntries(c), Scopes: []string{"lab", "office"}}, "t")
		},
		"empty": func(w *httptest.ResponseRecorder) { renderTemplate(w, shelfPageTmpl, shelfPageData{}, "t") },
		"copy":  func(w *httptest.ResponseRecorder) { renderTemplate(w, shelfCopyTmpl, data, "t") },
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
	next, n, _ := resApplyImportTo(c.Scopes["office"], got, map[int]bool{0: true, 1: true, 3: true}, func() string { return "new-id" }, true)
	if n != 3 || len(next.Shelved) != 6 || len(next.Reservations) != len(c.Scopes["office"].Reservations) {
		t.Fatalf("added %d, shelved %d, reservations %d", n, len(next.Shelved), len(next.Reservations))
	}
	if next.Shelved[len(next.Shelved)-3].Description != "other site" {
		t.Errorf("description lost: %+v", next.Shelved)
	}
	if best := resBestScope(c, rows[1:2]); best != "office" {
		t.Errorf("best scope %q", best)
	}
	if best := resBestScope(c, nil); best != "lab" {
		t.Errorf("first scope by name expected, got %q", best)
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestShelfImportItems(t *testing.T) {
	old := config.Reservation{MAC: "02:00:5e:00:00:01", IP: "10.0.0.1", Hostname: "old"}
	kept := config.Reservation{MAC: "02:00:5e:00:00:03", IP: "10.0.0.3"}
	changed := old
	changed.Hostname = "new"
	fresh := config.Reservation{MAC: "02:00:5e:00:00:02", IP: "10.0.0.2"}
	got := shelfImportItems([]config.Reservation{old, kept}, []config.Reservation{changed, kept, fresh})
	if len(got) != 2 || got[0].Was == nil || got[0].Was.Hostname != "old" || got[0].Res.Hostname != "new" || got[1].Was != nil {
		t.Fatalf("%+v", got)
	}
}

func TestShelfPageOffersTheImport(t *testing.T) {
	for name, data := range map[string]shelfPageData{"empty": {}, "filled": {Entries: []shelfEntry{{}}}} {
		w := httptest.NewRecorder()
		renderTemplate(w, shelfPageTmpl, data, "shelf")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `href="/reservations/import?shelf=1"`) {
			t.Errorf("%s shelf has no import button", name)
		}
	}
}

func TestShelfPageShowsTheResult(t *testing.T) {
	w := httptest.NewRecorder()
	renderTemplate(w, shelfPageTmpl, shelfPageData{Bulk: &bulkResult{Done: "1 reservation(s) imported onto the shelf", Skipped: []string{"<b>left out</b>"}}}, "shelf")
	b := w.Body.String()
	if !strings.Contains(b, "1 reservation(s) imported onto the shelf") || !strings.Contains(b, "&lt;b&gt;left out") {
		t.Fatalf("result not shown, or not escaped:\n%s", b)
	}
}

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVLANsSeenPart(t *testing.T) {
	for _, part := range []bool{true, false} {
		w := httptest.NewRecorder()
		renderTemplate(w, vlansSeenTmpl, vlansSeenData{Part: part, Rows: []vlansSeenRow{{Host: "p", AddURL: "/scopes/wizard?vlan_id=120"}}}, "t")
		b := w.Body.String()
		if !strings.Contains(b, "Add a scope") || strings.Contains(b, "<title>") == part || strings.Contains(b, "back to Probes") == part {
			t.Errorf("part=%v:\n%.600s", part, b)
		}
	}
}

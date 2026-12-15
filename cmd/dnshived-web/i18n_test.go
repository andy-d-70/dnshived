// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"dnshived/languages"
)

func TestMasterTextsMatchUse(t *testing.T) {
	use := regexp.MustCompile(`(?:\{\{-?\s*t |\btr\(w, )"([^"]+)"`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{"language.name": true}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range use.FindAllStringSubmatch(string(b), -1) {
			used[m[1]] = true
		}
	}
	var want []string
	for k := range used {
		want = append(want, k)
	}
	sort.Strings(want)
	master := languages.Keys(languages.Default)
	for _, k := range want {
		if !slices.Contains(master, k) {
			t.Errorf("%q is used and missing in en.json", k)
		}
	}
	for _, k := range master {
		if !used[k] {
			t.Errorf("%q is in en.json and not used", k)
		}
	}
	verbs := regexp.MustCompile(`%[a-z]`)
	for _, code := range languages.Codes() {
		for _, k := range languages.Keys(code) {
			if !slices.Contains(master, k) {
				t.Errorf("%s.json has %q, which the master lacks", code, k)
				continue
			}
			got, want := verbs.FindAllString(languages.Text(code, k), -1), verbs.FindAllString(languages.Text(languages.Default, k), -1)
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%s.json %q has placeholders %v, the master %v", code, k, got, want)
			}
		}
	}
}

func TestLocalizedPageFollowsTheCookie(t *testing.T) {
	page := template.Must(newTemplate("x").Parse(`<p title="{{t "nav.dns.title"}}">{{t "nav.security"}}</p>`))
	h := withLanguage(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { renderTemplate(w, page, nil, "x") }))
	for _, c := range []struct{ cookie, want string }{{"", "Security"}, {"de", "Sicherheit"}, {"../de", "Security"}, {"de", "Sicherheit"}, {"en", "Security"}} {
		r := httptest.NewRequest("GET", "/", nil)
		if c.cookie != "" {
			r.AddCookie(&http.Cookie{Name: langCookie, Value: c.cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if !strings.Contains(w.Body.String(), ">"+c.want+"<") {
			t.Errorf("cookie %q: got %s", c.cookie, w.Body)
		}
	}
}

func TestLanguageChoiceStaysOnThisSite(t *testing.T) {
	for _, c := range []struct{ query, referer, want string }{
		{"lang=de&next=/login", "", "/login"},
		{"lang=de", "https://example.test/scopes", "/scopes"},
		{"lang=de", "https://elsewhere.test/scopes", "/"},
		{"lang=de&next=//elsewhere.test", "", "/"},
	} {
		r := httptest.NewRequest("GET", "https://example.test/language?"+c.query, nil)
		r.Header.Set("Referer", c.referer)
		w := httptest.NewRecorder()
		handleLanguage(w, r)
		if got := w.Header().Get("Location"); got != c.want {
			t.Errorf("%q from %q goes to %q, want %q", c.query, c.referer, got, c.want)
		}
	}
}

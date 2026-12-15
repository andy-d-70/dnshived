// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"dnshived/internal/webauth"
)

func TestPagesCarryTheIdleTimeThatIsSet(t *testing.T) {
	old := idleTimeout
	defer func() { idleTimeout = old }()
	for _, d := range []time.Duration{5 * time.Minute, 90 * time.Minute} {
		idleTimeout = func() time.Duration { return d }
		nav := navFor(httptest.NewRecorder())
		if want := regexp.MustCompile(fmt.Sprintf(`var IDLE= *%d *\*1000,`, int(d.Seconds()))); !want.MatchString(nav) {
			t.Errorf("a page does not carry %s", d)
		}
	}
	if time.Duration(webauth.MaxIdleMinutes)*time.Minute != sessionMax {
		t.Error("the longest idle time is not the longest session")
	}
}

func TestBackgroundFetch(t *testing.T) {
	for _, c := range []struct {
		method, mode string
		want         bool
	}{{"GET", "cors", true}, {"GET", "no-cors", true}, {"GET", "navigate", false}, {"GET", "", false}, {"POST", "cors", false}} {
		r := httptest.NewRequest(c.method, "/", nil)
		r.Header.Set("Sec-Fetch-Mode", c.mode)
		if got := backgroundFetch(r); got != c.want {
			t.Errorf("%s with mode %q: %v, want %v", c.method, c.mode, got, c.want)
		}
	}
}

func TestIdleLogoutShowsTheLoginPageAgain(t *testing.T) {
	form := url.Values{"reason": {"idle"}, "next": {"/scopes"}}
	r := httptest.NewRequest("POST", "/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleLogout(w, r)
	if got, want := w.Header().Get("Location"), "/login?msg=idle&next=%2Fscopes"; got != want {
		t.Errorf("goes to %q, want %q", got, want)
	}
	if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Errorf("the session cookie is not cleared: %v", c)
	}
}

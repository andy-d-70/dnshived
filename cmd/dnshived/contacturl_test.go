// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestContactURL(t *testing.T) {
	for _, addr := range []string{"192.0.2.7:80", "core-2:80", "node.example.net:9443", "my_host:80", "[2001:db8::1]:80", "host.example.:80"} {
		got, err := contactURL(addr, "/p")
		if u, perr := url.Parse(got); err != nil || perr != nil || u.Path != "/p" || u.RawQuery != "" || u.User != nil || u.Host != addr {
			t.Errorf("%q -> %q %v", addr, got, err)
		}
	}
	for _, addr := range []string{"", "192.0.2.7", "evil/path:80", "a?b=1:80", "a#b:80", "user@host:80", "host:80/x", "host:http", "host:70000", "-x:80", "a b:80", "[fe80::1%eth0]:80", "http://host:80"} {
		if got, err := contactURL(addr, "/p"); err == nil {
			t.Errorf("%q accepted: %q", addr, got)
		}
	}
}

func TestBootstrapCookieIsSecureOverTLS(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("code=CODE"))
		if tlsOn {
			req = httptest.NewRequest(http.MethodPost, "https://node/login", strings.NewReader("code=CODE"))
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		bootstrapLoginHandler("CODE", &bootstrapSession{})(rec, req)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Secure != tlsOn || !cookies[0].HttpOnly {
			t.Fatalf("tls=%v: %+v", tlsOn, cookies)
		}
	}
}

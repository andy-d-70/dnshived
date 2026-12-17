// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"dnshived/internal/probepin"
)

func TestCloseProbePlain(t *testing.T) {
	var got, auth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got, auth = string(body), r.Header.Get("Authorization")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	pin := probeTLSPin{Port: port, Fingerprint: probepin.Fingerprint(srv.Certificate().Raw)}
	if err := closeProbePlain(net.JoinHostPort(host, "9444"), pin, "tok"); err != nil {
		t.Fatal(err)
	}
	if got != `{"plain_http":false}` || auth != "Bearer tok" {
		t.Errorf("sent %q with %q", got, auth)
	}

	old := probeClosePlainWait
	probeClosePlainWait = 0
	defer func() { probeClosePlainWait = old }()
	got = ""
	pin.Fingerprint = "sha256:" + "00"
	if err := closeProbePlain(net.JoinHostPort(host, "9444"), pin, "tok"); err == nil || got != "" {
		t.Errorf("the token was sent to an unpinned certificate: %v %q", err, got)
	}
}

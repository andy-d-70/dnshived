// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"dnshived/internal/tlspin"
)

func TestServerRefusesOldTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = newServer("", nil).TLSConfig.Clone()
	srv.StartTLS()
	defer srv.Close()
	for version, accepted := range map[uint16]bool{tls.VersionTLS12: false, tls.VersionTLS13: true} {
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: version})
		if err == nil {
			conn.Close()
		}
		if (err == nil) != accepted {
			t.Errorf("version %x: accepted=%v, err %v", version, err == nil, err)
		}
	}
}

func TestPeerClientRequiresTLS13(t *testing.T) {
	if tlspin.Config().MinVersion != tls.VersionTLS13 {
		t.Error("connections between nodes must require TLS 1.3")
	}
}

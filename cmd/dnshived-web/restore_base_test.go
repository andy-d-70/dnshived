// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http/httptest"
	"testing"

	"dnshived/internal/webauth"
)

func TestHandleBackupRestore_StagesTheBackupAgainstWhatIsThere(t *testing.T) {
	freshRestoreLimiter(t)
	live := testClusterWithScopes()
	srv, pushed := fakeCandidateNode(t, live)
	defer srv.Close()
	old := testClusterWithScopes()
	var names []string
	for name := range old.Scopes {
		names = append(names, name)
	}
	delete(old.Scopes, names[0])
	blob, err := deletedScopesFile(old, names[1:], "Test-Passw0rd!x")
	if err != nil {
		t.Fatal(err)
	}
	r, err := buildMultipartBackupUpload(t, "backup-20260101-000000.enc", "Test-Passw0rd!x", blob)
	if err != nil {
		t.Fatal(err)
	}
	r = withAuthedUser(r, webauth.User{Name: "ops", Role: webauth.RoleAdmin})
	w := httptest.NewRecorder()
	handleBackupRestorePost(newConfigRef(&WebConfig{Nodes: []NodeConfig{nodeConfigFor(t, srv)}}))(w, r)
	if len(pushed.Scopes) != len(names)-1 {
		t.Fatalf("pushed %d scopes, HTTP %d: %.300s", len(pushed.Scopes), w.Code, w.Body.String())
	}
}

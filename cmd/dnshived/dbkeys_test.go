// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
	"dnshived/internal/dbkeys"
)

func TestCheckClusterKeyChange(t *testing.T) {
	old := pskChangeGuard
	defer func() { pskChangeGuard = old }()
	dir := t.TempDir()
	cluster := func(psk string) *config.Cluster {
		return &config.Cluster{ClusterID: "c1", Role: config.RoleCore1, DataDir: dir, PSK: psk}
	}
	pskChangeGuard = func() activation.Result {
		return activation.Result{Blocking: []activation.Blocker{{Name: "core-2", Reason: "older"}}}
	}
	if err := checkFeatureGates(cluster("a"), cluster("b")); err == nil {
		t.Fatal("a key change with an older core must be refused")
	}
	if err := checkClusterKeyChange(cluster("a"), cluster("a")); err != nil {
		t.Errorf("an unchanged key is not checked: %v", err)
	}
	if err := checkClusterKeyChange(cluster(""), cluster("b")); err != nil {
		t.Errorf("a first key is not a change: %v", err)
	}
	pskChangeGuard = func() activation.Result { return activation.Result{Active: true} }
	if err := checkFeatureGates(cluster("a"), cluster("b")); err != nil {
		t.Fatal(err)
	}
	got, err := dbkeys.Load(dbkeys.Path(dir))
	if err != nil {
		t.Fatalf("no key file before the change: %v", err)
	}
	if !bytes.Equal(got.Journal.Key, dbkeys.Derive("c1", "a").Journal.Key) {
		t.Error("the key file was not written from the old cluster key")
	}
	if err := os.WriteFile(dbkeys.Path(dir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClusterKeyChange(cluster("a"), cluster("b")); err == nil {
		t.Error("a key change with a damaged key file must be refused")
	}
}

func TestInstallDatabaseKeys(t *testing.T) {
	c := &config.Cluster{ClusterID: "c1", DataDir: t.TempDir()}
	if err := installDatabaseKeys(c, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dbkeys.Path(c.DataDir)); err == nil {
		t.Error("an older sender must not leave a file")
	}
	raw, err := json.Marshal(dbkeys.Derive("c1", "the-old-key"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := json.Marshal(bootstrapAdoptRequest{ClusterJSON: json.RawMessage(`{}`), DatabaseKeys: raw})
	if err != nil {
		t.Fatal(err)
	}
	var got bootstrapAdoptRequest
	if err := json.Unmarshal(req, &got); err != nil {
		t.Fatal(err)
	}
	if err := installDatabaseKeys(c, got.DatabaseKeys); err != nil {
		t.Fatal(err)
	}
	c.PSK = "the-new-key"
	keys, err := databaseKeys(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.Leases.Key, dbkeys.Derive("c1", "the-old-key").Leases.Key) {
		t.Error("the keys sent with the adoption do not win over the cluster key")
	}
	if err := installDatabaseKeys(&config.Cluster{ClusterID: "c2", DataDir: c.DataDir}, got.DatabaseKeys); err == nil {
		t.Error("keys of another cluster must be refused")
	}
}

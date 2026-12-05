// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dbkeys

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"dnshived/internal/auditlog"
	"dnshived/internal/dnsstore"
)

const (
	pskA = "golden-psk-0123456789abcdef0123456789abcdef"
	pskB = "another-psk-0123456789abcdef0123456789abcde"
)

// The values were printed by the code that derived them before this package existed.
func TestDeriveKeepsExistingStoreKeys(t *testing.T) {
	f := Derive("c1", pskA)
	for _, c := range []struct {
		name           string
		s              Store
		key, id, token string
	}{
		{"journal", f.Journal, "6f0f25460b44698892d5a879f026d1f50d033d77c3b313a6ed0f18345bc0c980", "1ada166cb4fa81d4229bec75f919062f", "987b02c3883fb092d4a6d402c21235e4088c4de5dae326a1ae9c5e1ec383d3cb"},
		{"leases", f.Leases, "ba128c95922d677c756f7597fea70fa9da8e4d9194254b449822ac1087be27fe", "03f27de6ffeb0bfa65c3342a70ef6950", "8b86450a0a505dac22c3844792439298aa476ed010be7483c8535d28f1deb551"},
		{"dns", f.DNS, "bd8771c04885d32d8f106cda3547c9121c7d93cb0f539305e08a70514015d34f", "e5b4f8e8fd60e9d7233b35a9c43f7355", "83cee6d47fb17e4d684408da847221cf4dbc0ccf10ddaf1b1eb12b0631bfea02"},
		{"audit", f.Audit, "3d763786441afcf78307f7175900c268ecc584f5156f15404b02d19abf4a769a", "", "d7c699b10d935730070f93939b3ecc8825852feff0c0e2c269ddf49c534e631c"},
	} {
		if got := hex.EncodeToString(c.s.Key); got != c.key {
			t.Errorf("%s key = %s", c.name, got)
		}
		if got := hex.EncodeToString(c.s.ID); got != c.id {
			t.Errorf("%s id = %s", c.name, got)
		}
		if c.s.Token != c.token {
			t.Errorf("%s token = %s", c.name, c.s.Token)
		}
	}
}

func ensure(t *testing.T, path, cluster, psk string) File {
	t.Helper()
	f, _, err := Ensure(path, cluster, psk)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestStoresOpenAfterClusterKeyChange(t *testing.T) {
	dir := t.TempDir()
	path := Path(dir)
	storeDir, auditDir := filepath.Join(dir, "store"), filepath.Join(dir, "audit")

	first := ensure(t, path, "c1", pskA)
	st, err := dnsstore.Open(storeDir, dnsstore.Options{Keys: first.Journal.Keys(), StoreID: first.Journal.StoreID(), Create: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(dnsstore.Batch{Origin: 1, Ops: []dnsstore.Op{{Kind: dnsstore.OpPut, Type: 1, ID: dnsstore.ID{1}, Body: []byte("kept")}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	au, err := auditlog.Open(auditDir, auditlog.Options{Key: first.Audit.Key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := au.Append([]auditlog.StoredEntry{{ID: auditlog.ID{1}, Body: []byte("entry")}}); err != nil {
		t.Fatal(err)
	}
	if err := au.Close(); err != nil {
		t.Fatal(err)
	}

	after := ensure(t, path, "c1", pskB)
	st, err = dnsstore.Open(storeDir, dnsstore.Options{Keys: after.Journal.Keys(), StoreID: after.Journal.StoreID()})
	if err != nil {
		t.Fatalf("the store does not open after the key change: %v", err)
	}
	defer func() { _ = st.Close() }()
	if body, _, ok := st.View().Get(1, dnsstore.ID{1}); !ok || string(body) != "kept" {
		t.Errorf("row = %q %v", body, ok)
	}
	au, err = auditlog.Open(auditDir, auditlog.Options{Key: after.Audit.Key})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = au.Close() }()
	if au.Len() != 1 || len(au.Notes()) != 0 {
		t.Errorf("audit entries = %d, notes = %v", au.Len(), au.Notes())
	}
}

func TestEnsureNeverReplacesADamagedFile(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "not json": "x", "incomplete": `{"format":1}`, "newer": `{"format":2}`} {
		t.Run(name, func(t *testing.T) {
			path := Path(t.TempDir())
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Ensure(path, "c1", pskA); !errors.Is(err, ErrFile) {
				t.Fatalf("err = %v", err)
			}
			if got, _ := os.ReadFile(path); string(got) != content {
				t.Errorf("the file was changed to %q", got)
			}
		})
	}
}

func TestEnsureFileIsOwnerOnly(t *testing.T) {
	path := Path(t.TempDir())
	ensure(t, path, "c1", pskA)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v %v", st.Mode(), err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrFile) {
		t.Errorf("a readable file was accepted: %v", err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(pskA)) {
		t.Error("the cluster key itself is in the file")
	}
}

func TestEnsureNeedsAKeyToCreate(t *testing.T) {
	path := Path(t.TempDir())
	if _, _, err := Ensure(path, "c1", ""); !errors.Is(err, ErrFile) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a file was created without a cluster key")
	}
}

func TestEnsureKeepsAnotherClustersFileAside(t *testing.T) {
	path := Path(t.TempDir())
	ensure(t, path, "c1", pskA)
	old, _ := os.ReadFile(path)
	f, aside, err := Ensure(path, "c2", pskB)
	if err != nil || f.ClusterID != "c2" || aside == "" {
		t.Fatalf("f = %q aside = %q err = %v", f.ClusterID, aside, err)
	}
	if got, _ := os.ReadFile(aside); !bytes.Equal(got, old) {
		t.Error("the old file was not kept")
	}
}

func TestInstall(t *testing.T) {
	src := Path(t.TempDir())
	ensure(t, src, "c1", pskA)
	raw, _ := os.ReadFile(src)

	path := Path(t.TempDir())
	if aside, err := Install(path, "c1", raw); err != nil || aside != "" {
		t.Fatalf("first install: %q %v", aside, err)
	}
	if aside, err := Install(path, "c1", raw); err != nil || aside != "" {
		t.Fatalf("same content again: %q %v", aside, err)
	}
	if f := ensure(t, path, "c1", pskB); !bytes.Equal(f.Journal.Key, Derive("c1", pskA).Journal.Key) {
		t.Error("the installed keys do not win over the cluster key")
	}
	if _, err := Install(path, "c2", raw); !errors.Is(err, ErrFile) {
		t.Errorf("keys of another cluster accepted: %v", err)
	}
	if _, err := Install(path, "c1", []byte("x")); !errors.Is(err, ErrFile) {
		t.Errorf("damaged keys accepted: %v", err)
	}

	other := Path(t.TempDir())
	ensure(t, other, "c1", pskB)
	own, _ := os.ReadFile(other)
	aside, err := Install(other, "c1", raw)
	if err != nil || aside == "" {
		t.Fatalf("replace: %q %v", aside, err)
	}
	if got, _ := os.ReadFile(aside); !bytes.Equal(got, own) {
		t.Error("the replaced file was not kept")
	}
	if got, _ := os.ReadFile(other); !bytes.Equal(got, raw) {
		t.Error("the received keys were not written")
	}
}

// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestAtomicWriteFileReplacesStaleReadOnlyTemp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq-x.conf")
	if err := os.WriteFile(path+".tmp", []byte("stale"), 0o400); err != nil {
		t.Fatal(err)
	}

	if err := atomicWriteFile(path, []byte("new"), 0o640); err != nil {
		t.Fatalf("write over stale temp: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("content = %q, %v; want %q", got, err, "new")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("temp file left behind: %v", err)
	}
}

func TestChownToServiceUserNonRootIsNoop(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := chownToServiceUser(f, 1000); err != nil {
		t.Errorf("non-root: %v", err)
	}
}

func TestAtomicWriteFile_ConcurrentWritersLeaveACompleteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keepalived.conf")
	a := []byte(strings.Repeat("a", 1<<16))
	b := []byte(strings.Repeat("b", 1<<16))
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		for _, data := range [][]byte{a, b} {
			wg.Add(1)
			go func(d []byte) {
				defer wg.Done()
				if err := atomicWriteFile(path, d, 0o600); err != nil {
					t.Errorf("write: %v", err)
				}
			}(data)
		}
	}
	wg.Wait()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("file missing after concurrent writes: %v", err)
	}
	if !bytes.Equal(got, a) && !bytes.Equal(got, b) {
		t.Errorf("file holds a mix of two writes (%d bytes)", len(got))
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v; want 0600", st.Mode().Perm(), err)
	}
	if left, _ := filepath.Glob(path + ".tmp*"); len(left) > 0 {
		t.Errorf("temp files left behind: %v", left)
	}
}

func TestCopyLabel(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "keepalived.conf"), filepath.Join(dir, "keepalived.conf.tmp-1")
	for _, p := range []string{src, dst} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const attr = "user.dnshived-test"
	if err := syscall.Setxattr(src, attr, []byte("system_u:object_r:etc_t:s0"), 0); err != nil {
		t.Skipf("no user xattrs on this filesystem: %v", err)
	}

	if err := copyLabel(src, dst, attr); err != nil {
		t.Fatalf("copyLabel: %v", err)
	}
	buf := make([]byte, 64)
	n, err := syscall.Getxattr(dst, attr, buf)
	if err != nil || string(buf[:n]) != "system_u:object_r:etc_t:s0" {
		t.Errorf("label on the replacement = %q, %v", buf[:n], err)
	}

	if err := copyLabel(filepath.Join(dir, "absent.conf"), dst, attr); err != nil {
		t.Errorf("first write (nothing to copy from) must not fail: %v", err)
	}
	if err := copyLabel(dst, src, "user.dnshived-unset"); err != nil {
		t.Errorf("a source without the label must not fail: %v", err)
	}
}

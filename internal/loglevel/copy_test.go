package loglevel

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The DNS relay is its own module and carries a copy of this package.
func TestRelayCopyIsIdentical(t *testing.T) {
	for _, f := range []string{"loglevel.go", "capture.go", "nonblock.go"} {
		want, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join("..", "..", "cmd", "dnshived-dnsrelay", "loglevel", f))
		if err != nil {
			t.Fatalf("the relay copy of %s is missing: %v", f, err)
		}
		if !bytes.Equal(want, got) {
			t.Errorf("%s differs from the relay copy; copy internal/loglevel/%s to cmd/dnshived-dnsrelay/loglevel/", f, f)
		}
	}
}

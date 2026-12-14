package repohygiene

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../.."

func write(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), mode); err != nil {
		t.Fatal(err)
	}
}

func runScript(t *testing.T, name, action string, env ...string) {
	t.Helper()
	cmd := exec.Command("sh", filepath.Join(repoRoot, "debian", name), action)
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, action, err, out)
	}
}

func TestPostrm(t *testing.T) {
	data := []string{
		"etc/dnshived/cluster.json",
		"var/lib/dnshived/state.json",
		"var/lib/dnshived/leasestore/seg",
		"var/lib/dnshived-relay/leases",
		"var/lib/dnshived-dnsrelay/stats.json",
		"var/lib/dnshived-probe/tls/key.pem",
		"var/log/dnshived/a.log",
		"etc/systemd/system/multi-user.target.wants/dnshived-web.service",
	}
	backup := "var/lib/dnshived/backups/backup-20260101-000000.enc"
	other := "etc/systemd/system/multi-user.target.wants/other.service"

	tests := []struct {
		name    string
		action  string
		backup  bool
		deleted bool
	}{
		{name: "remove keeps everything", action: "remove", backup: true},
		{name: "upgrade keeps everything", action: "upgrade", backup: true},
		{name: "purge keeps backups", action: "purge", backup: true, deleted: true},
		{name: "purge without backups", action: "purge", deleted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			files := append([]string{other}, data...)
			if tt.backup {
				files = append(files, backup)
			}
			for _, f := range files {
				write(t, filepath.Join(root, f), 0o600)
			}

			runScript(t, "dnshived.postrm", tt.action, "DPKG_ROOT="+root)

			exists := func(f string) bool {
				_, err := os.Lstat(filepath.Join(root, f))
				return err == nil
			}
			for _, f := range data {
				if exists(f) == tt.deleted {
					t.Errorf("%s: exists = %v, want %v", f, exists(f), !tt.deleted)
				}
			}
			if tt.backup && !exists(backup) {
				t.Errorf("backup was deleted")
			}
			if !tt.backup && exists("var/lib/dnshived") {
				t.Errorf("empty data directory left behind")
			}
			if !exists(other) {
				t.Errorf("another package's unit link was deleted")
			}
		})
	}
}

func TestPrermStopsEveryUnit(t *testing.T) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("needs a systemd host")
	}
	install, err := os.ReadFile(filepath.Join(repoRoot, "debian", "dnshived.install"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(install), "\n") {
		unit, ok := strings.CutPrefix(line, "packaging/systemd/")
		if !ok {
			continue
		}
		unit, _, _ = strings.Cut(unit, " ")
		if match, err := filepath.Match("dnshived*.service", unit); err != nil || !match {
			t.Errorf("unit %s is not covered by the stop pattern", unit)
		}
	}

	for _, tt := range []struct {
		action string
		stops  bool
	}{{"remove", true}, {"upgrade", false}} {
		t.Run(tt.action, func(t *testing.T) {
			bin := t.TempDir()
			calls := filepath.Join(bin, "calls")
			stub := "#!/bin/sh\necho \"$*\" >>\"" + calls + "\"\n"
			if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			runScript(t, "dnshived.prerm", tt.action, "DPKG_ROOT=", "PATH="+bin+":"+os.Getenv("PATH"))
			got, err := os.ReadFile(calls)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if stopped := strings.Contains(string(got), "stop dnshived*.service\n"); stopped != tt.stops {
				t.Errorf("stopped all units = %v, want %v; calls:\n%s", stopped, tt.stops, got)
			}
		})
	}
}

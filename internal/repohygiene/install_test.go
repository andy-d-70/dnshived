package repohygiene

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// releaseRepo makes a git repository with one tag per version; tags listed in without have no install.sh.
func releaseRepo(t *testing.T, versions []string, without ...string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.org",
			"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	for _, v := range without {
		git("commit", "-q", "--allow-empty", "-m", v)
		git("tag", v)
	}
	write(t, filepath.Join(dir, "install.sh"), 0o755)
	git("add", "install.sh")
	for _, v := range versions {
		git("commit", "-q", "--allow-empty", "-m", v)
		git("tag", v)
	}
	return dir
}

func TestInstallChooseRelease(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	repo := releaseRepo(t, []string{"v0.9.8.11.1", "v0.9.8.12", "v0.9.10", "v0.9.9-test"}, "v0.9.8.11")

	tests := []struct {
		name, have, want string
		out              string
		fails            bool
	}{
		{name: "first install takes the newest", out: "chosen=v0.9.10 stay=0"},
		{name: "asked for a release", want: "v0.9.8.12", out: "chosen=v0.9.8.12 stay=0"},
		{name: "update without a terminal stays", have: "0.9.8.11.1", out: "chosen= stay=1"},
		{name: "nothing newer", have: "0.9.10", out: "chosen= stay=0"},
		{name: "newer than every release", have: "0.9.11~dev-1", out: "chosen= stay=0"},
		{name: "no downgrade", have: "0.9.10", want: "v0.9.8.12", fails: true},
		{name: "release without the installer", want: "v0.9.8.11", fails: true},
		{name: "unknown release", want: "v1.0.0", fails: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `source "$1"; APP_DIR=$2 interactive=0 want_version=$3
choose_release "$4"; echo "chosen=$chosen stay=$stay"`, "bash", script, repo, tt.want, tt.have)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tt.fails {
				t.Fatalf("err = %v, want failure %v\n%s", err, tt.fails, out)
			}
			if !tt.fails && !strings.HasSuffix(strings.TrimSpace(string(out)), tt.out) {
				t.Errorf("output %q, want it to end with %q", out, tt.out)
			}
		})
	}
}

func TestInstallNeedsInstall(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// a tree of its own, so that the case names stay true whatever version the repository is on
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "debian"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "debian", "changelog"), []byte("dnshived (0.9.8.11.1) unstable; urgency=medium\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, have, stay string
		install          bool
	}{
		{"not installed", "", "0", true},
		{"older installed", "0.9.8.11", "0", true},
		{"same installed", "0.9.8.11.1", "0", false},
		{"newer installed", "0.9.8.12~dev-22", "0", false},
		{"asked to stay", "0.9.8.11", "1", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := exec.Command("bash", "-c", `source "$1"; APP_DIR=$2 stay=$3; needs_install "$4"`,
				"bash", script, root, tt.stay, tt.have).Run()
			if (err == nil) != tt.install {
				t.Errorf("needs install = %v, want %v (%v)", err == nil, tt.install, err)
			}
		})
	}
}

func TestInstallExpectedUnits(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const core, probe = "dnshived-helper dnshived", "dnshived-probe-helper dnshived-probe"
	for _, tt := range []struct{ name, config, units string }{
		{"new node", "", core + " " + probe},
		{"core", "cluster.json", core},
		{"core with a split configuration", "cluster.json.d/scopes.json", core},
		{"probe host", "probe.json", probe},
	} {
		t.Run(tt.name, func(t *testing.T) {
			etc := t.TempDir()
			if tt.config != "" {
				write(t, filepath.Join(etc, tt.config), 0o600)
			}
			out, err := exec.Command("bash", "-c", `source "$1"; ETC_DIR=$2; expected_units`, "bash", script, etc).Output()
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(out)); got != tt.units {
				t.Errorf("units = %q, want %q", got, tt.units)
			}
		})
	}
}

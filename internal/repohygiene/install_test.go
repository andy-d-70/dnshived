package repohygiene

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.org",
		"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// buildRepo is a clone of a git server with releases and branches: work/0.9.9 and work/0.9.11 are development builds,
// work/old is older than any release, work/bare has no installer, and main stands on a release.
func buildRepo(t *testing.T) string {
	t.Helper()
	up := releaseRepo(t, []string{"v0.9.8.11.1", "v0.9.8.12", "v0.9.10"}, "v0.9.8.11")
	branch := func(name, from, version string, installer bool) {
		gitRun(t, up, "checkout", "-q", "-b", name, from)
		if err := os.MkdirAll(filepath.Join(up, "debian"), 0o755); err != nil {
			t.Fatal(err)
		}
		log := "dnshived (" + version + ") unstable; urgency=medium\n"
		if err := os.WriteFile(filepath.Join(up, "debian", "changelog"), []byte(log), 0o644); err != nil {
			t.Fatal(err)
		}
		gitRun(t, up, "add", "debian/changelog")
		gitRun(t, up, "commit", "-q", "-m", name)
	}
	branch("work/0.9.9", "v0.9.10", "0.9.9~dev-3", true)
	branch("work/0.9.11", "v0.9.10", "0.9.11~dev-1", true)
	branch("work/old", "v0.9.8.12", "0.9.8.1", true)
	branch("work/bare", "v0.9.8.11", "0.9.12~dev-1", false)
	branch("dependabot/go_modules/x", "v0.9.10", "0.9.13~dev-1", true)
	gitRun(t, up, "checkout", "-q", "-B", "main", "v0.9.10")
	clone := filepath.Join(t.TempDir(), "clone")
	gitRun(t, up, "clone", "-q", up, clone)
	return clone
}

func TestInstallDevBuilds(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	repo := buildRepo(t)
	run := func(stdin, snippet string, args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{"-c", `source "$1"; APP_DIR=$2; shift 2; ` + snippet, "bash", script, repo}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	branches := func(out string) string {
		var names []string
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Split(l, "\t"); len(f) == 4 {
				names = append(names, f[0]+"="+f[1])
			}
		}
		return strings.Join(names, " ")
	}

	t.Run("only newer builds that carry the installer", func(t *testing.T) {
		out, err := run("", `dev_builds "$1"`, "0.9.8.12")
		if err != nil {
			t.Fatal(err, out)
		}
		if got := branches(out); !strings.Contains(got, "work/0.9.9=0.9.9~dev-3") || !strings.Contains(got, "work/0.9.11=0.9.11~dev-1") ||
			strings.Contains(got, "old") || strings.Contains(got, "bare") || strings.Contains(got, "dependabot") || strings.Contains(got, "main") {
			t.Errorf("builds = %q", got)
		}
	})
	t.Run("a newer installed version hides them", func(t *testing.T) {
		out, _ := run("", `dev_builds "$1"`, "0.9.11")
		if got := branches(out); got != "" {
			t.Errorf("builds = %q, want none", got)
		}
	})
	t.Run("limit", func(t *testing.T) {
		out, _ := run("", `dev_builds "$1" 1`, "0.9.8.12")
		if n := len(strings.Split(out, "\n")); n != 1 {
			t.Errorf("%d lines, want 1", n)
		}
	})
	t.Run("every version is listed", func(t *testing.T) {
		out, err := run("", `list_versions "$1"`, "0.9.8.12")
		if err != nil {
			t.Fatal(err, out)
		}
		for _, want := range []string{"installed: 0.9.8.12", "v0.9.8.11.1", "older", "v0.9.8.12 ", "installed", "v0.9.10", "newer",
			"work/0.9.9", "0.9.9~dev-3", "work/old", "work/bare", "no installer"} {
			if !strings.Contains(out, want) {
				t.Errorf("list lacks %q:\n%s", want, out)
			}
		}
	})
	t.Run("subreleases are releases", func(t *testing.T) {
		out, err := run("", `release_tags`)
		if err != nil || !strings.Contains(out, "v0.9.8.11.1") {
			t.Errorf("%v: %s", err, out)
		}
	})
	choose := func(stdin, have, branch string, interactive int) (string, error) {
		return run(stdin, `interactive=$1 want_version= want_branch=$2; choose_release "$3"; echo "chosen=$chosen stay=$stay"`, fmt.Sprint(interactive), branch, have)
	}
	t.Run("the menu offers only the newest build", func(t *testing.T) {
		menu, _ := choose("0\n", "0.9.8.11.1", "", 1)
		if !strings.Contains(menu, "work/0.9.11") || strings.Contains(menu, "work/0.9.9") || strings.Contains(menu, "dependabot") {
			t.Errorf("%s", menu)
		}
	})
	t.Run("asked for a branch", func(t *testing.T) {
		if out, err := choose("", "0.9.8.12", "work/0.9.9", 0); err != nil || !strings.HasSuffix(out, "chosen=origin/work/0.9.9 stay=0") {
			t.Errorf("%v: %s", err, out)
		}
	})
	for _, bad := range []string{"work/old", "work/bare", "work/none", "main"} {
		t.Run("refused "+bad, func(t *testing.T) {
			if out, err := choose("", "0.9.8.12", bad, 0); err == nil {
				t.Errorf("accepted: %s", out)
			}
		})
	}
	t.Run("menu lists releases then builds and takes the release by default", func(t *testing.T) {
		out, err := choose("\n", "0.9.8.11.1", "", 1)
		if err != nil || !strings.HasSuffix(out, "chosen=v0.9.10 stay=0") || !strings.Contains(out, "newest development build (not released") {
			t.Errorf("%v: %s", err, out)
		}
	})
	t.Run("menu also offers older versions, a downgrade needs the typed word", func(t *testing.T) {
		menu, err := choose("0\n", "0.9.11", "", 1)
		if err != nil || !strings.Contains(menu, "there is no newer release") || !strings.Contains(menu, "older releases") ||
			!regexp.MustCompile(`(?m)^\s+\d+\) v0\.9\.10$`).MatchString(menu) {
			t.Fatalf("%v: %s", err, menu)
		}
		m := regexp.MustCompile(`(?m)^\s+(\d+)\) v0\.9\.10$`).FindStringSubmatch(menu)
		if out, _ := choose(m[1]+"\nnope\n", "0.9.11", "", 1); !strings.HasSuffix(out, "chosen= stay=1") {
			t.Errorf("not confirmed: %s", out)
		}
		out, _ := run(m[1]+"\ndowngrade\n", `interactive=1 want_version= want_branch=; choose_release "$1"; echo "chosen=$chosen stay=$stay downgrade=$downgrade"`, "0.9.11")
		if !strings.HasSuffix(out, "chosen=v0.9.10 stay=0 downgrade=1") {
			t.Errorf("confirmed: %s", out)
		}
	})
	t.Run("a newer choice needs no confirmation", func(t *testing.T) {
		out, _ := run("1\n", `interactive=1 want_version= want_branch=; choose_release "$1"; echo "chosen=$chosen downgrade=$downgrade"`, "0.9.8.11.1")
		if !strings.HasSuffix(out, "chosen=v0.9.10 downgrade=0") {
			t.Errorf("%s", out)
		}
	})
	t.Run("menu picks a build by number", func(t *testing.T) {
		menu, _ := choose("0\n", "0.9.8.11.1", "", 1)
		m := regexp.MustCompile(`(?m)^\s+(\d+)\) work/0\.9\.11 `).FindStringSubmatch(menu)
		if m == nil {
			t.Fatalf("no entry for work/0.9.11 in the menu:\n%s", menu)
		}
		out, err := choose(m[1]+"\n", "0.9.8.11.1", "", 1)
		if err != nil || !strings.HasSuffix(out, "chosen=origin/work/0.9.11 stay=0") {
			t.Errorf("%v: %s", err, out)
		}
	})
	t.Run("only builds: staying is the default", func(t *testing.T) {
		out, err := choose("\n", "0.9.10", "", 1)
		if err != nil || !strings.HasSuffix(out, "chosen= stay=1") || !strings.Contains(out, "1) work/0.9.11") {
			t.Errorf("%v: %s", err, out)
		}
	})
	t.Run("without a terminal it stays and says how", func(t *testing.T) {
		out, err := choose("", "0.9.10", "", 0)
		if err != nil || !strings.HasSuffix(out, "chosen= stay=1") || !strings.Contains(out, "--branch") {
			t.Errorf("%v: %s", err, out)
		}
	})
	t.Run("a first install takes the newest release, never a build", func(t *testing.T) {
		if out, err := choose("", "", "", 1); err != nil || !strings.HasSuffix(out, "chosen=v0.9.10 stay=0") {
			t.Errorf("%v: %s", err, out)
		}
	})
	t.Run("version and branch exclude each other", func(t *testing.T) {
		if out, err := run("", `parse_args --version v0.9.10 --branch work/0.9.9`); err == nil {
			t.Errorf("accepted: %s", out)
		}
	})
}

func TestInstallSwitchToABranch(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	clone := buildRepo(t)
	origin := strings.TrimSpace(gitOut(t, clone, "remote", "get-url", "origin"))
	// pushed after the clone was made
	gitRun(t, origin, "checkout", "-q", "-b", "work/0.9.12", "v0.9.10")
	if err := os.MkdirAll(filepath.Join(origin, "debian"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(origin, "debian", "changelog"), []byte("dnshived (0.9.12~dev-1) unstable; urgency=medium\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, origin, "add", "debian/changelog")
	gitRun(t, origin, "commit", "-q", "-m", "new")
	want := strings.TrimSpace(gitOut(t, origin, "rev-parse", "HEAD"))

	out, err := exec.Command("bash", "-c", `source "$1"; APP_DIR=$2 interactive=0 want_version= want_branch=work/0.9.12 args=(--branch work/0.9.12); switch_release 0.9.8.12`, "bash", script, clone).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := strings.TrimSpace(gitOut(t, clone, "rev-parse", "HEAD")); got != want {
		t.Errorf("HEAD = %s, want %s\n%s", got, want, out)
	}
	if !strings.Contains(string(out), "switched to origin/work/0.9.12") {
		t.Errorf("output: %s", out)
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return string(out)
}

func TestInstallRefreshesItself(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(clone string, pre string) string {
		out, err := exec.Command("bash", "-c", `source "$1"; APP_DIR=$2; args=(--non-interactive); exec() { echo "EXEC $*"; }; `+pre+` refresh_installer`, "bash", script, clone).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	push := func(origin string) string {
		if err := os.WriteFile(filepath.Join(origin, "new.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		gitRun(t, origin, "add", "new.txt")
		gitRun(t, origin, "commit", "-q", "-m", "more")
		return strings.TrimSpace(gitOut(t, origin, "rev-parse", "HEAD"))
	}
	t.Run("a clone that is behind moves forward and restarts", func(t *testing.T) {
		clone := buildRepo(t)
		want := push(strings.TrimSpace(gitOut(t, clone, "remote", "get-url", "origin")))
		out := run(clone, "")
		if got := strings.TrimSpace(gitOut(t, clone, "rev-parse", "HEAD")); got != want || !strings.Contains(out, "EXEC bash "+clone+"/install.sh --non-interactive") {
			t.Errorf("HEAD %s want %s\n%s", got, want, out)
		}
	})
	t.Run("up to date does nothing", func(t *testing.T) {
		if out := run(buildRepo(t), ""); strings.Contains(out, "EXEC") {
			t.Errorf("%s", out)
		}
	})
	t.Run("changed files are left alone", func(t *testing.T) {
		clone := buildRepo(t)
		before := strings.TrimSpace(gitOut(t, clone, "rev-parse", "HEAD"))
		push(strings.TrimSpace(gitOut(t, clone, "remote", "get-url", "origin")))
		if err := os.WriteFile(filepath.Join(clone, "install.sh"), []byte("#!/bin/bash\n# changed\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		out := run(clone, "")
		if got := strings.TrimSpace(gitOut(t, clone, "rev-parse", "HEAD")); got != before || strings.Contains(out, "EXEC") || !strings.Contains(out, "changed by hand") {
			t.Errorf("%s\n%s", got, out)
		}
	})
	t.Run("a clone on a release tag is left alone", func(t *testing.T) {
		clone := buildRepo(t)
		push(strings.TrimSpace(gitOut(t, clone, "remote", "get-url", "origin")))
		gitRun(t, clone, "checkout", "-q", "--detach", "v0.9.8.12")
		if out := run(clone, ""); strings.Contains(out, "EXEC") {
			t.Errorf("%s", out)
		}
	})
	t.Run("local commits are left alone", func(t *testing.T) {
		clone := buildRepo(t)
		push(strings.TrimSpace(gitOut(t, clone, "remote", "get-url", "origin")))
		gitRun(t, clone, "commit", "-q", "--allow-empty", "-m", "local")
		if out := run(clone, ""); strings.Contains(out, "EXEC") {
			t.Errorf("%s", out)
		}
	})
}

func TestInstallDowngradeRunsACopyOfThisInstaller(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	clone := buildRepo(t)
	self := filepath.Join(t.TempDir(), "self.sh")
	cmd := exec.Command("bash", "-c", `source "$1"; APP_DIR=$2 SELF_COPY=$3 interactive=1 want_version= want_branch= args=(--non-interactive)
exec() { echo "EXEC DOWN=${DNSHIVED_DOWNGRADE-} SELF=${DNSHIVED_SELF-} $*"; }
switch_release 0.9.10`, "bash", script, clone, self)
	cmd.Stdin = strings.NewReader("2\ndowngrade\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "EXEC DOWN=1 SELF=1 bash "+self) {
		t.Errorf("%s", out)
	}
	if st, err := os.Stat(self); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("no private copy of the installer: %v", err)
	}
	if got := strings.TrimSpace(gitOut(t, clone, "describe", "--tags", "--exact-match", "HEAD")); got != "v0.9.8.12" {
		t.Errorf("HEAD at %s", got)
	}
}

func TestInstallOptionalSetupWritersAndChecks(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(snippet string) (string, error) {
		cmd := exec.Command("bash", "-c", `source "$1"; DNS_STORE_FILE=$2/etc/dns-store.enable SYSLOG_DROPIN=$2/rsyslog.d/50.conf SNMP_CONF=$2/snmp/snmpd.conf; `+snippet,
			"bash", script, dir)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(`enable_dns_store; write_syslog_forward logs.example.org 6514 tcp; write_syslog_forward 192.0.2.9 514 udp`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "etc", "dns-store.enable")); err != nil {
		t.Fatal("the switch file was not created")
	}
	conf, _ := os.ReadFile(filepath.Join(dir, "rsyslog.d", "50.conf"))
	if !strings.Contains(string(conf), "startswith 'dnshived' then @192.0.2.9:514") || strings.Contains(string(conf), "@@") {
		t.Fatalf("syslog drop-in:\n%s", conf)
	}
	os.MkdirAll(filepath.Join(dir, "snmp"), 0o755)
	os.WriteFile(filepath.Join(dir, "snmp", "snmpd.conf"), []byte("agentaddress udp:161\n"), 0o644)
	if out, err := run(`write_snmp_v2c Abcdefgh1 192.0.2.0/24; write_snmp_v3 mon-user Authpass1 Privpass1 192.0.2.0/24`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	snmp, _ := os.ReadFile(filepath.Join(dir, "snmp", "snmpd.conf"))
	text := string(snmp)
	if strings.Count(text, "BEGIN dnshived") != 1 || !strings.Contains(text, "agentaddress udp:161") || strings.Contains(text, "rocommunity") || !strings.Contains(text, "rouser mon-user priv") {
		t.Fatalf("a second write replaces the managed block and keeps the rest:\n%s", text)
	}
	if st, _ := os.Stat(filepath.Join(dir, "snmp", "snmpd.conf")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "snmp", "snmpd.conf.dnshived-orig")); err != nil {
		t.Fatal("the original file must be kept once")
	}
	for _, bad := range []string{`write_snmp_v2c "a b" 192.0.2.0/24`, `write_snmp_v2c short 192.0.2.0/24`, `write_snmp_v3 mon-user "pass word1" Privpass1 192.0.2.0/24`, `write_snmp_v2c Abcdefgh1 "any;"`, `write_syslog_forward "bad host" 514 udp`, `write_syslog_forward host 70000 udp`} {
		if _, err := run(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestInstallRestartsAfterSwitchingTheDNSStoreOn(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, store, restart, systemctl string
		wantOK, wantRestart             bool
		want                            string
	}{
		{"switched on, restart accepted", "0", "0", "return 0", true, true, "dnshived restarted."},
		{"switched on, restart declined", "0", "1", "return 0", true, false, "Not restarted."},
		{"store declined", "1", "0", "return 0", true, false, ""},
		{"restart fails", "0", "0", "return 1", false, true, "NOT RUNNING: dnshived"},
		{"daemon does not stay up", "0", "0", `[[ $1 == restart ]]`, false, true, "NOT RUNNING: dnshived"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			snippet := `source "$1"; DNS_STORE_FILE=$2/dns-store.enable; DNS_STORE_DECLINED=$2/no-dns-store; RESTART_SETTLE=0; interactive=1
is_core() { return 0; }
ask_syslog() { echo SYSLOG; }
ask_snmp() { echo SNMP; }
no_yes() { return ` + tt.store + `; }
yes_no() { return ` + tt.restart + `; }
systemctl() { echo "CALLED $*"; ` + tt.systemctl + `; }
optional_setup`
			b, err := exec.Command("bash", "-c", snippet, "bash", script, dir).CombinedOutput()
			out := string(b)
			if (err == nil) != tt.wantOK {
				t.Fatalf("err %v\n%s", err, out)
			}
			if got := strings.Contains(out, "CALLED restart dnshived"); got != tt.wantRestart {
				t.Fatalf("restart called: %v\n%s", got, out)
			}
			if !strings.Contains(out, tt.want) {
				t.Fatalf("want %q in:\n%s", tt.want, out)
			}
			if i := strings.Index(out, "CALLED restart"); i >= 0 && i < strings.Index(out, "SNMP\n") {
				t.Fatalf("the restart must come after the other questions:\n%s", out)
			}
		})
	}
}

func TestInstallRemembersADeclinedSyslogAndSNMP(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"syslog", "snmp"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			run := func(stdin, call string) string {
				cmd := exec.Command("bash", "-c", `source "$1"; SYSLOG_DROPIN=$2/rsyslog.d/50.conf SNMP_CONF=$2/snmp/snmpd.conf SYSLOG_DECLINED=$2/no-syslog SNMP_DECLINED=$2/no-snmp; interactive=1
no_yes() { echo "ASKED"; return 1; }
yes_no() { return 0; }
command() { return 0; }
systemctl() { :; }
ask_secret() { printf -v "$2" Abcdefgh1; }
`+call, "bash", script, dir)
				cmd.Stdin = strings.NewReader(stdin)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				return string(out)
			}
			ask, marker := "ask_"+kind, filepath.Join(dir, "no-"+kind)
			if out := run("", ask); !strings.Contains(out, "ASKED") || !strings.Contains(out, "--"+kind) {
				t.Fatalf("first run:\n%s", out)
			}
			if out := run("", ask); strings.Contains(out, "ASKED") {
				t.Fatalf("asked again after a no:\n%s", out)
			}
			answers, file := "192.0.2.9\n\n\n", filepath.Join(dir, "rsyslog.d", "50.conf")
			if kind == "snmp" {
				answers, file = "2c\n192.0.2.0/24\n", filepath.Join(dir, "snmp", "snmpd.conf")
			}
			if out := run(answers, ask+" force"); strings.Contains(out, "ASKED") {
				t.Fatalf("the option asks whether to set it up:\n%s", out)
			}
			if _, err := os.Stat(file); err != nil {
				t.Fatalf("not set up: %v", err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("the remembered no was kept: %v", err)
			}
		})
	}
}

func TestInstallRemembersADeclinedDNSStore(t *testing.T) {
	script, err := filepath.Abs(filepath.Join(repoRoot, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(call string) string {
		out, err := exec.Command("bash", "-c", `source "$1"; DNS_STORE_FILE=$2/dns-store.enable DNS_STORE_DECLINED=$2/no-dns-store; interactive=1; dns_store_switched=0
is_core() { return 0; }
no_yes() { echo "ASKED"; return 1; }
`+call, "bash", script, dir).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	if out := run("ask_dns_store"); !strings.Contains(out, "ASKED") || !strings.Contains(out, "--dns-store") {
		t.Fatalf("first run:\n%s", out)
	}
	if out := run("ask_dns_store"); strings.Contains(out, "ASKED") {
		t.Fatalf("asked again after a no:\n%s", out)
	}
	if out := run(`ask_dns_store force; echo "switched=$dns_store_switched"`); strings.Contains(out, "ASKED") || !strings.Contains(out, "switched=1") {
		t.Fatalf("--dns-store:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "no-dns-store")); !os.IsNotExist(err) {
		t.Fatalf("the remembered no was kept: %v", err)
	}
}

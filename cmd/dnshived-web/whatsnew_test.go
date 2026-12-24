package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"dnshived"
)

const testChangelog = "# Changelog\n\n## 0.9.8.14 — in development\n\n**Added**\n- A `thing` with <b>markup</b> and **bold**\n  continued line\n\n## 0.9.8.13 — released\n\n- Old\n"

func TestRenderMarkdownEscapes(t *testing.T) {
	out := string(renderMarkdown("**Added**\n- a <script>x</script> `c` **b**\n  more\n\ntext [l](http://x)"))
	for _, bad := range []string{"<script>", "href="} {
		if strings.Contains(out, bad) {
			t.Fatalf("%s in %s", bad, out)
		}
	}
	for _, want := range []string{"<h4>Added</h4>", "<li>", "<code>c</code>", "<b>b</b>", "more</li>"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}

func TestChangelogTop(t *testing.T) {
	v, notes := changelogTop(testChangelog)
	if v != "0.9.8.14" || !strings.Contains(notes, "continued line") || strings.Contains(notes, "Old") {
		t.Fatalf("%q %q", v, notes)
	}
	if v, _ := changelogTop("no heading"); v != "" {
		t.Fatal(v)
	}
}

func TestParseLists(t *testing.T) {
	rels, err := parseReleaseList([]byte(`[{"tag_name":"v0.9.8.12","html_url":"https://github.com/` + updateRepo + `/releases/tag/v0.9.8.12","published_at":"2026-12-14T01:00:00Z"},
{"tag_name":"v0.9.9~beta1","prerelease":true,"html_url":"https://evil.example/x"},{"tag_name":"v9","draft":true},{"tag_name":"junk"}]`))
	if err != nil || len(rels) != 2 || rels[0].URL == "" || rels[0].Published != "2026-12-14" || !rels[1].Pre || rels[1].URL != "" {
		t.Fatalf("%v %+v", err, rels)
	}
	br, _ := parseBranchList([]byte(`[{"name":"main"},{"name":"work/0.9.8.13"},{"name":"../x"},{"name":"a b"}]`))
	if len(br) != 2 {
		t.Fatalf("%v", br)
	}
}

func TestWhatsNewListsOnlyNewerAndUnreleased(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			_, _ = w.Write([]byte(`[{"tag_name":"v0.9.8.14"},{"tag_name":"v0.9.8.12"}]`))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			_, _ = w.Write([]byte(`[{"name":"work/a"},{"name":"work/b"},{"name":"main"}]`))
		case strings.HasSuffix(r.URL.Path, "/CHANGELOG.md"):
			switch {
			case strings.Contains(r.URL.Path, "work/a/"):
				_, _ = w.Write([]byte("## 0.9.8.15 — in development\n- next\n"))
			case strings.Contains(r.URL.Path, "work/b/"):
				_, _ = w.Write([]byte("## 0.9.8.14 — in development\n- released already\n"))
			default:
				_, _ = w.Write([]byte("## 0.9.8.12 — released\n"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u := newUpdateChecker()
	u.client = srv.Client()
	u.listURL, u.branchesURL, u.rawBase = srv.URL+"/releases", srv.URL+"/branches", srv.URL+"/"
	rels, builds, err := u.fetchExtras(context.Background())
	if err != nil || len(rels) != 2 || len(builds) != 3 {
		t.Fatalf("%v %+v %+v", err, rels, builds)
	}
	u.ok, u.latest, u.releases, u.builds = true, "0.9.8.14", rels, builds
	d := u.whatsNew(true, "0.9.8.13", testChangelog)
	if len(d.Releases) != 1 || d.Releases[0].Version != "0.9.8.14" || len(d.Builds) != 1 || d.Builds[0].Version != "0.9.8.15" || len(d.Shipped) != 2 || !d.Shipped[0].Open {
		t.Fatalf("%+v", d)
	}
	w := httptest.NewRecorder()
	renderTemplate(w, whatsNewTmpl, d, "t")
	if b := w.Body.String(); !strings.Contains(b, "install.sh --branch work/a") || strings.Contains(b, "<b>markup</b>") || !strings.Contains(b, "</section>") {
		t.Fatalf("page: %s", b)
	}
	off := u.whatsNew(false, "0.9.8.13", testChangelog)
	if len(off.Releases)+len(off.Builds) != 0 || len(off.Shipped) != 2 {
		t.Fatalf("%+v", off)
	}
}

func TestNotesForRunningVersion(t *testing.T) {
	md := "## 0.9.8.14 — in development\n\n### Head\n\\+ new `x`\\\n\\- fixed\\\n~ changed\n\n## 0.9.8.13\n\n- Old\n"
	n := notesFor(md, "0.9.8.14-3+abc")
	want := []versionLine{{Head: true, Text: "Head"}, {Mark: "+", Text: "new x"}, {Mark: "-", Text: "fixed"}, {Mark: "~", Text: "changed"}}
	if !n.Unreleased || !slices.Equal(n.Lines, want) {
		t.Fatalf("%+v", n)
	}
	if r := notesFor(md, "0.9.8.13+abc"); r.Unreleased || len(r.Lines) != 1 || r.Lines[0].Text != "Old" {
		t.Fatalf("%+v", r)
	}
	if r := notesFor(md, "1.0"); len(r.Lines) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestBuiltInChangelogHasNotes(t *testing.T) {
	v, _ := changelogTop(dnshived.Changelog)
	if n := notesFor(dnshived.Changelog, v+"-1+abc"); v == "" || len(n.Lines) == 0 {
		t.Fatalf("version %q, %d lines", v, len(n.Lines))
	}
}

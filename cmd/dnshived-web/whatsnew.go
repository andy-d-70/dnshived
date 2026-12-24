package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"dnshived"
	"dnshived/internal/activation"
)

const (
	updateListURL     = "https://api.github.com/repos/" + updateRepo + "/releases?per_page=15"
	updateBranchesURL = "https://api.github.com/repos/" + updateRepo + "/branches?per_page=30"
	updateRawBase     = "https://raw.githubusercontent.com/" + updateRepo + "/"
	updateMaxBuilds   = 8
	changelogMax      = 2 << 20
)

var (
	branchNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,79}$`)
	changelogVer = regexp.MustCompile(`^##\s+v?(\d+(?:\.\d+)+\S*)`)
)

// relInfo is one published release.
type relInfo struct {
	Version   string
	URL       string
	Published string
	Pre       bool
}

// buildInfo is a development build: a branch whose CHANGELOG.md names a version.
type buildInfo struct {
	Branch  string
	Version string
	Notes   string
}

func parseReleaseList(body []byte) ([]relInfo, error) {
	var raw []struct {
		Tag       string `json:"tag_name"`
		HTMLURL   string `json:"html_url"`
		Published string `json:"published_at"`
		Draft     bool   `json:"draft"`
		Pre       bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode releases: %w", err)
	}
	var out []relInfo
	for _, r := range raw {
		v := strings.TrimPrefix(strings.TrimSpace(r.Tag), "v")
		if r.Draft || len(v) == 0 || len(v) > 64 {
			continue
		}
		if _, ok := activation.Compare(v, v); !ok {
			continue
		}
		ri := relInfo{Version: v, Pre: r.Pre}
		if strings.HasPrefix(r.HTMLURL, updateURLPrefix) && len(r.HTMLURL) <= 256 {
			ri.URL = r.HTMLURL
		}
		if len(r.Published) >= 10 {
			ri.Published = r.Published[:10]
		}
		out = append(out, ri)
	}
	return out, nil
}

func parseBranchList(body []byte) ([]string, error) {
	var raw []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode branches: %w", err)
	}
	var out []string
	for _, b := range raw {
		if branchNameRe.MatchString(b.Name) && !strings.Contains(b.Name, "..") {
			out = append(out, b.Name)
		}
	}
	return out, nil
}

// changelogTop returns the version named by the first "## " heading and that section's text.
func changelogTop(md string) (version, section string) {
	sections := splitChangelog(md)
	if len(sections) == 0 {
		return "", ""
	}
	m := changelogVer.FindStringSubmatch(sections[0].Title)
	if m == nil {
		return "", ""
	}
	return m[1], sections[0].Body
}

type changelogSection struct {
	Title, Body string
}

func splitChangelog(md string) []changelogSection {
	var out []changelogSection
	var cur *changelogSection
	for _, line := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "## ") {
			out = append(out, changelogSection{Title: line})
			cur = &out[len(out)-1]
			continue
		}
		if cur != nil {
			cur.Body += line + "\n"
		}
	}
	return out
}

var (
	mdBold = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdCode = regexp.MustCompile("`([^`]+)`")
)

type clKind int

const (
	clPara clKind = iota
	clHead
	clItem
)

type clBlock struct {
	Kind clKind
	Mark string
	Text string
}

// parseChangelog splits one changelog section into headings, list items and paragraphs. Items are "- x" or
// "+ x", "- x", "~ x" lines whose sign may be escaped and which may end in a hard line break backslash.
func parseChangelog(src string) []clBlock {
	var out []clBlock
	open := false
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), `\`))
		var b clBlock
		switch {
		case t == "":
			open = false
			continue
		case strings.HasPrefix(t, "### "):
			b = clBlock{Kind: clHead, Text: t[4:]}
		case len(t) > 4 && strings.HasPrefix(t, "**") && strings.HasSuffix(t, "**") && !strings.Contains(t[2:len(t)-2], "**"):
			b = clBlock{Kind: clHead, Text: t[2 : len(t)-2]}
		case strings.HasPrefix(t, `\+ `), strings.HasPrefix(t, `\- `):
			b = clBlock{Kind: clItem, Mark: t[1:2], Text: t[3:]}
		case strings.HasPrefix(t, "+ "), strings.HasPrefix(t, "~ "):
			b = clBlock{Kind: clItem, Mark: t[:1], Text: t[2:]}
		case strings.HasPrefix(t, "- "):
			b = clBlock{Kind: clItem, Text: t[2:]}
		case open && (strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t")):
			out[len(out)-1].Text += " " + t
			continue
		default:
			b = clBlock{Kind: clPara, Text: t}
		}
		open = b.Kind == clItem
		out = append(out, b)
	}
	return out
}

// renderMarkdown turns the small subset the changelog uses into HTML. Everything is escaped first, so the input
// cannot bring markup of its own, and no link is ever made from it.
func renderMarkdown(src string) template.HTML {
	var b strings.Builder
	inList := false
	closeList := func() {
		if inList {
			b.WriteString("</ul>")
			inList = false
		}
	}
	inline := func(s string) string {
		s = html.EscapeString(s)
		s = mdCode.ReplaceAllString(s, "<code>$1</code>")
		return mdBold.ReplaceAllString(s, "<b>$1</b>")
	}
	for _, c := range parseChangelog(src) {
		switch c.Kind {
		case clItem:
			if !inList {
				b.WriteString("<ul>")
				inList = true
			}
			mark := ""
			if c.Mark != "" {
				mark = c.Mark + " "
			}
			b.WriteString("<li>" + mark + inline(c.Text) + "</li>")
		case clHead:
			closeList()
			b.WriteString("<h4>" + html.EscapeString(c.Text) + "</h4>")
		default:
			closeList()
			b.WriteString("<p>" + inline(c.Text) + "</p>")
		}
	}
	closeList()
	return template.HTML(b.String())
}

type versionLine struct {
	Head bool   `json:"head,omitempty"`
	Mark string `json:"mark,omitempty"`
	Text string `json:"text"`
}

type versionNotes struct {
	Version    string        `json:"version"`
	Unreleased bool          `json:"unreleased"`
	Lines      []versionLine `json:"lines"`
}

// notesFor picks the changelog section of the running build. A build whose version carries a "-N" or "-dev"
// part is not a release.
func notesFor(md, running string) versionNotes {
	build, _, _ := strings.Cut(running, "+")
	base, _, dev := strings.Cut(build, "-")
	n := versionNotes{Version: running, Unreleased: dev, Lines: []versionLine{}}
	for _, s := range splitChangelog(md) {
		if m := changelogVer.FindStringSubmatch(s.Title); m == nil || m[1] != base {
			continue
		}
		for _, c := range parseChangelog(s.Body) {
			text := mdCode.ReplaceAllString(mdBold.ReplaceAllString(c.Text, "$1"), "$1")
			n.Lines = append(n.Lines, versionLine{Head: c.Kind == clHead, Mark: c.Mark, Text: text})
		}
		break
	}
	return n
}

func (u *updateChecker) get(ctx context.Context, rawURL, accept string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "dnshived-web-update-check")
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update check: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// fetchExtras reads the release list and the development builds. A failure leaves the previous lists in place.
func (u *updateChecker) fetchExtras(ctx context.Context) ([]relInfo, []buildInfo, error) {
	body, err := u.get(ctx, u.listURL, "application/vnd.github+json", updateBodyMax)
	if err != nil {
		return nil, nil, err
	}
	rels, err := parseReleaseList(body)
	if err != nil {
		return nil, nil, err
	}
	body, err = u.get(ctx, u.branchesURL, "application/vnd.github+json", updateBodyMax)
	if err != nil {
		return rels, nil, err
	}
	branches, err := parseBranchList(body)
	if err != nil {
		return rels, nil, err
	}
	var builds []buildInfo
	for i, br := range branches {
		if i >= 12 {
			break
		}
		md, err := u.get(ctx, u.rawBase+br+"/CHANGELOG.md", "text/plain", changelogMax)
		if err != nil {
			continue
		}
		if v, notes := changelogTop(string(md)); v != "" {
			builds = append(builds, buildInfo{Branch: br, Version: v, Notes: notes})
		}
	}
	sort.SliceStable(builds, func(i, j int) bool {
		c, _ := activation.Compare(builds[i].Version, builds[j].Version)
		return c > 0
	})
	if len(builds) > updateMaxBuilds {
		builds = builds[:updateMaxBuilds]
	}
	return rels, builds, nil
}

type whatsNewSection struct {
	Title string
	Body  template.HTML
	Open  bool
}

type whatsNewBuild struct {
	Branch, Version string
	Body            template.HTML
}

type whatsNewData struct {
	Version  string
	Enabled  bool
	State    string
	Checked  string
	Releases []relInfo
	Builds   []whatsNewBuild
	Shipped  []whatsNewSection
}

// whatsNew assembles the page: newer releases and builds when the check is on, the shipped changelog always.
func (u *updateChecker) whatsNew(enabled bool, current, shippedMD string) whatsNewData {
	d := whatsNewData{Version: current, Enabled: enabled}
	st := u.status(enabled, current)
	d.State, d.Checked = st.State, st.Checked
	if enabled {
		u.mu.Lock()
		rels, builds := append([]relInfo(nil), u.releases...), append([]buildInfo(nil), u.builds...)
		u.mu.Unlock()
		released := map[string]bool{}
		for _, r := range rels {
			released[r.Version] = true
			if c, ok := activation.Compare(r.Version, current); ok && c > 0 {
				d.Releases = append(d.Releases, r)
			}
		}
		for _, b := range builds {
			if c, ok := activation.Compare(b.Version, current); ok && c > 0 && !released[b.Version] {
				d.Builds = append(d.Builds, whatsNewBuild{Branch: b.Branch, Version: b.Version, Body: renderMarkdown(b.Notes)})
			}
		}
	}
	for i, s := range splitChangelog(shippedMD) {
		if i >= 40 {
			break
		}
		d.Shipped = append(d.Shipped, whatsNewSection{Title: strings.TrimSpace(strings.TrimPrefix(s.Title, "## ")), Body: renderMarkdown(s.Body), Open: i == 0})
	}
	return d
}

var whatsNewTmpl = template.Must(newTemplate("whatsnew").Parse(`<!doctype html>
<title>dnshived-web — What's new</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>What's new</h1><span class="dim">this node runs {{.Version}}</span></div>
<section class="card pend-card">
{{if not .Enabled}}<p class="warn" title="The update check is off, so nothing is asked from GitHub. Turn it on from the footer to list newer releases and development builds.">Update check is off: only the changes shipped with this version are listed. Click the update field in the footer to turn the check on.</p>
{{else if eq .State "fail"}}<p class="warn" title="GitHub did not answer; the check tries again within an hour.">The last update check got no answer.</p>
{{else if eq .State "pending"}}<p class="dim">The first update check has not finished yet.</p>
{{else}}
<h2>Newer releases</h2>
{{if .Releases}}<ul>{{range .Releases}}<li><b>{{.Version}}</b>{{if .Pre}} <span class="warn" title="marked as a pre-release">pre-release</span>{{end}} <span class="dim">{{.Published}}</span>{{if .URL}} <a href="{{.URL}}" target="_blank" rel="noopener noreferrer">release notes</a>{{end}}</li>{{end}}</ul>
{{else}}<p class="dim">No newer release{{with .Checked}} (checked {{.}}){{end}}.</p>{{end}}
<h2>Development builds <span class="dim">not released</span></h2>
{{range .Builds}}<details><summary><b>{{.Version}}</b> <span class="dim">branch {{.Branch}}</span></summary>{{.Body}}<p class="dim">Install with <code>sudo ./install.sh --branch {{.Branch}}</code> in the cloned repository.</p></details>
{{else}}<p class="dim">No development build is newer than this version.</p>{{end}}
{{end}}
<h2>Changes shipped with this version</h2>
{{range .Shipped}}<details{{if .Open}} open{{end}}><summary><b>{{.Title}}</b></summary>{{.Body}}</details>
{{else}}<p class="dim">This build carries no changelog.</p>{{end}}
</section>
`))

func handleWhatsNew(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		renderTemplate(w, whatsNewTmpl, updates.whatsNew(ref.Load().UpdateCheck, version, dnshived.Changelog), "whatsnew")
	}
}

func handleVersionNotes(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(notesFor(dnshived.Changelog, version))
}

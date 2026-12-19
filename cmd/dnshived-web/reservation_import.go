package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"dnshived/internal/config"
)

const (
	resImportMaxBytes = 8 << 20
	resImportMaxRows  = 5000
)

// resImportRow is one line of an import as read from the input, before any check.
type resImportRow struct {
	Line  int    `json:"l"`
	MAC   string `json:"m,omitempty"`
	IP    string `json:"i,omitempty"`
	Host  string `json:"h,omitempty"`
	Descr string `json:"d,omitempty"`
	CID   string `json:"c,omitempty"`
	Names string `json:"n,omitempty"`
	Lease string `json:"t,omitempty"`
	Note  string `json:"w,omitempty"`
	Bad   string `json:"x,omitempty"`
}

// resImportGroup is the set of rows of one source section; pfSense keeps static mappings per interface.
type resImportGroup struct {
	Name   string
	Format string
	Rows   []resImportRow
}

var (
	resImportDottedRe  = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	resImportSixHexRe  = regexp.MustCompile(`^[0-9a-fA-F]{1,2}([:-][0-9a-fA-F]{1,2}){5}$`)
	resImportClientRe  = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){0,31}$`)
	resImportLeaseRe   = regexp.MustCompile(`^\d+[smhd]?$`)
	resImportNameRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)
	resImportHeaderMap = map[string]string{
		"ip": "i", "ipaddr": "i", "ipaddress": "i", "address": "i", "ip_address": "i", "ip address": "i",
		"mac": "m", "macaddr": "m", "macaddress": "m", "hwaddr": "m", "mac_address": "m", "mac address": "m",
		"hostname": "h", "host": "h", "name": "h", "host name": "h",
		"description": "d", "descr": "d", "comment": "d", "desc": "d",
		"client_id": "c", "cid": "c", "clientid": "c", "client id": "c", "client identifier": "c",
		"names": "n", "extra names": "n", "extra_names": "n",
		"lease_time": "t", "lease": "t", "leasetime": "t", "lease time": "t",
	}
)

// normalizeMAC returns mac as lower-case, colon-separated hex bytes, or "" when it is not one.
var resImportDottedMACRe = regexp.MustCompile(`^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$`)

func normalizeMAC(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ':' || r == '-' || r == '.':
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			b.WriteRune(r)
		default:
			return ""
		}
	}
	h := strings.ToLower(b.String())
	if len(h) != 12 {
		return ""
	}
	if strings.ContainsAny(s, ":-") && !resImportSixHexRe.MatchString(s) {
		return ""
	}
	if strings.Contains(s, ".") && !resImportDottedMACRe.MatchString(s) {
		return ""
	}
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = h[2*i : 2*i+2]
	}
	return strings.Join(parts, ":")
}

func looksLikeMAC(s string) bool { return normalizeMAC(s) != "" || resImportSixHexRe.MatchString(s) }

func looksLikeIP(s string) bool {
	if resImportDottedRe.MatchString(s) {
		return true
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// resParseImport reads reservations in any of resImportFormats, detected from the content.
func withoutLeadingComments(t []byte) []byte {
	for len(t) > 0 && t[0] == '#' {
		_, rest, _ := bytes.Cut(t, []byte("\n"))
		t = bytes.TrimSpace(rest)
	}
	return t
}

func resParseImport(data []byte) ([]resImportGroup, error) { return resParseImportAs(data, "") }

func resParseImportAs(data []byte, format string) ([]resImportGroup, error) {
	if len(data) > resImportMaxBytes {
		return nil, fmt.Errorf("the input is larger than %d MiB", resImportMaxBytes>>20)
	}
	data = bytes.TrimPrefix(utf16ToUTF8(data), []byte("\xef\xbb\xbf"))
	t := bytes.TrimSpace(data)
	if len(t) == 0 {
		return nil, errors.New("nothing to import: paste some lines or choose a file")
	}
	// A note in front of a pasted export would hide that it is XML or JSON.
	if body := withoutLeadingComments(t); len(body) > 0 && (body[0] == '<' || body[0] == '{') {
		t = body
	}
	if resImportFormatLabel(format) == "" {
		format = resDetectFormat(t)
	}
	var (
		groups []resImportGroup
		rows   []resImportRow
		err    error
	)
	switch format {
	case "xml":
		groups, err = parseResImportXML(t)
	case "dnsmasq":
		rows = parseResImportDnsmasq(string(data))
	case "isc":
		rows, err = parseResImportISC(string(data))
	case "kea":
		rows, err = parseResImportKea(t)
	case "mikrotik":
		rows = parseResImportMikroTik(string(data))
	default:
		rows, err = parseResImportText(string(data))
	}
	if err != nil {
		return nil, err
	}
	if format != "xml" {
		if len(rows) == 0 {
			return nil, fmt.Errorf("no reservations found (read as %s)", resImportFormatLabel(format))
		}
		if len(rows) > resImportMaxRows {
			return nil, fmt.Errorf("more than %d reservations", resImportMaxRows)
		}
		groups = []resImportGroup{{Rows: rows}}
	}
	for i := range groups {
		groups[i].Format = resImportFormatLabel(format)
	}
	return groups, nil
}

type pfStaticMap struct {
	MAC      string `xml:"mac"`
	CID      string `xml:"cid"`
	IPAddr   string `xml:"ipaddr"`
	Hostname string `xml:"hostname"`
	Descr    string `xml:"descr"`
}

type pfInterface struct {
	XMLName xml.Name
	Maps    []pfStaticMap `xml:"staticmap"`
}

type pfConfig struct {
	Dhcpd struct {
		Interfaces []pfInterface `xml:",any"`
	} `xml:"dhcpd"`
	OPNsense struct {
		Kea     opnKea           `xml:"Kea"`
		Dnsmasq []opnDnsmasqHost `xml:"dnsmasq>hosts"`
	} `xml:"OPNsense"`
	Dnsmasq       []opnDnsmasqHost `xml:"dnsmasq>hosts"`
	WindowsScopes []winScope       `xml:"IPv4>Scopes>Scope"`
}

// parseResImportXML reads only the static mappings of the DHCP server out of a pfSense style config.xml. The rest of
// the file (users, keys, passwords) is skipped and never kept.
func parseResImportXML(data []byte) ([]resImportGroup, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		// UTF-16 input was converted before it got here.
		if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") || strings.EqualFold(charset, "utf-16") {
			return in, nil
		}
		return nil, fmt.Errorf("character set %q is not supported, save the file as UTF-8", charset)
	}
	var cfg pfConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("not a readable XML file: %w", err)
	}
	var groups []resImportGroup
	for _, ifc := range cfg.Dhcpd.Interfaces {
		if len(ifc.Maps) == 0 {
			continue
		}
		g := resImportGroup{Name: ifc.XMLName.Local}
		for i, m := range ifc.Maps {
			g.Rows = append(g.Rows, resImportRow{Line: i + 1, MAC: strings.TrimSpace(m.MAC), IP: strings.TrimSpace(m.IPAddr),
				Host: strings.TrimSpace(m.Hostname), Descr: strings.TrimSpace(m.Descr), CID: strings.TrimSpace(m.CID)})
		}
		groups = append(groups, g)
	}
	groups = append(groups, cfg.otherGroups()...)
	if len(groups) == 0 {
		return nil, errors.New("no DHCP reservations found in the XML file (looked for pfSense, OPNsense and Windows DHCP)")
	}
	return groups, nil
}

// parseResImportText reads lines of "IP name MAC" in any order, separated by blanks, tabs, commas or semicolons, with or
// without a header line.
func parseResImportText(text string) ([]resImportRow, error) {
	var first string
	for _, l := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			first = t
			break
		}
	}
	if first == "" {
		return nil, nil
	}
	var records [][]string
	var lines []int
	if delim := resImportDelimiter(first); delim != 0 {
		r := csv.NewReader(strings.NewReader(text))
		r.Comma, r.FieldsPerRecord, r.LazyQuotes, r.TrimLeadingSpace, r.Comment = delim, -1, true, true, '#'
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("the CSV could not be read: %w", err)
			}
			line, _ := r.FieldPos(0)
			records, lines = append(records, rec), append(lines, line)
			if len(records) > resImportMaxRows+1 {
				return nil, fmt.Errorf("more than %d lines", resImportMaxRows)
			}
		}
	} else {
		for i, l := range strings.Split(text, "\n") {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			records, lines = append(records, strings.Fields(t)), append(lines, i+1)
			if len(records) > resImportMaxRows+1 {
				return nil, fmt.Errorf("more than %d lines", resImportMaxRows)
			}
		}
	}
	var header []string
	if len(records) > 0 {
		header = resImportHeader(records[0])
	}
	var rows []resImportRow
	for i, rec := range records {
		if header != nil && i == 0 {
			continue
		}
		row := resImportRow{Line: lines[i]}
		if header != nil {
			for j, cell := range rec {
				if j >= len(header) || header[j] == "" {
					continue
				}
				setResImportField(&row, header[j], strings.TrimSpace(cell))
			}
		} else {
			classifyResImportCells(&row, rec)
		}
		if row == (resImportRow{Line: row.Line}) {
			continue
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func resImportDelimiter(line string) rune {
	switch {
	case strings.Contains(line, ";") && !strings.Contains(line, ","):
		return ';'
	case strings.Contains(line, ","):
		return ','
	}
	return 0
}

// resImportHeader maps the columns of a header line to field codes; it returns nil when the line is data.
func resImportHeader(rec []string) []string {
	known := 0
	out := make([]string, len(rec))
	for i, c := range rec {
		c = strings.TrimSpace(c)
		if looksLikeMAC(c) || looksLikeIP(c) {
			return nil
		}
		if code, ok := resImportHeaderMap[strings.ToLower(c)]; ok {
			out[i], known = code, known+1
		}
	}
	if known == 0 {
		return nil
	}
	return out
}

func setResImportField(r *resImportRow, code, v string) {
	switch code {
	case "i":
		r.IP = v
	case "m":
		r.MAC = v
	case "h":
		r.Host = v
	case "d":
		r.Descr = v
	case "c":
		r.CID = v
	case "n":
		r.Names = v
	case "t":
		r.Lease = v
	}
}

// classifyResImportCells assigns the cells of a line without a header by what they look like.
func classifyResImportCells(r *resImportRow, cells []string) {
	var rest []string
	for _, c := range cells {
		c = strings.TrimSpace(c)
		switch {
		case c == "":
		case r.MAC == "" && looksLikeMAC(c):
			r.MAC = c
		case r.IP == "" && looksLikeIP(c):
			r.IP = c
		case r.Host == "":
			r.Host = c
		default:
			rest = append(rest, c)
		}
	}
	r.Descr = strings.Join(rest, " ")
}

// resImportStatus tells what an import does with one row.
type resImportStatus string

const (
	resOK     resImportStatus = "ok"
	resWarn   resImportStatus = "warn"
	resExists resImportStatus = "exists"
	resSame   resImportStatus = "same"
	resErr    resImportStatus = "err"
)

type checkedRow struct {
	resImportRow
	Index   int
	Outside bool
	Status  resImportStatus
	Notes   []string
	Res     config.Reservation
}

func (c checkedRow) Note() string { return strings.Join(c.Notes, "; ") }

func (c checkedRow) Label() string {
	switch c.Status {
	case resOK:
		return "ready"
	case resWarn:
		return "ready, see note"
	case resExists:
		return "already reserved"
	case resSame:
		return "unchanged"
	}
	return "refused"
}

func (c checkedRow) Class() string {
	switch c.Status {
	case resOK:
		return "ok"
	case resErr:
		return "crit"
	}
	return "warn"
}

// Takeable rows can be ticked; a row that is refused or already identical cannot.
func (c checkedRow) Takeable() bool { return c.Status != resErr && c.Status != resSame }

// DefaultTake is whether the row is ticked at first: new rows yes, replacing an existing one only on purpose.
func (c checkedRow) DefaultTake() bool { return c.Status == resOK || c.Status == resWarn }

func sameNames(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, n := range in {
			out[i] = strings.ToLower(n)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(a), norm(b))
}

func firstLabel(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if i := strings.IndexByte(name, '.'); i >= 0 {
		name = name[:i]
	}
	return name
}

// resCheckImport judges every row against the scope as it is now, the other scopes and the rows before it.
func resCheckImport(c config.Cluster, scope string, rows []resImportRow) []checkedRow {
	return resCheckImportTo(c, scope, rows, false)
}

// resCheckImportTo judges the rows for the scope's reservation list, or for its shelf: nothing serves a shelved
// entry, so only the syntax, repeats and a MAC address that is in use or shelved already count there.
func resCheckImportTo(c config.Cluster, scope string, rows []resImportRow, shelf bool) []checkedRow {
	sc := c.Scopes[scope]
	byMAC := map[string]config.Reservation{}
	names := map[string]string{}
	stored := sc.Reservations
	if shelf {
		stored = shelfAll(c)
	}
	for _, r := range stored {
		byMAC[strings.ToLower(r.MAC)] = r
		for _, n := range r.DNSNames() {
			names[strings.ToLower(n)] = strings.ToLower(r.MAC)
		}
	}
	for _, rec := range sc.DNSRecords {
		if !shelf && (rec.Type == "A" || rec.Type == "AAAA") {
			names[firstLabel(rec.Name)] = "dns:" + rec.Name
		}
	}
	elsewhere := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Scopes)) {
		if name == scope && !shelf {
			continue
		}
		for _, r := range c.Scopes[name].Reservations {
			if _, seen := elsewhere[strings.ToLower(r.MAC)]; !seen {
				elsewhere[strings.ToLower(r.MAC)] = name
			}
		}
	}
	var poolLo, poolHi netip.Addr
	if lo, err := netip.ParseAddr(sc.DHCPRange[0]); err == nil {
		if hi, err := netip.ParseAddr(sc.DHCPRange[1]); err == nil {
			poolLo, poolHi = lo, hi
		}
	}
	seenMAC, seenIP := map[string]int{}, map[string]int{}
	out := make([]checkedRow, 0, len(rows))
	for i, in := range rows {
		cr := checkedRow{resImportRow: in, Index: i}
		var errs []string
		warn := func(f string, a ...any) { cr.Notes = append(cr.Notes, fmt.Sprintf(f, a...)) }
		if in.Note != "" {
			warn("%s", in.Note)
		}

		mac := normalizeMAC(in.MAC)
		switch {
		case in.MAC == "":
			errs = append(errs, "no MAC address")
		case mac == "":
			errs = append(errs, fmt.Sprintf("%q is not a MAC address", in.MAC))
		case seenMAC[mac] != 0:
			errs = append(errs, fmt.Sprintf("this MAC address is listed twice (also line %d)", seenMAC[mac]))
		}
		addr, perr := netip.ParseAddr(in.IP)
		switch {
		case in.IP == "":
			errs = append(errs, "no IP address")
		case perr != nil || !addr.Is4():
			errs = append(errs, fmt.Sprintf("%q is not an IPv4 address", in.IP))
		case seenIP[addr.String()] != 0:
			errs = append(errs, fmt.Sprintf("this address is listed twice (also line %d)", seenIP[addr.String()]))
		}
		if in.Bad != "" {
			errs = []string{in.Bad}
		}
		if len(errs) == 0 && !shelf {
			if err := checkReservationAddress(sc, mac, addr.String()); err != nil {
				errs = append(errs, err.Error())
			} else if gw, gerr := netip.ParseAddr(sc.Gateway); gerr == nil && gw == addr {
				errs = append(errs, fmt.Sprintf("%s is the scope's gateway", addr))
			}
		}
		if len(errs) == 0 && !shelf && poolLo.IsValid() && addr.Compare(poolLo) >= 0 && addr.Compare(poolHi) <= 0 {
			warn("%s is inside the dynamic range %s to %s", addr, poolLo, poolHi)
		}

		if pfx, perr := netip.ParsePrefix(sc.VIP); !shelf && perr == nil && addr.IsValid() && in.IP != "" && !pfx.Masked().Contains(addr) {
			cr.Outside = true
		}
		res := config.Reservation{MAC: mac, IP: addr.String()}
		old, have := byMAC[mac]
		if have {
			res.ClientID, res.Names, res.ID, res.LeaseTime, res.Description = old.ClientID, old.Names, old.ID, old.LeaseTime, old.Description
		}
		if other, ok := elsewhere[mac]; ok && len(errs) == 0 {
			if shelf {
				warn("this MAC address is in use as a reservation of scope %s", other)
			} else {
				warn("this MAC address is also reserved in scope %s", other)
			}
		}
		if h := strings.ToLower(in.Host); h != "" {
			switch {
			case !hostLabelRe.MatchString(h):
				warn("name %q is not a valid host name, imported without a name", in.Host)
			case !shelf && names[h] != "" && names[h] != mac:
				warn("name %q is already used in this scope, imported without a name", h)
			default:
				res.Hostname = h
			}
		} else if have {
			res.Hostname = old.Hostname
		}
		if in.Descr != "" {
			d := cleanDescription(in.Descr)
			if d != strings.TrimSpace(in.Descr) {
				warn("description shortened or cleaned")
			}
			res.Description = d
		}
		if in.CID != "" {
			if cid := strings.ToLower(in.CID); resImportClientRe.MatchString(cid) {
				res.ClientID = cid
			} else {
				warn("client identifier %q is not hex bytes like 01:aa:bb, left out", in.CID)
			}
		}
		if in.Names != "" {
			var extra []string
			for _, n := range strings.FieldsFunc(in.Names, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
				n = strings.ToLower(n)
				if resImportNameRe.MatchString(n) && !strings.EqualFold(n, res.Hostname) && (names[n] == "" || names[n] == mac) && !slices.Contains(extra, n) {
					extra = append(extra, n)
				}
			}
			if len(extra) > config.MaxReservationNames {
				extra = extra[:config.MaxReservationNames]
			}
			if len(extra) > 0 {
				res.Names = extra
			}
		}
		if in.Lease != "" {
			if in.Lease == "infinite" || resImportLeaseRe.MatchString(in.Lease) {
				res.LeaseTime = in.Lease
			} else {
				warn("lease time %q is not valid, left out", in.Lease)
			}
		}

		switch {
		case len(errs) > 0:
			cr.Status, cr.Notes = resErr, errs
		case have && old.IP == res.IP && strings.EqualFold(old.Hostname, res.Hostname) && old.ClientID == res.ClientID && old.Description == res.Description && old.LeaseTime == res.LeaseTime && sameNames(old.Names, res.Names):
			cr.Status = resSame
			cr.Notes = append([]string{"already reserved exactly like this"}, cr.Notes...)
		case have:
			cr.Status = resExists
			cr.Notes = append([]string{fmt.Sprintf("this MAC address is reserved already as %s %s; tick the row to replace it", old.IP, old.Hostname)}, cr.Notes...)
		case len(cr.Notes) > 0:
			cr.Status = resWarn
		default:
			cr.Status = resOK
		}
		cr.Res = res
		if cr.Status != resErr {
			seenMAC[mac], seenIP[addr.String()] = in.Line, in.Line
			if res.Hostname != "" {
				names[res.Hostname] = mac
			}
		}
		out = append(out, cr)
	}
	return out
}

// resApplyImport adds the ticked rows to the scope and returns the new scope, how many rows went in and the rows left out.
func resApplyImport(sc config.ScopeConfig, checked []checkedRow, take map[int]bool, newID func() string) (config.ScopeConfig, int, []string) {
	return resApplyImportTo(sc, checked, take, newID)
}

// resApplyToShelf adds the ticked rows to the shelf of the cluster.
func resApplyToShelf(c config.Cluster, checked []checkedRow, take map[int]bool, newID func() string) (config.Cluster, int, []string) {
	out, n, left := resApplyImportTo(config.ScopeConfig{Reservations: shelfAll(c)}, checked, take, newID)
	return shelfWrite(c, out.Reservations), n, left
}

// resApplyImportTo adds the ticked rows to the scope's reservation list.
func resApplyImportTo(sc config.ScopeConfig, checked []checkedRow, take map[int]bool, newID func() string) (config.ScopeConfig, int, []string) {
	sc.Reservations = slices.Clone(sc.Reservations)
	added := 0
	var left []string
	for _, cr := range checked {
		label := cr.IP + " " + cr.MAC
		switch {
		case cr.Status == resErr:
			left = append(left, label+": refused, "+cr.Note())
		case cr.Status == resSame:
		case !take[cr.Index]:
			left = append(left, label+": not ticked")
		default:
			res := cr.Res
			if res.ID == "" {
				res.ID = newID()
			}
			sc.Reservations = upsertReservation(sc.Reservations, res)
			added++
		}
	}
	return sc, added, left
}

type resImportFormData struct {
	Shelf  bool
	Scope  string
	Scopes []string
	Error  string
}

func (resImportFormData) Formats() []resImportFormat { return resImportFormats }

type resImportPickData struct {
	Shelf         bool
	Read          string
	Scope, Target string
	Groups        []resImportPickGroup
}

type resImportPickGroup struct {
	Name     string
	Count    int
	RowsJSON string
}

type resImportPreviewData struct {
	Scope, Iface, RowsJSON    string
	Read                      string
	Rows                      []checkedRow
	Ready, Notes, Same, Taken int
	Replace, Refused          int
	Outside                   int
	Net                       string
	Suggest                   []string
	Shelf                     bool
}

var resImportPageHead = `<!doctype html>
<title>dnshived-web — Import reservations</title>
` + styleHTML + navHTML + `
`

var resImportFormTmpl = template.Must(newTemplate("import-form").Parse(resImportPageHead + `
<div class="pagehead"><h1>Import reservations</h1></div>
<section class="card pend-card">
{{with .Error}}<p class="crit">{{.}}</p>{{end}}
<form method="post" action="{{if .Scope}}/scopes/{{.Scope}}/import{{else}}/reservations/import{{end}}" enctype="multipart/form-data">
<p><label>Import into scope <select name="scope" class="js-combo" aria-label="Target scope">{{$cur := .Scope}}{{if not $cur}}<option value="" selected disabled>choose a scope</option>{{end}}{{range .Scopes}}<option value="{{.}}"{{if eq . $cur}} selected{{end}}>{{.}}</option>{{end}}</select></label></p>
<p><label><input type="checkbox" name="shelf" value="1"{{if .Shelf}} checked{{end}}> put them on the reservation shelf instead of the scope's list</label> <span class="dim">no network checks, nothing is served, saved at once; the shelf belongs to the whole cluster, so no scope is needed</span></p>
<p><label>Paste lines<br><textarea name="text" rows="12" cols="110" class="mono" spellcheck="false" placeholder="192.168.1.20  printer-1  aa:bb:cc:dd:ee:01"></textarea></label></p>
<p><label>or choose a file <input type="file" name="file" accept=".csv,.txt,.xml,.conf,.json,.rsc,text/csv,text/plain,text/xml,application/json"></label></p>
<p><label>Format <select name="format" class="js-combo" aria-label="Format"><option value="">detect automatically</option>{{range .Formats}}<option value="{{.Key}}">{{.Label}}</option>{{end}}</select></label></p>
<p class="dim">Each line holds an IP address, a MAC address and a host name, in any order, separated by blanks, tabs, commas or semicolons. A first line with column names (ip, mac, hostname, client_id, names, lease_time) is used when present. Also read: dnsmasq, ISC dhcpd.conf, Kea, MikroTik lease exports, and the reservations in a pfSense, OPNsense or Windows DHCP XML export (nothing else of such a file is kept). Nothing is changed by this step: you see every line checked first. Lines for a scope then wait on Pending changes.</p>
<p class="form-actions"><a href="{{if .Scope}}/scopes/{{.Scope}}{{else if .Shelf}}/shelf{{else}}/scopes{{end}}" class="btn-cancel">Cancel</a><button type="submit" class="btn-primary">Check the lines</button></p>
</form>
</section>
`))

var resImportPickTmpl = template.Must(newTemplate("import-pick").Parse(resImportPageHead + `
<div class="pagehead"><h1>Import reservations</h1></div>
<section class="card pend-card">
<p>The file holds several sets of reservations. Choose the one to import into scope <b>{{.Target}}</b>.</p>
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4"><tr><th>Set</th><th>Reservations</th><th></th></tr>
{{$s := .Scope}}{{$t := .Target}}{{range .Groups}}<tr><td>{{.Name}}</td><td>{{.Count}}</td><td><form method="post" action="/reservations/import"><input type="hidden" name="scope" value="{{$t}}">{{if $.Shelf}}<input type="hidden" name="shelf" value="1">{{end}}<input type="hidden" name="iface" value="{{.Name}}"><input type="hidden" name="read" value="{{$.Read}}"><input type="hidden" name="rows" value="{{.RowsJSON}}"><button type="submit">Use this one</button></form></td></tr>
{{end}}</table></div>
<p class="form-actions"><a href="/reservations/import" class="btn-cancel">Back</a></p>
</section>
`))

var resImportPreviewTmpl = template.Must(newTemplate("import-preview").Parse(resImportPageHead + `
<div class="pagehead"><h1>{{if .Shelf}}Import onto the reservation shelf{{else}}Import into {{.Scope}}{{end}}{{with .Iface}} <span class="dim">from {{.}}</span>{{end}}</h1></div>
<section class="card pend-card">
{{if .Outside}}<div class="crit" role="alert" title="An address outside the network of the scope is refused. Reservations are matched to a scope by its network, so this is most likely the wrong scope or the wrong file."><b>Warning:</b> {{.Outside}} of {{len .Rows}} lines have an address outside the network {{.Net}} of scope {{.Scope}}.
{{range .Suggest}}<form method="post" action="/reservations/import" style="display:inline"><input type="hidden" name="scope" value="{{.}}"><input type="hidden" name="iface" value="{{$.Iface}}"><input type="hidden" name="read" value="{{$.Read}}"><input type="hidden" name="rows" value="{{$.RowsJSON}}"><button type="submit">Check against {{.}}</button></form> {{end}}</div>{{end}}
<p>{{with .Read}}Read as {{.}}. {{end}}{{len .Rows}} line(s): <span class="ok">{{.Ready}} ready</span>{{if .Notes}}, <span class="warn" title="ready, but see the note of the row">{{.Notes}} with a note</span>{{end}}{{if .Replace}}, <span class="warn" title="the MAC address is reserved already; tick the row to replace the reservation">{{.Replace}} already reserved</span>{{end}}{{if .Same}}, {{.Same}} unchanged{{end}}{{if .Refused}}, <span class="crit" title="refused rows are never imported; the note says why">{{.Refused}} refused</span>{{end}}.</p>
<form method="post" action="{{if .Shelf}}/reservations/import/stage{{else}}/scopes/{{.Scope}}/import/stage{{end}}">
<input type="hidden" name="scope" value="{{.Scope}}">{{if .Shelf}}<input type="hidden" name="shelf" value="1">{{end}}<input type="hidden" name="iface" value="{{.Iface}}"><input type="hidden" name="rows" value="{{.RowsJSON}}">
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4" cellspacing="0">
<colgroup><col style="width:3rem"><col style="width:4rem"><col style="width:12%"><col style="width:14%"><col style="width:16%"><col style="width:10rem"><col></colgroup>
<thead><tr><th>Take</th><th>Line</th><th>IP</th><th>MAC</th><th>Hostname</th><th>Result</th><th>Note</th></tr></thead><tbody>
{{range .Rows}}<tr><td style="text-align:center">{{if .Takeable}}<input type="checkbox" name="take" value="{{.Index}}"{{if .DefaultTake}} checked{{end}} aria-label="Take line {{.Line}}">{{end}}</td><td>{{.Line}}</td><td class="mono">{{.IP}}</td><td class="mono">{{.MAC}}</td><td title="{{.Descr}}">{{.Host}}</td><td class="{{.Class}}">{{.Label}}</td><td title="{{.Note}}" style="max-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{.Note}}</td></tr>
{{end}}</tbody></table></div>
<p class="dim">The description is kept with the reservation. {{if .Shelf}}The ticked lines are saved to the shelf at once; nothing on the shelf is served.{{else}}Staging changes nothing yet; review and commit on Pending changes.{{end}}</p>
<p class="form-actions"><a href="/reservations/import" class="btn-cancel">Back</a><button type="submit" class="btn-primary">{{if .Shelf}}Import the ticked lines{{else}}Stage the ticked lines{{end}}</button></p>
</form>
</section>
`))

func resImportScopeNames(c config.Cluster) []string { return slices.Sorted(maps.Keys(c.Scopes)) }

func handleResImportForm(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(ref.Load()))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		renderTemplate(w, resImportFormTmpl, resImportFormData{Scope: r.PathValue("name"), Shelf: r.URL.Query().Get("shelf") == "1", Scopes: resImportScopeNames(c)}, "import")
	}
}

func readResImportRequest(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, resImportMaxBytes+1<<20)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		if err := r.ParseMultipartForm(resImportMaxBytes + 2<<20); err != nil {
			return fmt.Errorf("the upload could not be read: %w", err)
		}
		return nil
	}
	return r.ParseForm()
}

func resImportFormError(w http.ResponseWriter, ref *configRef, scope, msg string) {
	c, _, _, err := currentEditableConfig(nodesIncludingSelf(ref.Load()))
	if err != nil {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusBadRequest)
	renderTemplate(w, resImportFormTmpl, resImportFormData{Scope: scope, Scopes: resImportScopeNames(c), Error: msg}, "import")
}

// handleResImportPost (POST /scopes/{name}/import) reads the input, lets the operator pick a pfSense interface when the
// file has several, and shows the checked rows. It changes nothing.
func handleResImportPost(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := r.PathValue("name")
		if err := readResImportRequest(w, r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		target, shelf := r.FormValue("scope"), r.FormValue("shelf") == "1"
		if shelf {
			target = ""
		}
		// A shelf import with the journal is saved at once, so it is compared with the live configuration.
		var c config.Cluster
		var err error
		if nodes := nodesIncludingSelf(ref.Load()); shelf && journalActive(nodes) {
			c, _, err = firstReachableConfig(nodes)
		} else {
			c, _, _, err = currentEditableConfig(nodes)
		}
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		if _, ok := c.Scopes[target]; !ok && !shelf {
			resImportFormError(w, ref, page, "Choose one of the existing scopes.")
			return
		}
		if shelf {
			if c, _, err = shelfView(nodesIncludingSelf(ref.Load()), c); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		var groups []resImportGroup
		if raw := r.FormValue("rows"); raw != "" {
			var rows []resImportRow
			if err := json.Unmarshal([]byte(raw), &rows); err != nil || len(rows) > resImportMaxRows {
				http.Error(w, "bad rows", http.StatusBadRequest)
				return
			}
			groups = []resImportGroup{{Name: r.FormValue("iface"), Format: r.FormValue("read"), Rows: rows}}
		} else {
			data, err := resImportInput(r)
			if err != nil {
				resImportFormError(w, ref, page, err.Error())
				return
			}
			if groups, err = resParseImportAs(data, r.FormValue("format")); err != nil {
				resImportFormError(w, ref, page, err.Error())
				return
			}
		}
		if len(groups) > 1 {
			pick := resImportPickData{Scope: page, Target: target, Shelf: shelf, Read: groups[0].Format}
			for _, g := range groups {
				js, _ := json.Marshal(g.Rows)
				pick.Groups = append(pick.Groups, resImportPickGroup{Name: g.Name, Count: len(g.Rows), RowsJSON: string(js)})
			}
			renderTemplate(w, resImportPickTmpl, pick, "import")
			return
		}
		g := groups[0]
		if len(g.Rows) > resImportMaxRows {
			resImportFormError(w, ref, page, fmt.Sprintf("More than %d lines: split the file.", resImportMaxRows))
			return
		}
		js, _ := json.Marshal(g.Rows)
		checked := resCheckImportTo(c, target, g.Rows, shelf)
		pv := resImportPreviewData{Scope: target, Iface: g.Name, Read: g.Format, RowsJSON: string(js), Rows: checked, Shelf: shelf}
		if pfx, err := netip.ParsePrefix(c.Scopes[target].VIP); err == nil && !shelf {
			pv.Net = pfx.Masked().String()
		}
		if !shelf {
			pv.Suggest = resSuggestScopes(c, target, checked)
		}
		for _, cr := range checked {
			if cr.Outside && !shelf {
				pv.Outside++
			}
			switch cr.Status {
			case resOK:
				pv.Ready++
			case resWarn:
				pv.Notes++
			case resExists:
				pv.Replace++
			case resSame:
				pv.Same++
			case resErr:
				pv.Refused++
			}
		}
		renderTemplate(w, resImportPreviewTmpl, pv, "import")
	}
}

func resImportInput(r *http.Request) ([]byte, error) {
	if f, _, err := r.FormFile("file"); err == nil {
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, resImportMaxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("the file could not be read: %w", err)
		}
		return data, nil
	}
	return []byte(r.FormValue("text")), nil
}

// handleResImportStage (POST /scopes/{name}/import/stage) checks the rows again against the current configuration and
// stages the ticked ones as one pending change.
func handleResImportStage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := readResImportRequest(w, r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		target, shelf := r.FormValue("scope"), r.FormValue("shelf") == "1"
		var rows []resImportRow
		if err := json.Unmarshal([]byte(r.FormValue("rows")), &rows); err != nil || len(rows) == 0 || len(rows) > resImportMaxRows {
			http.Error(w, "bad rows", http.StatusBadRequest)
			return
		}
		take := map[int]bool{}
		for _, v := range r.PostForm["take"] {
			if i, err := strconv.Atoi(v); err == nil && i >= 0 && i < len(rows) {
				take[i] = true
			}
		}
		cfg := ref.Load()
		if shelf && journalActive(nodesIncludingSelf(cfg)) {
			importOntoShelfNow(w, r, cfg, rows, take)
			return
		}
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		if shelf {
			target = ""
		}
		sc, ok := c.Scopes[target]
		if !ok && !shelf {
			http.Error(w, "scope not present in cluster config: "+target, http.StatusNotFound)
			return
		}
		base := replicatedBase(c)
		checkedRows := resCheckImportTo(c, target, rows, shelf)
		var next config.ScopeConfig
		var shelfNext config.Cluster
		var added int
		var left []string
		if shelf {
			shelfNext, added, left = resApplyToShelf(c, checkedRows, take, config.NewReservationID)
		} else {
			next, added, left = resApplyImportTo(sc, checkedRows, take, config.NewReservationID)
		}
		if added == 0 {
			renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: target, Title: "Nothing staged",
				Note: "No line was ticked, or none could be taken. " + strings.Join(left, "; ")}, "import")
			return
		}
		user, _ := userFromContext(r)
		id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d reservation(s) staged from the import%s", added, map[bool]string{true: " onto the shelf"}[shelf]), Skipped: left})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if shelf {
			pushCandidateAndRenderResult(w, cfg, clusterPushPayloadOn(base, shelfNext), user, "/shelf", "go to the shelf")
			return
		}
		payload := clusterPushPayloadFrom(c)
		payload.Scopes = maps.Clone(c.Scopes)
		payload.Scopes[target] = next
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+url.PathEscape(target)+"?bulk="+id, "back to the scope")
	}
}

// handleReservationsExport (GET /scopes/{name}/reservations/export) downloads every reservation of the scope in
// the layout the importer reads.
func handleReservationsExport(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scope := r.PathValue("name")
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(ref.Load()))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		sc, ok := c.Scopes[scope]
		if !ok {
			http.Error(w, "unknown scope", http.StatusNotFound)
			return
		}
		res := slices.Clone(sc.Reservations)
		sort.SliceStable(res, func(i, j int) bool { return res[i].IP < res[j].IP })
		rows := make([][]string, 0, len(res))
		for _, p := range reservationRows(res) {
			rows = append(rows, []string{p.IP, p.Hostname, p.MAC, p.ClientID, p.Names, p.Lease, p.ID, p.Description})
		}
		writeCSV(w, scope+"-reservations", []string{"ip", "hostname", "mac", "client_id", "names", "lease_time", "id", "description"}, rows)
	}
}

// cleanDescription drops control characters and cuts the text to the length a reservation may carry.
func cleanDescription(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, s)
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > config.MaxReservationDescription {
		r = r[:config.MaxReservationDescription]
	}
	return string(r)
}

// resSuggestScopes names the other scopes whose network holds at least half of the addresses in the rows, best first.
func resSuggestScopes(c config.Cluster, target string, rows []checkedRow) []string {
	type hit struct {
		name string
		n    int
	}
	var hits []hit
	for name, sc := range c.Scopes {
		pfx, err := netip.ParsePrefix(sc.VIP)
		if err != nil || name == target {
			continue
		}
		n := 0
		for _, r := range rows {
			if a, err := netip.ParseAddr(r.IP); err == nil && pfx.Masked().Contains(a) {
				n++
			}
		}
		if n > 0 && n*2 >= len(rows) {
			hits = append(hits, hit{name, n})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].n != hits[j].n {
			return hits[i].n > hits[j].n
		}
		return hits[i].name < hits[j].name
	})
	var out []string
	for i, h := range hits {
		if i == 3 {
			break
		}
		out = append(out, h.name)
	}
	return out
}

// resBestScope is the scope whose network holds most of the rows' addresses, else the first scope by name.
func resBestScope(c config.Cluster, rows []resImportRow) string {
	best, bestN := "", -1
	for _, name := range slices.Sorted(maps.Keys(c.Scopes)) {
		pfx, err := netip.ParsePrefix(c.Scopes[name].VIP)
		n := 0
		if err == nil {
			for _, r := range rows {
				if a, err := netip.ParseAddr(r.IP); err == nil && pfx.Masked().Contains(a) {
					n++
				}
			}
		}
		if n > bestN {
			best, bestN = name, n
		}
	}
	return best
}

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

type resImportFormat struct {
	Key, Label string
}

var resImportFormats = []resImportFormat{
	{"text", "lines or CSV"},
	{"dnsmasq", "dnsmasq"},
	{"isc", "ISC dhcpd.conf"},
	{"kea", "Kea JSON"},
	{"mikrotik", "MikroTik"},
	{"xml", "XML (pfSense, OPNsense, Windows)"},
}

func resImportFormatLabel(key string) string {
	for _, f := range resImportFormats {
		if f.Key == key {
			return f.Label
		}
	}
	return ""
}

var (
	resDetectMikroTikRe = regexp.MustCompile(`(?m)^\s*/ip[ /]dhcp-server[ /]lease`)
	resDetectISCRe      = regexp.MustCompile(`(?m)hardware\s+ethernet|^\s*host\s+[^\s{]+\s*\{`)
	resDetectDnsmasqRe  = regexp.MustCompile(`(?m)^\s*dhcp-host\s*=`)
	resDetectHostsRe    = regexp.MustCompile(`^(([0-9A-Fa-f*]{1,2}:){5}[0-9A-Fa-f*]{1,2}\s*,|(id|set):)`)
	resDetectHostsKeyRe = regexp.MustCompile(`(?m)(^|,)\s*((set|id|tag|net):|(ignore|infinite)\s*(,|$))`)
)

func resDetectFormat(data []byte) string {
	t := bytes.TrimSpace(data)
	switch {
	case t[0] == '<':
		return "xml"
	case resDetectMikroTikRe.Match(t):
		return "mikrotik"
	case resDetectDnsmasqRe.Match(t):
		return "dnsmasq"
	}
	if j := bytes.TrimSpace(stripJSONComments(t)); len(j) > 0 && j[0] == '{' {
		return "kea"
	}
	if resDetectISCRe.Match(t) {
		return "isc"
	}
	for _, l := range strings.Split(string(t), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if resDetectHostsRe.MatchString(l) && resDetectHostsKeyRe.Match(t) {
			return "dnsmasq"
		}
		break
	}
	return "text"
}

// utf16ToUTF8 converts input with a UTF-16 byte order mark, as Windows tools write it.
func utf16ToUTF8(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return data
	}
	units := make([]uint16, (len(data)-2)/2)
	for i := range units {
		units[i] = order.Uint16(data[2+2*i:])
	}
	return []byte(string(utf16.Decode(units)))
}

func addResImportNote(r *resImportRow, note string) {
	if r.Note != "" {
		r.Note += "; "
	}
	r.Note += note
}

func refuseResImport(r *resImportRow, why string) {
	if r.Bad == "" {
		r.Bad = why
	}
}

var (
	resDnsmasqMACRe   = regexp.MustCompile(`^([0-9A-Fa-f*]{1,2}:){5}[0-9A-Fa-f*]{1,2}$`)
	resDnsmasqLeaseRe = regexp.MustCompile(`^(\d+[smhdw]?|infinite)$`)
)

func parseResImportDnsmasq(text string) []resImportRow {
	var rows []resImportRow
	for i, l := range strings.Split(text, "\n") {
		if c := strings.IndexByte(l, '#'); c >= 0 {
			l = l[:c]
		}
		l = strings.TrimSpace(l)
		if k, v, ok := strings.Cut(l, "="); ok {
			if strings.TrimSpace(k) != "dhcp-host" {
				continue
			}
			l = v
		} else if !strings.Contains(l, ",") {
			continue
		}
		row := resImportRow{Line: i + 1}
		v6 := false
		for _, f := range strings.Split(l, ",") {
			f = strings.TrimSpace(f)
			switch {
			case f == "":
			case f == "ignore":
				refuseResImport(&row, "dnsmasq is told to ignore this client")
			case f == "id:*":
				addResImportNote(&row, "id:* left out")
			case strings.HasPrefix(f, "id:"):
				row.CID = f[3:]
			case strings.HasPrefix(f, "set:"), strings.HasPrefix(f, "tag:"), strings.HasPrefix(f, "net:"):
				addResImportNote(&row, f+" left out")
			case strings.HasPrefix(f, "["):
				v6 = true
				addResImportNote(&row, "IPv6 address left out")
			case resDnsmasqMACRe.MatchString(f):
				if row.MAC != "" {
					refuseResImport(&row, "several MAC addresses on one line")
					continue
				}
				if strings.Contains(f, "*") {
					refuseResImport(&row, "a MAC address with a wildcard cannot be a reservation")
				}
				row.MAC = f
			case row.IP == "" && looksLikeIP(f):
				row.IP = f
			case resDnsmasqLeaseRe.MatchString(f):
				row.Lease = f
			case row.Host == "":
				row.Host = f
			default:
				addResImportNote(&row, fmt.Sprintf("%q left out", f))
			}
		}
		if v6 && row.IP == "" {
			refuseResImport(&row, "an IPv6 reservation")
		}
		rows = append(rows, row)
	}
	return rows
}

type iscToken struct {
	text   string
	line   int
	quoted bool
}

func tokenizeISC(text string) ([]iscToken, error) {
	var out []iscToken
	line := 1
	for i := 0; i < len(text); {
		switch c := text[i]; {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == '{' || c == '}' || c == ';':
			out = append(out, iscToken{text: string(c), line: line})
			i++
		case c == '"':
			end := strings.IndexByte(text[i+1:], '"')
			if end < 0 {
				return nil, fmt.Errorf("line %d: a quoted text is not closed", line)
			}
			s := text[i+1 : i+1+end]
			out = append(out, iscToken{text: s, line: line, quoted: true})
			line += strings.Count(s, "\n")
			i += end + 2
		default:
			j := i
			for j < len(text) && !strings.ContainsRune(" \t\r\n,{};#\"", rune(text[j])) {
				j++
			}
			out = append(out, iscToken{text: text[i:j], line: line})
			i = j
		}
	}
	return out, nil
}

func parseResImportISC(text string) ([]resImportRow, error) {
	toks, err := tokenizeISC(text)
	if err != nil {
		return nil, err
	}
	is := func(i int, s string) bool { return i < len(toks) && !toks[i].quoted && toks[i].text == s }
	var rows []resImportRow
	for i := 0; i < len(toks); i++ {
		if !is(i, "host") || !is(i+2, "{") || (i > 0 && !is(i-1, "{") && !is(i-1, "}") && !is(i-1, ";")) {
			continue
		}
		row := resImportRow{Line: toks[i].line, Host: toks[i+1].text}
		depth := 1
		var stmt []iscToken
		for i += 3; i < len(toks) && depth > 0; i++ {
			switch {
			case is(i, "{"):
				depth++
				stmt = nil
			case is(i, "}"):
				depth--
				stmt = nil
			case is(i, ";"):
				applyISCStatement(&row, stmt)
				stmt = nil
			default:
				stmt = append(stmt, toks[i])
			}
		}
		if depth != 0 {
			return nil, fmt.Errorf("line %d: the host block is not closed", row.Line)
		}
		i--
		rows = append(rows, row)
	}
	return rows, nil
}

func applyISCStatement(row *resImportRow, s []iscToken) {
	switch {
	case len(s) >= 3 && s[0].text == "hardware" && s[1].text == "ethernet":
		row.MAC = s[2].text
	case len(s) >= 2 && s[0].text == "fixed-address":
		row.IP = s[1].text
		if len(s) > 2 {
			addResImportNote(row, "several addresses, the first is taken")
		}
	case len(s) >= 3 && s[0].text == "option" && s[1].text == "host-name":
		row.Host = s[2].text
	case len(s) >= 3 && s[0].text == "option" && s[1].text == "dhcp-client-identifier":
		row.CID = s[2].text
	}
}

// stripJSONComments removes the //, # and /* */ comments Kea allows in its configuration.
func stripJSONComments(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(data) && data[j] != '"' {
				if data[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j+1, len(data))
			out = append(out, data[i:j]...)
			i = j - 1
		case c == '#' || (c == '/' && i+1 < len(data) && data[i+1] == '/'):
			for i < len(data) && data[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			out = append(out, ' ')
			i += end + 3
		default:
			out = append(out, c)
		}
	}
	return out
}

func parseResImportKea(data []byte) ([]resImportRow, error) {
	var doc any
	if err := json.Unmarshal(stripJSONComments(data), &doc); err != nil {
		return nil, fmt.Errorf("not a readable Kea configuration: %w", err)
	}
	var rows []resImportRow
	str := func(m map[string]any, k string) string {
		s, _ := m[k].(string)
		return strings.TrimSpace(s)
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				list, ok := x[k].([]any)
				if k != "reservations" || !ok {
					walk(x[k])
					continue
				}
				for _, e := range list {
					m, ok := e.(map[string]any)
					if !ok {
						continue
					}
					row := resImportRow{Line: len(rows) + 1, MAC: str(m, "hw-address"), IP: str(m, "ip-address"),
						Host: str(m, "hostname"), CID: str(m, "client-id")}
					if uc, ok := m["user-context"].(map[string]any); ok {
						row.Descr = str(uc, "comment")
					}
					_, v6a := m["ip-addresses"]
					_, v6p := m["prefixes"]
					switch {
					case v6a || v6p:
						refuseResImport(&row, "an IPv6 reservation")
					case row.MAC == "":
						for _, id := range []string{"duid", "client-id", "circuit-id", "flex-id"} {
							if str(m, id) != "" {
								refuseResImport(&row, "the client is identified by "+id+", not by a MAC address")
								break
							}
						}
					}
					rows = append(rows, row)
				}
			}
		}
	}
	walk(doc)
	if len(rows) == 0 {
		return nil, errors.New("no reservations found in the Kea configuration")
	}
	return rows, nil
}

var (
	resMikroTikSectionRe = regexp.MustCompile(`^/ip[ /]dhcp-server[ /]lease\s*`)
	resMikroTikFieldRe   = regexp.MustCompile(`([a-z][a-z0-9-]*)=("(?:[^"\\]|\\.)*"|\S*)`)
)

func parseResImportMikroTik(text string) []resImportRow {
	var rows []resImportRow
	inLeases := false
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		start := i
		l := strings.TrimSpace(lines[i])
		for strings.HasSuffix(l, `\`) && i+1 < len(lines) {
			i++
			l = strings.TrimSuffix(l, `\`) + strings.TrimLeft(lines[i], " \t")
		}
		if strings.HasPrefix(l, "/") {
			m := resMikroTikSectionRe.FindString(l)
			inLeases = m != ""
			l = l[len(m):]
		}
		rest, ok := strings.CutPrefix(l, "add ")
		if !inLeases || !ok {
			continue
		}
		row := resImportRow{Line: start + 1}
		for _, f := range resMikroTikFieldRe.FindAllStringSubmatch(rest, -1) {
			v := f[2]
			if len(v) >= 2 && v[0] == '"' {
				v = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(v[1 : len(v)-1])
			}
			switch f[1] {
			case "address":
				row.IP = v
			case "mac-address":
				row.MAC = v
			case "client-id":
				row.CID = v
			case "comment":
				row.Descr = v
			case "disabled":
				if v == "yes" {
					refuseResImport(&row, "this lease is disabled on the router")
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}

type opnKeaReservation struct {
	MAC      string `xml:"hw_address"`
	IP       string `xml:"ip_address"`
	Hostname string `xml:"hostname"`
	Descr    string `xml:"description"`
}

type opnDnsmasqHost struct {
	Host   string `xml:"host"`
	IP     string `xml:"ip"`
	HWAddr string `xml:"hwaddr"`
	CID    string `xml:"client_id"`
	Descr  string `xml:"descr"`
}

type opnKea struct {
	Reservations []opnKeaReservation `xml:"dhcp4>reservations>reservation"`
}

type winReservation struct {
	Name        string `xml:"Name"`
	IPAddress   string `xml:"IPAddress"`
	ClientID    string `xml:"ClientId"`
	Description string `xml:"Description"`
}

type winScope struct {
	ScopeID      string           `xml:"ScopeId"`
	Name         string           `xml:"Name"`
	Reservations []winReservation `xml:"Reservations>Reservation"`
}

func opnDnsmasqGroup(hosts []opnDnsmasqHost) resImportGroup {
	g := resImportGroup{Name: "dnsmasq"}
	for _, h := range hosts {
		if strings.TrimSpace(h.HWAddr) == "" {
			continue // a DNS host override, not a reservation
		}
		row := resImportRow{Line: len(g.Rows) + 1, MAC: strings.TrimSpace(h.HWAddr), Host: strings.TrimSpace(h.Host),
			Descr: strings.TrimSpace(h.Descr), CID: strings.TrimSpace(h.CID)}
		if strings.Contains(row.MAC, ",") {
			refuseResImport(&row, "several MAC addresses in one entry")
		}
		for _, a := range strings.Split(h.IP, ",") {
			a = strings.TrimSpace(a)
			if addr, err := netip.ParseAddr(a); err == nil && addr.Is6() {
				addResImportNote(&row, "IPv6 address left out")
			} else if row.IP == "" {
				row.IP = a
			}
		}
		g.Rows = append(g.Rows, row)
	}
	return g
}

func (c pfConfig) otherGroups() []resImportGroup {
	var groups []resImportGroup
	kea := resImportGroup{Name: "Kea"}
	for i, r := range c.OPNsense.Kea.Reservations {
		kea.Rows = append(kea.Rows, resImportRow{Line: i + 1, MAC: strings.TrimSpace(r.MAC), IP: strings.TrimSpace(r.IP),
			Host: strings.TrimSpace(r.Hostname), Descr: strings.TrimSpace(r.Descr)})
	}
	for _, g := range []resImportGroup{kea, opnDnsmasqGroup(slices.Concat(c.Dnsmasq, c.OPNsense.Dnsmasq))} {
		if len(g.Rows) > 0 {
			groups = append(groups, g)
		}
	}
	for _, sc := range c.WindowsScopes {
		if len(sc.Reservations) == 0 {
			continue
		}
		g := resImportGroup{Name: strings.TrimSpace(sc.ScopeID + " " + sc.Name)}
		for i, r := range sc.Reservations {
			g.Rows = append(g.Rows, resImportRow{Line: i + 1, MAC: strings.TrimSpace(r.ClientID), IP: strings.TrimSpace(r.IPAddress),
				Host: firstLabel(strings.TrimSpace(r.Name)), Descr: strings.TrimSpace(r.Description)})
		}
		groups = append(groups, g)
	}
	return groups
}

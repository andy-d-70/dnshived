package main

import (
	"encoding/csv"
	"net/netip"
	"strconv"
	"strings"

	"dnshived/internal/config"
)

// relativeTo makes a name relative to the domain: the domain itself is @, a name below it loses the suffix. A bare label is
// already relative; a name with a closing dot is left to the zone reader.
func relativeTo(name, domain string) string {
	n, d := strings.ToLower(strings.TrimSuffix(name, ".")), strings.ToLower(strings.TrimSuffix(domain, "."))
	switch {
	case strings.HasSuffix(name, "."):
		return name
	case n == d:
		return "@"
	case strings.HasSuffix(n, "."+d):
		return name[:len(name)-len(d)-1]
	}
	return name
}

func addrType(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return "", false
	case a.Is4():
		return "A", true
	}
	return "AAAA", true
}

func isImportType(s string) bool { return zoneTypes[strings.ToUpper(s)] }

// importLineFields turns one input line into zone-file fields. Besides zone-file lines it reads CSV rows
// (name,ttl,type,data), a bare "name address" pair and a hosts-file line ("address name"). header is true for a CSV
// header row that is to be skipped. Names without a domain belong to the domain being imported.
func importLineFields(raw, domain string) (fields []string, header bool) {
	trim := strings.TrimSpace(raw)
	if raw != "" && (raw[0] == ' ' || raw[0] == '\t') {
		return nil, false
	}
	if strings.Contains(trim, ",") && !strings.ContainsAny(trim[:strings.Index(trim, ",")], " \t\"") {
		r := csv.NewReader(strings.NewReader(trim))
		r.LazyQuotes, r.FieldsPerRecord = true, -1
		if rec, err := r.Read(); err == nil && len(rec) >= 2 {
			for i := range rec {
				rec[i] = strings.TrimSpace(rec[i])
			}
			rec[0] = strings.TrimPrefix(rec[0], "'")
			if l := strings.ToLower(rec[0]); (l == "name" || l == "host" || l == "hostname") && len(rec) >= 3 && strings.EqualFold(rec[len(rec)-2], "type") || len(rec) >= 3 && strings.EqualFold(rec[2], "type") {
				return nil, true
			}
			name := relativeTo(rec[0], domain)
			if len(rec) == 2 {
				if t, ok := addrType(rec[1]); ok {
					return []string{name, t, rec[1]}, false
				}
				return nil, false
			}
			if isImportType(rec[1]) {
				return append([]string{name, "IN", rec[1]}, splitZoneFields(strings.Join(rec[2:], " "))...), false
			}
			if len(rec) < 4 {
				return nil, false
			}
			out := []string{name}
			ttl := rec[1]
			if ttl != "" {
				out = append(out, ttl)
			}
			out = append(out, "IN", rec[2])
			return append(out, splitZoneFields(rec[3])...), false
		}
	}
	f := splitZoneFields(raw)
	if len(f) == 2 && !isImportType(f[0]) && !isPlainNumber(f[0]) {
		if t, ok := addrType(f[1]); ok {
			return []string{relativeTo(f[0], domain), t, f[1]}, false
		}
	}
	if len(f) >= 2 {
		if t, ok := addrType(f[0]); ok && !isImportType(f[1]) && !strings.EqualFold(f[1], "IN") && !isPlainNumber(f[1]) {
			return []string{relativeTo(f[1], domain), t, f[0]}, false
		}
	}
	return f, false
}

// zoneCSVField guards a field against spreadsheet formulas; "@" is the domain itself and stays as it is.
func zoneCSVField(v string) string {
	if v == "@" {
		return v
	}
	return csvField(v)
}

// domainCSVRows lists a domain's records for the CSV export: name, ttl, type, data. The data is the zone-file form of
// the record, so the file reads back through the importer.
func domainCSVRows(d config.LocalDomain) [][]string {
	var rows [][]string
	for _, h := range d.Records {
		rdata, ok := zoneRData(h)
		if !ok {
			continue
		}
		ttl := ""
		if h.TTL > 0 {
			ttl = strconv.Itoa(h.TTL)
		}
		host := domHostLabel(h.Host)
		if h.Disabled {
			host = "; disabled: " + host
		}
		rows = append(rows, []string{host, ttl, strings.ToUpper(h.Type), rdata})
	}
	return rows
}

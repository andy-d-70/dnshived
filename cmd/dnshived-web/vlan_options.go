package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"dnshived/internal/relayrender"
)

type vlanOptionKind int

const (
	vlanOptRaw vlanOptionKind = iota
	vlanOptText
	vlanOptAddrs
	vlanOptNumber
	vlanOptRoutes
)

var vlanOptionKinds = map[int]vlanOptionKind{
	19: vlanOptNumber, 23: vlanOptNumber, 28: vlanOptAddrs, 33: vlanOptAddrs, 40: vlanOptText, 41: vlanOptAddrs,
	44: vlanOptAddrs, 46: vlanOptNumber, 66: vlanOptText, 67: vlanOptText, 121: vlanOptRoutes, 150: vlanOptAddrs,
	252: vlanOptText,
}

// A value from the network goes into a configuration line, so only characters with no meaning there are written as text.
var vlanOptionTextRe = regexp.MustCompile(`^[A-Za-z0-9._:/~%@+=?&-]+$`)

func vlanOptionLabel(code int) string {
	switch code {
	case 33:
		return "Static routes (classful)"
	case 43:
		return "Vendor options"
	case 150:
		return "TFTP server addresses"
	}
	for _, o := range dhcpOptionCatalog {
		if o.Code == code {
			return o.Label
		}
	}
	return fmt.Sprintf("Option %d", code)
}

func vlanRoutes(b []byte) (display, value []string, ok bool) {
	for len(b) > 0 {
		bits := int(b[0])
		n := (bits + 7) / 8
		if bits > 32 || len(b) < 1+n+4 {
			return nil, nil, false
		}
		var dst [4]byte
		copy(dst[:], b[1:1+n])
		p := netip.PrefixFrom(netip.AddrFrom4(dst), bits).String()
		gw := netip.AddrFrom4([4]byte(b[1+n : 5+n])).String()
		display = append(display, p+" via "+gw)
		value = append(value, p, gw)
		b = b[5+n:]
	}
	return display, value, len(value) > 0
}

// vlanOptionValue gives an offered option as readable text and as the value to store. stored is empty when no form of
// it is served back as the offered bytes.
func vlanOptionValue(code int, raw []byte) (display, stored string) {
	display = vlanHex(raw)
	var candidates []string
	text := string(bytes.TrimRight(raw, "\x00"))
	want := raw
	switch vlanOptionKinds[code] {
	case vlanOptText:
		if text != "" && strings.IndexFunc(text, func(r rune) bool { return r < 0x20 || r > 0x7e || r == '"' }) < 0 {
			display = text
		}
		if vlanOptionTextRe.MatchString(text) {
			want = []byte(text)
			candidates = []string{text}
		}
	case vlanOptAddrs:
		if len(raw) > 0 && len(raw)%4 == 0 {
			display = optionAddrs(raw)
			candidates = []string{strings.ReplaceAll(display, ", ", ",")}
		}
	case vlanOptNumber:
		if len(raw) == 1 {
			display = strconv.Itoa(int(raw[0]))
			candidates = []string{display, display + "b"}
		}
	case vlanOptRoutes:
		if d, v, ok := vlanRoutes(raw); ok {
			display = strings.Join(d, ", ")
			candidates = []string{strings.Join(v, ",")}
		}
	}
	switch len(raw) {
	case 0:
		return "", ""
	case 1:
		candidates = append(candidates, strconv.Itoa(int(raw[0]))+"b")
	case 2:
		candidates = append(candidates, vlanHex(raw), strconv.Itoa(int(binary.BigEndian.Uint16(raw)))+"s")
	default:
		candidates = append(candidates, vlanHex(raw))
	}
	for _, c := range candidates {
		got, served, err := relayrender.DHCPOptionBytes(fmt.Sprintf("%d,%s", code, c))
		if err == nil && int(got) == code && bytes.Equal(served, want) {
			return display, c
		}
	}
	return display, ""
}

func (o vlanExtraOption) raw() []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(o.Hex, ":", ""))
	if err != nil || len(b) > 255 {
		return nil
	}
	return b
}

func (o vlanExtraOption) Label() string { return vlanOptionLabel(o.Code) }

func (o vlanExtraOption) Display() string {
	d, _ := vlanOptionValue(o.Code, o.raw())
	return d
}

func (o vlanExtraOption) Takeable() bool {
	_, s := vlanOptionValue(o.Code, o.raw())
	return s != ""
}

type vlanOptionRow struct{ Label, Value string }

// OtherOptions are the result card's rows beyond the fixed ones: every listed option, then whatever else was sent.
func (f vlanScopeForm) OtherOptions() []vlanOptionRow {
	listed := []int{28, 121, 66, 67, 44, 46, 19, 40, 41, 252}
	sent := map[int]string{}
	for _, e := range f.Extra {
		sent[e.Code] = e.Display()
	}
	var rows []vlanOptionRow
	for _, code := range listed {
		v, ok := sent[code]
		if !ok {
			v = "not sent"
		}
		rows = append(rows, vlanOptionRow{vlanOptionLabel(code), v})
		delete(sent, code)
	}
	for _, e := range f.Extra {
		if v, ok := sent[e.Code]; ok {
			rows = append(rows, vlanOptionRow{vlanOptionLabel(e.Code), v})
		}
	}
	return rows
}

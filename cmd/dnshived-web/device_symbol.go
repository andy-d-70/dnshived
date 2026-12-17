// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"html/template"
	"strings"
)

type deviceKind struct {
	name, paths string
	// vendors are lower-case parts of a registered owner's name.
	vendors []string
}

var deviceKinds = []deviceKind{
	{"audio device", `<path d="M4 9h4l5-5v16l-5-5H4z"/><path d="M16 9a4 4 0 010 6M19 6a8 8 0 010 12"/>`,
		[]string{"audinate", "sonos", "shure", "sennheiser", "yamaha"}},
	{"printer", `<path d="M7 8V3h10v5M7 17H4v-7h16v7h-3M7 14h10v7H7z"/>`,
		[]string{"brother industries", "kyocera", "lexmark", "ricoh", "seiko epson"}},
	{"phone", `<path d="M7 3h10v18H7zM11 18h2"/>`, []string{"yealink", "snom"}},
	{"network device", `<path d="M3 13h18v7H3zM7 17h.01M11 17h.01M12 13V8M8 5a6 6 0 018 0"/>`,
		[]string{"cisco", "ubiquiti", "netgear", "aruba", "routerboard", "mikrotik"}},
	{"computer", `<path d="M3 4h18v12H3zM8 20h8M12 16v4"/>`, []string{"dell", "lenovo", "intel corporate"}},
}

var unknownKind = deviceKind{name: "unknown kind of device", paths: `<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 114 2c-1 .7-1.5 1-1.5 2M12 17h.01"/>`}

// deviceSymbol is the icon for a vendor. It is only a hint: the vendor says who made the network interface.
func deviceSymbol(vendor string) template.HTML {
	kind := unknownKind
	v := strings.ToLower(vendor)
search:
	for _, k := range deviceKinds {
		for _, part := range k.vendors {
			if strings.HasPrefix(v, part) {
				kind = k
				break search
			}
		}
	}
	// Only constants from the tables above go into the markup.
	return template.HTML(`<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="vertical-align:-2px;margin-right:.35rem" role="img"><title>` +
		kind.name + `</title>` + kind.paths + `</svg>`)
}

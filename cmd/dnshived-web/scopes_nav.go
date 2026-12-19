// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "strings"

// scopesHeadHTML is the one head of the Scopes group's pages: title and the List, Topology and Defaults tabs.
func scopesHeadHTML(current string) string {
	return `<div class="pagehead"><h1>Scopes</h1></div>
` + tabLinksHTML([][2]string{{"/scopes", "List"}, {"/topology", "Topology"}, {"/scopes/options", "Defaults"}}, current)
}

// scopesCrumbHTML is the path line of a tool page below the scope list.
func scopesCrumbHTML(page string) string {
	return `<p class="dim crumb"><a href="/scopes">Scopes</a> &rsaquo; ` + page + `</p>`
}

func inScopesGroup(page string) bool {
	path, _, _ := strings.Cut(page, "?")
	path, _, _ = strings.Cut(path, "#")
	return path == "/topology" || path == "/scopes" || strings.HasPrefix(path, "/scopes/") || path == "/config/scopes"
}

var (
	scopesListHead     = scopesHeadHTML("/scopes")
	scopesTopologyHead = scopesHeadHTML("/topology")
	scopesDefaultsHead = scopesHeadHTML("/scopes/options")
)

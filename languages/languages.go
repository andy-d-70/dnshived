// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package languages holds the texts of the user interface. en.json is the master: it has every key, and it is the
// fallback for a key another language lacks.
package languages

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed *.json
var files embed.FS

const Default = "en"

var catalog = load()

func load() map[string]map[string]string {
	entries, err := files.ReadDir(".")
	if err != nil {
		panic(err)
	}
	all := make(map[string]map[string]string, len(entries))
	for _, e := range entries {
		b, err := files.ReadFile(e.Name())
		if err != nil {
			panic(err)
		}
		var texts map[string]string
		if err := json.Unmarshal(b, &texts); err != nil {
			panic(fmt.Sprintf("languages/%s: %v", e.Name(), err))
		}
		all[strings.TrimSuffix(e.Name(), ".json")] = texts
	}
	return all
}

// Has says whether there is a file for lang.
func Has(lang string) bool { _, ok := catalog[lang]; return ok }

// Codes lists the languages, the default first.
func Codes() []string {
	out := []string{Default}
	for code := range catalog {
		if code != Default {
			out = append(out, code)
		}
	}
	sort.Strings(out[1:])
	return out
}

// Keys returns the keys of one language.
func Keys(lang string) []string {
	out := make([]string, 0, len(catalog[lang]))
	for k := range catalog[lang] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Text returns the text for key in lang, else in English, else the key itself. With args it is a fmt format.
func Text(lang, key string, args ...any) string {
	s, ok := catalog[lang][key]
	if !ok {
		if s, ok = catalog[Default][key]; !ok {
			s = key
		}
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

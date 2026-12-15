// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"dnshived/languages"
)

const langCookie = "dnshived_lang"

type languageChoice struct{ Code, Name string }

func textFuncs(lang string) template.FuncMap {
	return template.FuncMap{
		"t":    func(key string, args ...any) string { return languages.Text(lang, key, args...) },
		"lang": func() string { return lang },
		"idle": func() int { return int(idleTimeout().Seconds()) },
		"languages": func() []languageChoice {
			var out []languageChoice
			for _, c := range languages.Codes() {
				out = append(out, languageChoice{c, languages.Text(c, "language.name")})
			}
			return out
		},
	}
}

func newTemplate(name string) *template.Template {
	return template.New(name).Funcs(textFuncs(languages.Default))
}

type localizedKey struct {
	t    *template.Template
	lang string
}

var localizedTemplates sync.Map

// tr is the text for key in the request's language, which withLanguage put into the response header.
func tr(w http.ResponseWriter, key string, args ...any) string {
	return languages.Text(w.Header().Get("Content-Language"), key, args...)
}

// localized is t with its texts in the request's language. Every language gets its own copy, so that t itself is
// never executed and stays copyable.
func localized(t *template.Template, w http.ResponseWriter) *template.Template {
	lang := w.Header().Get("Content-Language")
	if !languages.Has(lang) {
		lang = languages.Default
	}
	key := localizedKey{t, lang}
	if c, ok := localizedTemplates.Load(key); ok {
		return c.(*template.Template)
	}
	c, err := t.Clone()
	if err != nil {
		return t
	}
	got, _ := localizedTemplates.LoadOrStore(key, c.Funcs(textFuncs(lang)))
	return got.(*template.Template)
}

func withLanguage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := languages.Default
		if c, err := r.Cookie(langCookie); err == nil && languages.Has(c.Value) {
			lang = c.Value
		}
		w.Header().Set("Content-Language", lang)
		next.ServeHTTP(w, r)
	})
}

// handleLanguage remembers the chosen language in this browser and returns to the page it was chosen on.
func handleLanguage(w http.ResponseWriter, r *http.Request) {
	if lang := r.URL.Query().Get("lang"); languages.Has(lang) {
		http.SetCookie(w, &http.Cookie{
			Name: langCookie, Value: lang, Path: "/", MaxAge: 365 * 24 * 3600,
			HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
		})
	}
	next := r.URL.Query().Get("next")
	if ref, err := url.Parse(r.Referer()); next == "" && err == nil && ref.Host == r.Host {
		next = ref.RequestURI()
	}
	if !isSafeReturnPath(next) {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

var navTmpl = template.Must(newTemplate("nav").Parse(navHTML))

// navFor is the menu for pages that are written without a template.
func navFor(w http.ResponseWriter) string {
	var b strings.Builder
	if err := localized(navTmpl, w).Execute(&b, nil); err != nil {
		log.Printf("[ERROR] render menu: %v", err)
	}
	return b.String()
}

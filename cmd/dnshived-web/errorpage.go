// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"html/template"
	"net/http"
	"strings"
)

var errorPageTmpl = template.Must(newTemplate("error").Parse(`<!doctype html>
<title>dnshived-web — error</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>{{.Title}}</h1></div>
<section class="card pend-card" style="max-width:52rem">
<p class="crit" style="white-space:pre-wrap;overflow-wrap:anywhere;margin-top:0">{{.Message}}</p>
<p class="form-actions" style="margin-bottom:0"><a href="/" class="btn-cancel">Overview</a><button type="button" class="btn-primary" onclick="history.back()">Back</button></p>
</section>
`))

const errorPageMaxMessage = 64 << 10

// withErrorPages shows the plain-text errors of http.Error inside the normal page when a browser navigates to them.
func withErrorPages(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isDocumentRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		ew := &errorPageWriter{ResponseWriter: w}
		next.ServeHTTP(ew, r)
		ew.finish()
	})
}

func isDocumentRequest(r *http.Request) bool {
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

type errorPageWriter struct {
	http.ResponseWriter
	wrote   bool
	status  int
	message []byte
}

func (e *errorPageWriter) WriteHeader(code int) {
	if e.wrote || code < 200 {
		e.ResponseWriter.WriteHeader(code)
		return
	}
	e.wrote = true
	if code >= 400 && code != http.StatusUnauthorized && strings.HasPrefix(e.Header().Get("Content-Type"), "text/plain") {
		e.status = code
		return
	}
	e.ResponseWriter.WriteHeader(code)
}

func (e *errorPageWriter) Write(b []byte) (int, error) {
	if !e.wrote {
		e.wrote = true
	}
	if e.status == 0 {
		return e.ResponseWriter.Write(b)
	}
	if room := errorPageMaxMessage - len(e.message); room > 0 {
		e.message = append(e.message, b[:min(room, len(b))]...)
	}
	return len(b), nil
}

func (e *errorPageWriter) Flush() {
	if e.status != 0 {
		return
	}
	if f, ok := e.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (e *errorPageWriter) Unwrap() http.ResponseWriter { return e.ResponseWriter }

func (e *errorPageWriter) finish() {
	if e.status == 0 {
		return
	}
	h := e.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	e.ResponseWriter.WriteHeader(e.status)
	renderTemplate(e.ResponseWriter, errorPageTmpl, struct{ Title, Message string }{errorTitle(e.status), strings.TrimSpace(string(e.message))}, "error")
}

func errorTitle(status int) string {
	switch {
	case status == http.StatusForbidden:
		return "Not allowed"
	case status == http.StatusNotFound:
		return "Not found"
	case status >= 500:
		return "Something went wrong"
	default:
		return "That did not work"
	}
}

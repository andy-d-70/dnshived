// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/passpolicy"
	"dnshived/internal/webauth"
)

const (
	sessionCookieName = "dnshived_session"
	sessionIdle       = webauth.DefaultIdleMinutes * time.Minute
	sessionMax        = 12 * time.Hour
	// sessionRefresh bounds how often a sliding session cookie is re-issued.
	sessionRefresh = time.Minute
)

// sessionClaims is the signed content of a session cookie. The cookie
// carries no secret: it names the user and is valid only while the user's
// session epoch is unchanged.
type sessionClaims struct {
	User   string `json:"u"`
	Epoch  int64  `json:"e"`
	Issued int64  `json:"i"`
	Seen   int64  `json:"s"`
}

func signSession(key []byte, c sessionClaims) string {
	payload, _ := json.Marshal(c)
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(payload) + "." + enc.EncodeToString(mac.Sum(nil))
}

func parseSession(key []byte, value string, now time.Time, idle time.Duration) (sessionClaims, bool) {
	if len(key) == 0 {
		return sessionClaims{}, false
	}
	payloadPart, sigPart, ok := strings.Cut(value, ".")
	if !ok {
		return sessionClaims{}, false
	}
	enc := base64.RawURLEncoding
	payload, err1 := enc.DecodeString(payloadPart)
	sig, err2 := enc.DecodeString(sigPart)
	if err1 != nil || err2 != nil {
		return sessionClaims{}, false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return sessionClaims{}, false
	}
	var c sessionClaims
	if json.Unmarshal(payload, &c) != nil || c.User == "" {
		return sessionClaims{}, false
	}
	issued, seen := time.Unix(c.Issued, 0), time.Unix(c.Seen, 0)
	if now.Sub(issued) > sessionMax || now.Sub(seen) > idle || seen.After(now.Add(time.Minute)) {
		return sessionClaims{}, false
	}
	return c, true
}

// sessionUser resolves a session cookie to the current user record.
func sessionUser(store *webauth.Store, value string, now time.Time) (webauth.User, sessionClaims, bool) {
	c, ok := parseSession(store.SessionKeyBytes(), value, now, store.IdleTimeout())
	if !ok {
		return webauth.User{}, c, false
	}
	u, found := store.Lookup(c.User)
	if !found || u.Disabled || u.SessionEpoch != c.Epoch {
		return webauth.User{}, c, false
	}
	return u, c, true
}

// sessionRefusal says why sessionUser turned a cookie down.
func sessionRefusal(store *webauth.Store, value string, now time.Time) string {
	c, ok := parseSession(store.SessionKeyBytes(), value, now, store.IdleTimeout())
	if !ok {
		return "the session cookie does not verify, has expired or is dated in the future"
	}
	u, found := store.Lookup(c.User)
	switch {
	case !found:
		return "the user no longer exists"
	case u.Disabled:
		return "the user is disabled"
	}
	return "the user's sessions were ended (password or role change)"
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: value, Path: "/",
		MaxAge: int(sessionMax.Seconds()), HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
}

// authenticate accepts a session cookie, or HTTP Basic credentials sent
// unprompted by scripts; a browser without a session goes to /login.
func authenticate(store *webauth.Store, next http.HandlerFunc) http.HandlerFunc {
	return authenticateAs(store, true, next)
}

// authenticateAs is authenticate; only a request that is activity renews the session.
func authenticateAs(store *webauth.Store, activity bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		if ck, err := r.Cookie(sessionCookieName); err == nil {
			if user, claims, ok := sessionUser(store, ck.Value, now); ok {
				if activity && !backgroundFetch(r) && now.Sub(time.Unix(claims.Seen, 0)) > sessionRefresh {
					claims.Seen = now.Unix()
					setSessionCookie(w, r, signSession(store.SessionKeyBytes(), claims))
				}
				next(w, r.WithContext(context.WithValue(r.Context(), userContextKey{}, user)))
				return
			}
		}
		if _, _, ok := r.BasicAuth(); ok {
			basicAuth(store, next)(w, r)
			return
		}
		// A refused change by a logged-in browser is worth a line: the operator only sees "login required".
		if ck, err := r.Cookie(sessionCookieName); err == nil && r.Method == http.MethodPost {
			log.Printf("[WEB:SESSION] %s refused: %s", r.URL.Path, sessionRefusal(store, ck.Value, now))
		}
		loginRequired(w, r)
	}
}

func loginRequired(w http.ResponseWriter, r *http.Request) {
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasPrefix(r.URL.Path, "/api/") {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	http.Error(w, "login required", http.StatusUnauthorized)
}

type loginData struct {
	Next    string
	User    string
	Error   string
	Notice  string
	CanMail bool
}

var loginTmpl = template.Must(newTemplate("login").Parse(`<!doctype html>
<title>{{t "login.pagetitle"}}</title>
` + styleHTML + `
<h1>dnshived</h1>
<div style="max-width:24rem">
{{if .Notice}}<p class="ok">{{.Notice}}</p>{{end}}
{{if .Error}}<p class="crit">{{.Error}}</p>{{end}}
<form method="post" action="/login">
<input type="hidden" name="next" value="{{.Next}}">
<p><label>{{t "login.user"}}<br><input name="username" value="{{.User}}" autocomplete="username" autofocus required style="width:100%"></label></p>
<p><label>{{t "login.password"}}<br><input type="password" name="password" autocomplete="current-password" required style="width:100%"></label></p>
<p><button type="submit" class="btn-success">{{t "login.submit"}}</button></p>
</form>
{{if .CanMail}}<p class="dim"><a href="/forgot">{{t "login.forgot"}}</a></p>{{else}}<p class="dim" title="{{t "login.forgot.title"}}">{{t "login.forgot.ask"}}</p>{{end}}
<p class="dim">{{range $i, $l := languages}}{{if $i}} · {{end}}{{if eq $l.Code lang}}{{$l.Name}}{{else}}<a href="/language?lang={{$l.Code}}&amp;next=/login">{{$l.Name}}</a>{{end}}{{end}}</p>
</div>
<script>try{localStorage.removeItem('dnshived-active')}catch(e){}</script>
`))

func safeNext(next string) string {
	if isSafeReturnPath(next) && !strings.HasPrefix(next, "/login") && !strings.HasPrefix(next, "/logout") {
		return next
	}
	return "/"
}

func mailConfigured(store *webauth.Store) bool {
	smtp, _ := store.MailSettings()
	return smtp.Host != "" && smtp.From != ""
}

func handleLoginGet(store *webauth.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next := safeNext(r.URL.Query().Get("next"))
		if ck, err := r.Cookie(sessionCookieName); err == nil {
			if _, _, ok := sessionUser(store, ck.Value, time.Now()); ok {
				http.Redirect(w, r, next, http.StatusSeeOther)
				return
			}
		}
		data := loginData{Next: next, CanMail: mailConfigured(store)}
		switch r.URL.Query().Get("msg") {
		case "logout":
			data.Notice = tr(w, "login.loggedout")
		case "idle":
			data.Notice = tr(w, "login.idle", int(store.IdleTimeout()/time.Minute))
		case "reset":
			data.Notice = tr(w, "login.reset")
		case "expired":
			data.Notice = tr(w, "login.expired")
		}
		renderTemplate(w, loginTmpl, data, "login")
	}
}

// loginWaitsForSync says whether logins must still wait for the first
// comparison of the users with the other cores after a start. Set by main;
// the default never waits.
var loginWaitsForSync = func() bool { return false }

func handleLoginPost(store *webauth.Store, ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next := safeNext(r.FormValue("next"))
		name := strings.TrimSpace(r.FormValue("username"))
		data := loginData{Next: next, User: name, CanMail: mailConfigured(store)}
		if loginWaitsForSync() {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			data.Error = tr(w, "login.starting")
			renderTemplate(w, loginTmpl, data, "login")
			return
		}
		client := clientAddr(r)
		user, res := verifyFresh(store.Verify, name, r.FormValue("password"), client)
		switch res {
		case verifyLimited:
			if wait := loginLimiter.retryAfter(client, time.Now()); wait > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			}
			w.WriteHeader(http.StatusTooManyRequests)
			data.Error = tr(w, "login.limited")
			renderTemplate(w, loginTmpl, data, "login")
			return
		case verifyBad:
			log.Printf("[AUTH] failed login for %q from %s", name, client)
			auditAll(ref.Load(), name, "login.failed", "failed web-UI login from "+client)
			w.WriteHeader(http.StatusUnauthorized)
			data.Error = tr(w, "login.wrong")
			renderTemplate(w, loginTmpl, data, "login")
			return
		}
		now := time.Now()
		setSessionCookie(w, r, signSession(store.SessionKeyBytes(), sessionClaims{
			User: user.Name, Epoch: user.SessionEpoch, Issued: now.Unix(), Seen: now.Unix(),
		}))
		log.Printf("[AUTH] %s logged in from %s", user.Name, client)
		if problems := passpolicy.Check(r.FormValue("password"), policyContext(store, user.Name, user.Email)); len(problems) > 0 {
			log.Printf("[AUTH] %s logged in with a password that does not meet the password policy (it %s); it keeps working until it is changed", user.Name, strings.Join(problems, ", "))
			next = "/password?weak=1&next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	}
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	clearSessionCookie(w, r)
	to := "/login?msg=logout"
	if r.FormValue("reason") == "idle" {
		to = "/login?msg=idle&next=" + url.QueryEscape(safeNext(r.FormValue("next")))
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// auditAll records one event in the background: on the first core that keeps the shared audit log (the cores copy
// it to each other), and on every older core before it, which keeps only its own file.
func auditAll(cfg *WebConfig, actor, action, summary string) {
	nodes := nodesIncludingSelf(cfg)
	go func() {
		for _, n := range nodes {
			replicated, err := pushAudit(n, actor, action, summary)
			if err != nil {
				log.Printf("[AUDIT] %s on %s: %v", action, n.Name, err)
				continue
			}
			if replicated {
				return
			}
		}
	}()
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"dnshived/internal/activation"
	"dnshived/internal/agent"
	"dnshived/internal/auth"
	"dnshived/internal/config"
	"dnshived/internal/loglevel"
)

// tokenListDoc holds what the cores agreed about API tokens: names, roles, expiry and keyed hashes of the added and
// the revoked ones, and a keyed hash of the backup password. No value ever enters the journal.
const tokenListDoc = "token-list"

func emptyTokenList() any {
	return map[string]any{"added": map[string]any{}, "revoked": map[string]any{}}
}

// revokedHere is the list this core last applied, consulted when it picks a token of its own to call another core.
var revokedHere atomic.Pointer[appliedList]

type appliedList struct {
	revoked map[string]bool
	psk     string
}

func keyedHash(psk, label, value string) string {
	m := hmac.New(sha256.New, []byte(psk))
	m.Write([]byte(label + "\x00" + value))
	return hex.EncodeToString(m.Sum(nil))
}

func tokenHash(psk, token string) string { return keyedHash(psk, "dnshived-token", token) }

// listKey marks the cluster key a list was made with: its hashes mean nothing under another one.
func listKey(psk string) string { return keyedHash(psk, "dnshived-list-key", "") }

// underKey returns doc, or an empty list when it was made with another cluster key.
func underKey(doc map[string]any, psk string) map[string]any {
	if key, _ := doc["key"].(string); key == listKey(psk) {
		return doc
	}
	return map[string]any{}
}

// clusterReadToken lets a core read from another one without an API token, see auth.SetPeer.
func clusterReadToken(psk string) string {
	if psk == "" {
		return ""
	}
	return keyedHash(psk, "dnshived-cluster-read", "")
}

// usableTokens drops the revoked tokens. When none is left, the cluster key login stands in.
func usableTokens(tokens []config.APIToken) []config.APIToken {
	l := revokedHere.Load()
	if l == nil || len(tokens) == 0 {
		return tokens
	}
	out := slices.DeleteFunc(slices.Clone(tokens), func(t config.APIToken) bool { return l.revoked[tokenHash(l.psk, t.Token)] })
	if len(out) == 0 {
		return []config.APIToken{{Name: "cluster", Role: "readonly", Token: clusterReadToken(l.psk)}}
	}
	return out
}

// revokeWait is how long a core with a change of its own still to commit goes on accepting a removed token it holds:
// the commit reaches the cores one after the other, and whoever sends it may be using the very token it replaces.
const revokeWait = 5 * time.Minute

// differsAfter is how long this core's file must differ before it is reported.
const differsAfter = 2 * time.Minute

// deferRevocations takes such tokens off list and reports whether it did. seen keeps when this core first learned of
// each revocation.
func deferRevocations(list *auth.List, own []config.APIToken, commitWaiting bool, seen map[string]time.Time, now time.Time) (deferred bool) {
	for hash := range list.Revoked {
		if _, ok := seen[hash]; !ok {
			seen[hash] = now
		}
	}
	if !commitWaiting {
		return false
	}
	for _, t := range own {
		if hash := list.Hash(t.Token); list.Revoked[hash] && now.Sub(seen[hash]) < revokeWait {
			delete(list.Revoked, hash)
			deferred = true
		}
	}
	return deferred
}

// allReachableRun is activation without the cores that are away: the list matters most exactly then.
func allReachableRun(res activation.Result) bool {
	return res.Members > 0 && !slices.ContainsFunc(res.Blocking, func(b activation.Blocker) bool { return b.Reason != "not reachable" })
}

// tokenListAfter is doc after this core's tokens or backup password changed from before to after; changed is false
// when neither did. A revoked token stays revoked, so a core with an old file cannot bring it back.
func tokenListAfter(doc map[string]any, before, after *config.Cluster) (next map[string]any, changed bool) {
	psk := after.PSK
	doc = underKey(doc, psk)
	added, _ := doc["added"].(map[string]any)
	revoked, _ := doc["revoked"].(map[string]any)
	added, revoked = maps.Clone(added), maps.Clone(revoked)
	if added == nil {
		added = map[string]any{}
	}
	if revoked == nil {
		revoked = map[string]any{}
	}
	had := map[string]config.APIToken{}
	for _, t := range before.APITokens {
		had[t.Token] = t
	}
	for _, t := range after.APITokens {
		old, ok := had[t.Token]
		delete(had, t.Token)
		hash := tokenHash(psk, t.Token)
		if (ok && old == t) || revoked[hash] != nil {
			continue
		}
		added[hash] = map[string]any{"name": t.Name, "role": t.Role, "expires": t.Expires}
		changed = true
	}
	for value := range had {
		hash := tokenHash(psk, value)
		delete(added, hash)
		revoked[hash] = true
		changed = true
	}
	next = map[string]any{"key": listKey(psk), "added": added, "revoked": revoked}
	if v, ok := doc["backup"]; ok {
		next["backup"] = v
	}
	if before.BackupPassword != after.BackupPassword {
		next["backup"] = keyedHash(psk, "dnshived-backup", after.BackupPassword)
		changed = true
	}
	return next, changed
}

// tokenChange is one change of the tokens or backup password, with only the fields the list needs.
type tokenChange struct{ before, after *config.Cluster }

func tokenFields(c *config.Cluster) *config.Cluster {
	return &config.Cluster{PSK: c.PSK, APITokens: slices.Clone(c.APITokens), BackupPassword: c.BackupPassword}
}

// shareRetry is how often a change that could not be written is tried again.
const shareRetry = time.Minute

// shareTokensLocked puts a change of this core's tokens or backup password on the list. The caller holds cfgWriteMu.
func (j *cfgJournalRuntime) shareTokensLocked(before, after *config.Cluster) {
	if j.tokenListGate == nil || after.PSK == "" {
		return
	}
	if _, changed := tokenListAfter(nil, before, after); !changed {
		return
	}
	j.unshared = append(j.unshared, tokenChange{tokenFields(before), tokenFields(after)})
	j.sharedTried = time.Time{}
	j.applyTokenListLocked()
}

// writeTokenChangesLocked writes the waiting changes in order. After the commit nothing is left to save again, so a
// change that cannot be written now is kept and tried again. The caller holds cfgWriteMu.
func (j *cfgJournalRuntime) writeTokenChangesLocked(cur *config.Cluster) {
	if len(j.unshared) == 0 || time.Since(j.sharedTried) < shareRetry {
		return
	}
	j.sharedTried = time.Now()
	for len(j.unshared) > 0 {
		c := j.unshared[0]
		if c.after.BackupPassword != cur.BackupPassword {
			c.before.BackupPassword = c.after.BackupPassword // a later change replaced it
		}
		tree, _, err := j.readDocLocked(tokenListDoc, j.tokenListDoc)
		if err != nil {
			loglevel.Warnf("[AUTH:LIST] cannot read the token list: %v", err)
			return
		}
		doc, _ := tree.(map[string]any)
		if next, changed := tokenListAfter(doc, c.before, c.after); changed {
			if !j.tokenListGate() {
				loglevel.InfoOnChange("token-share", "older", "[AUTH:LIST] the change of tokens or backup password waits for every reachable core to be updated")
				return
			}
			if err := j.proposeDoc(tokenListDoc, doc, next, "system: API tokens"); err != nil {
				loglevel.WarnOnChange("token-share", err.Error(), "[AUTH:LIST] the change of tokens or backup password is not shared yet: %v", err)
				return
			}
		}
		j.unshared = j.unshared[1:]
	}
}

// reportUnsharedLocked keeps the health finding for changes not written yet. The caller holds cfgWriteMu.
func (j *cfgJournalRuntime) reportUnsharedLocked() {
	if j.ag == nil {
		return
	}
	if len(j.unshared) == 0 {
		j.ag.SetFinding("tokens-unshared", nil)
		return
	}
	j.ag.SetFinding("tokens-unshared", &agent.PlaneHealth{What: "tokens_unshared",
		Detail: "a change of API tokens or the backup password made on this core is not shared yet"})
}

// parseTokenList reads the document; differs names what own's file does not match.
func parseTokenList(doc map[string]any, own *config.Cluster) (list *auth.List, differs []string) {
	psk := own.PSK
	doc = underKey(doc, psk)
	list = &auth.List{Added: map[string]config.APIToken{}, Revoked: map[string]bool{}, Hash: func(t string) string { return tokenHash(psk, t) }}
	revoked, _ := doc["revoked"].(map[string]any)
	for hash := range revoked {
		list.Revoked[hash] = true
	}
	held := map[string]bool{}
	for _, t := range own.APITokens {
		hash := tokenHash(psk, t.Token)
		held[hash] = true
		if list.Revoked[hash] {
			differs = append(differs, "removed token "+t.Name+" still in its file")
		}
	}
	added, _ := doc["added"].(map[string]any)
	for _, hash := range slices.Sorted(maps.Keys(added)) {
		e, _ := added[hash].(map[string]any)
		name, _ := e["name"].(string)
		role, _ := e["role"].(string)
		expires, _ := e["expires"].(string)
		list.Added[hash] = config.APIToken{Name: name, Role: role, Expires: expires}
		if !held[hash] {
			differs = append(differs, "token "+name+" missing in its file")
		}
	}
	if want, _ := doc["backup"].(string); want != "" && want != keyedHash(psk, "dnshived-backup", own.BackupPassword) {
		differs = append(differs, "another backup password")
	}
	return list, differs
}

// applyTokenListLocked makes the API accept and refuse what the list says and reports a file that differs. The caller
// holds cfgWriteMu.
func (j *cfgJournalRuntime) applyTokenListLocked() {
	cur := currentConfig.Load()
	if j.liveConfig != nil {
		cur = j.liveConfig()
	}
	if cur == nil || cur.PSK == "" || j.authMw == nil {
		return
	}
	j.writeTokenChangesLocked(cur)
	j.reportUnsharedLocked()
	tree, _, err := j.readDocLocked(tokenListDoc, j.tokenListDoc)
	if err != nil {
		return
	}
	doc, _ := tree.(map[string]any)
	list, differs := parseTokenList(doc, cur)
	_, commitWaiting, _ := loadCandidateConfig(j.dataDir)
	if j.revokedSeen == nil {
		j.revokedSeen = map[string]time.Time{}
	}
	if deferRevocations(list, cur.APITokens, commitWaiting, j.revokedSeen, time.Now()) {
		differs = nil // its own commit is still to come
	}
	j.authMw.SetList(list)
	revokedHere.Store(&appliedList{revoked: list.Revoked, psk: cur.PSK})
	if j.ag == nil {
		return
	}
	if len(differs) == 0 {
		j.differsSince = time.Time{}
	} else if j.differsSince.IsZero() {
		j.differsSince = time.Now()
	}
	// A commit reaches the cores one after the other: only a difference that lasts is one.
	if len(differs) == 0 || time.Since(j.differsSince) < differsAfter {
		j.ag.SetFinding("tokens", nil)
		return
	}
	detail := strings.Join(differs, ", ")
	loglevel.WarnOnChange("token-list", detail, "[AUTH:LIST] this core's own file differs from the cluster: %s", detail)
	j.ag.SetFinding("tokens", &agent.PlaneHealth{What: "tokens_differ", Detail: detail})
}

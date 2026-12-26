// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"dnshived/internal/config"
)

// When a commit changes the admin token the web interface itself uses, every web instance has to take the new value,
// or the cores refuse it from then on. The committing instance takes it and hands it to the others, authenticated
// with the value they still have, until each one answered.

const (
	tokenHandoverPath  = "/internal/token/adopt"
	tokenHandoverEvery = 30 * time.Second
)

type tokenHandover struct {
	Addr string `json:"addr"`
	// Auth is the token that instance still has.
	Auth string `json:"auth"`
}

// replacementToken is the staged value of the live token whose value is cur, "" if cur is not replaced.
func replacementToken(live, staged []config.APIToken, cur string) string {
	i := slices.IndexFunc(live, func(t config.APIToken) bool { return t.Token == cur })
	if i < 0 {
		return ""
	}
	for _, t := range staged {
		if t.Name == live[i].Name && t.Token != cur {
			return t.Token
		}
	}
	return ""
}

// stagedWebToken reads, before a commit, the value the web's own token is about to get.
func stagedWebToken(cfg *WebConfig, nodes []NodeConfig) (old, next string) {
	old = nodesSharedToken(cfg)
	for _, n := range nodes {
		live, err := fetchConfig(n)
		if err != nil {
			continue
		}
		staged, exists, err := fetchCandidate(n)
		if err != nil || !exists {
			continue
		}
		return old, replacementToken(live.APITokens, staged.APITokens, old)
	}
	return old, ""
}

// withWebToken returns cfg with every use of old replaced by next.
func withWebToken(cfg *WebConfig, old, next string) *WebConfig {
	out := *cfg
	if out.SelfAdminToken == old {
		out.SelfAdminToken = next
	}
	out.Nodes = slices.Clone(cfg.Nodes)
	for i := range out.Nodes {
		if out.Nodes[i].AdminToken == old {
			out.Nodes[i].AdminToken = next
		}
	}
	if c := cfg.CoordinatorNode; c != nil && c.AdminToken == old {
		moved := *c
		moved.AdminToken = next
		out.CoordinatorNode = &moved
	}
	return &out
}

// updateWebConfig saves a change of web.json, starting over when another writer was faster.
func updateWebConfig(ref *configRef, cfgPath string, change func(*WebConfig) *WebConfig) error {
	for range 5 {
		cur := ref.Load()
		next := change(cur)
		if err := saveWebConfig(cfgPath, next); err != nil {
			return fmt.Errorf("save web.json: %w", err)
		}
		if ref.CompareAndSwap(cur, next) {
			return nil
		}
	}
	return fmt.Errorf("web.json kept changing")
}

// adoptWebToken takes next once a core that committed accepts it.
func adoptWebToken(ref *configRef, cfgPath, old, next string, done []NodeConfig) {
	if next == "" || !slices.ContainsFunc(done, func(n NodeConfig) bool {
		n.AdminToken = next
		_, err := fetchConfigWithClient(httpClient, n)
		return err == nil
	}) {
		return
	}
	err := updateWebConfig(ref, cfgPath, func(cur *WebConfig) *WebConfig {
		out := withWebToken(cur, old, next)
		out.TokenHandover = slices.Clone(cur.TokenHandover)
		for _, n := range siblingNodes(cur) {
			if !slices.ContainsFunc(out.TokenHandover, func(h tokenHandover) bool { return h.Addr == n.Addr }) {
				out.TokenHandover = append(out.TokenHandover, tokenHandover{Addr: n.Addr, Auth: old})
			}
		}
		return out
	})
	if err != nil {
		log.Printf("[WEB:TOKEN] the admin token changed but could not be saved: %v", err)
		return
	}
	log.Printf("[WEB:TOKEN] the admin token the web interface uses changed; taken over")
	sendTokenHandovers(ref, cfgPath)
}

// sendTokenHandovers tries every instance still waiting for the current token.
func sendTokenHandovers(ref *configRef, cfgPath string) {
	cfg := ref.Load()
	cur := nodesSharedToken(cfg)
	for _, h := range cfg.TokenHandover {
		err := postTokenHandover(cfg, h.Addr, h.Auth, cur)
		if err != nil {
			// It may have the new value already, from an earlier try whose answer was lost.
			err = postTokenHandover(cfg, h.Addr, cur, cur)
		}
		if err != nil {
			log.Printf("[WEB:TOKEN] %s has not taken the new admin token yet: %v", h.Addr, err)
			continue
		}
		if err := updateWebConfig(ref, cfgPath, func(c *WebConfig) *WebConfig {
			out := *c
			out.TokenHandover = slices.DeleteFunc(slices.Clone(c.TokenHandover), func(e tokenHandover) bool { return e == h })
			return &out
		}); err != nil {
			log.Printf("[WEB:TOKEN] %v", err)
		}
	}
}

func postTokenHandover(cfg *WebConfig, addr, auth, token string) error {
	url := siblingWebURL(NodeConfig{Addr: addr}, cfg) + tokenHandoverPath
	if !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("%s is not TLS, a token only travels over TLS", addr)
	}
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+auth)
	resp, err := siblingClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", resp.Status)
	}
	return nil
}

func runTokenHandover(ctx context.Context, ref *configRef, cfgPath string) {
	tick := time.NewTicker(tokenHandoverEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			sendTokenHandovers(ref, cfgPath)
		}
	}
}

func applyTokenHandoverHandler(cfgPath string, ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := ref.Load()
		if !checkSharedToken(cfg, r) {
			writeJSONWeb(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing token"})
			return
		}
		var req struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || len(req.Token) < minReplicationTokenLen {
			writeJSONWeb(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
			return
		}
		old := nodesSharedToken(cfg)
		if req.Token != old {
			if err := updateWebConfig(ref, cfgPath, func(c *WebConfig) *WebConfig { return withWebToken(c, old, req.Token) }); err != nil {
				writeJSONWeb(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			log.Printf("[WEB:TOKEN] took the changed admin token from another web instance")
		}
		writeJSONWeb(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

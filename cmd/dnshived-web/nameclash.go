// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"dnshived/internal/config"
)

func localDomain(c config.Cluster) string {
	if len(c.LocalDomains) == 0 {
		return ""
	}
	return strings.ToLower(strings.Trim(c.LocalDomains[0].Name, "."))
}

// fullName is how two spellings of one name compare: lower case, without the final dot, under domain when bare.
func fullName(n, domain string) string {
	n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
	if n != "" && domain != "" && !strings.Contains(n, ".") {
		n += "." + domain
	}
	return n
}

// newNames are those of names the device with mac does not have yet. Only these are checked, so an entry that
// already shares a name can still be edited.
func newNames(c config.Cluster, mac string, names []string) []string {
	domain := localDomain(c)
	own := map[string]bool{}
	for _, sc := range c.Scopes {
		for _, r := range sc.Reservations {
			if strings.EqualFold(r.MAC, mac) {
				for _, n := range r.DNSNames() {
					own[fullName(n, domain)] = true
				}
			}
		}
	}
	for _, r := range c.Shelf() {
		if strings.EqualFold(r.MAC, mac) {
			for _, n := range r.Names {
				own[fullName(n, domain)] = true
			}
		}
	}
	var out []string
	for _, n := range names {
		if f := fullName(n, domain); f != "" && !own[f] && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// usedNames is every full name the configuration answers to for something other than the device mac, and by whom.
// view carries the whole shelf.
func usedNames(c config.Cluster, mac string) map[string]string {
	domain := localDomain(c)
	used := map[string]string{}
	add := func(n, who string) {
		if f := fullName(n, domain); used[f] == "" {
			used[f] = who
		}
	}
	for _, scope := range slices.Sorted(maps.Keys(c.Scopes)) {
		sc := c.Scopes[scope]
		for _, r := range sc.Reservations {
			if !strings.EqualFold(r.MAC, mac) {
				for _, n := range r.DNSNames() {
					add(n, "the reservation of "+r.MAC+" in scope "+scope)
				}
			}
		}
		for _, r := range sc.DNSRecords {
			add(r.Name, "a DNS record of scope "+scope)
		}
	}
	for _, r := range c.Shelf() {
		if !strings.EqualFold(r.MAC, mac) {
			for _, n := range r.Names {
				add(n, "the shelf entry of "+r.MAC)
			}
		}
	}
	records := slices.Concat(c.GlobalDNSRecords, config.ExpandedLocalDomainRecords(c.LocalDomains), config.DisabledLocalDomainRecords(c.LocalDomains))
	for _, r := range records {
		add(r.Name, "a DNS record")
	}
	return used
}

// configNameUse says who else already answers to one of the full names.
func configNameUse(c config.Cluster, mac string, names []string) (name, by string) {
	used := usedNames(c, mac)
	for _, n := range names {
		if who := used[n]; who != "" {
			return n, who
		}
	}
	return "", ""
}

const (
	storePageSize = 200
	storeMaxPages = 50
)

type storeNamePage struct {
	Total int `json:"total"`
	Items []struct {
		Label   string   `json:"label"`
		Domains []string `json:"domains"`
		Owner   string   `json:"owner"`
	} `json:"items"`
}

// storeNameUse searches the DNS store of the first core that answers. A daemon without the store answers its start page.
func storeNameUse(nodes []NodeConfig, domain, name string) (bool, error) {
	label, _, _ := strings.Cut(name, ".")
	var last error
next:
	for _, n := range nodes {
		for _, kind := range []string{"hosts", "records"} {
			for page := 0; ; page++ {
				var resp storeNamePage
				status, err := doGet(httpClient, n, fmt.Sprintf("/api/v1/dnsstore/%s?q=%s&exact=1&limit=%d&offset=%d", kind, url.QueryEscape(label), storePageSize, page*storePageSize), &resp)
				if status == http.StatusNotFound || (status == http.StatusOK && err != nil) {
					return false, nil
				}
				if err == nil && status != http.StatusOK {
					err = fmt.Errorf("answered %d", status)
				}
				if err != nil {
					last = fmt.Errorf("%s: %w", n.Name, err)
					continue next
				}
				for _, it := range resp.Items {
					if it.Owner != "" && fullName(it.Owner, domain) == name {
						return true, nil
					}
					for _, d := range it.Domains {
						if fullName(it.Label+"."+strings.TrimSuffix(d, "."), domain) == name {
							return true, nil
						}
					}
					if len(it.Domains) == 0 && it.Label != "" && fullName(it.Label, domain) == name {
						return true, nil
					}
				}
				if (page+1)*storePageSize >= resp.Total {
					break
				}
				if page+1 == storeMaxPages {
					return false, fmt.Errorf("too many records match %q to check them all", label)
				}
			}
		}
		return false, nil
	}
	if last != nil {
		return false, fmt.Errorf("the DNS records could not be checked: %w", last)
	}
	return false, nil
}

// refuseTakenNames answers the request when one of the names the device with mac would get is in use. view is the
// configuration with the whole shelf.
func refuseTakenNames(w http.ResponseWriter, nodes []NodeConfig, view config.Cluster, mac string, names []string) bool {
	fresh := newNames(view, mac, names)
	if len(fresh) == 0 {
		return false
	}
	drafted := draftNames(localDomain(view))
	for _, n := range fresh {
		if who := drafted[n]; who != "" {
			http.Error(w, fmt.Sprintf("not saved: the name %s is already used by %s", n, who), http.StatusConflict)
			return true
		}
	}
	if name, by := configNameUse(view, mac, fresh); name != "" {
		http.Error(w, fmt.Sprintf("not saved: the name %s is already used by %s", name, by), http.StatusConflict)
		return true
	}
	domain := localDomain(view)
	for _, name := range fresh {
		used, err := storeNameUse(nodes, domain, name)
		if err != nil {
			http.Error(w, "not saved: "+err.Error(), http.StatusBadGateway)
			return true
		}
		if used {
			http.Error(w, fmt.Sprintf("not saved: the name %s is already used by a DNS record", name), http.StatusConflict)
			return true
		}
	}
	return false
}

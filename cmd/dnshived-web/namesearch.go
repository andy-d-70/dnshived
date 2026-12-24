// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
)

const (
	nameSearchLimit = 30
	nameViewFor     = 10 * time.Second
)

type nameMatch struct {
	Name string `json:"name"`
	By   string `json:"by"`
	// Copy is what the copy button puts into the field: the name with its number raised to the next free one.
	Copy string `json:"copy"`
}

// copyName is name with the number that ends its first label raised until the name is free. A name without a number
// is copied as it is, for the operator to change. memo carries the answers between the names of one search, so a
// long run of numbers is walked once.
func copyName(name string, used, memo map[string]string) string {
	if got, ok := memo[name]; ok {
		return got
	}
	label, rest, dotted := strings.Cut(name, ".")
	stem := strings.TrimRight(label, "0123456789")
	digits := label[len(stem):]
	n, err := strconv.Atoi(digits)
	if err != nil {
		return name
	}
	walked := []string{name}
	result := ""
	for i := n + 1; i < n+10000 && result == ""; i++ {
		num := strconv.Itoa(i)
		if pad := len(digits) - len(num); pad > 0 {
			num = strings.Repeat("0", pad) + num
		}
		next := stem + num
		if dotted {
			next += "." + rest
		}
		switch got, ok := memo[next]; {
		case used[next] == "":
			result = next
		case ok:
			result = got
		default:
			walked = append(walked, next)
		}
	}
	if result == "" {
		result = name
	}
	for _, w := range walked {
		memo[w] = result
	}
	return result
}

// matchNames returns the used names holding q, in order, and how many there are.
func matchNames(used map[string]string, q string) ([]nameMatch, int) {
	var names []string
	for n := range used {
		if strings.Contains(n, q) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	total := len(names)
	out := make([]nameMatch, 0, min(total, nameSearchLimit))
	memo := map[string]string{}
	for _, n := range names[:min(total, nameSearchLimit)] {
		out = append(out, nameMatch{Name: n, By: used[n], Copy: copyName(n, used, memo)})
	}
	return out, total
}

// nameView keeps the configuration with its shelf for a few seconds, so typing does not fetch it per key.
var nameView struct {
	sync.Mutex
	at     time.Time
	ref    *configRef
	used   map[string]string
	domain string
}

func forgetUsedNames() {
	nameView.Lock()
	defer nameView.Unlock()
	nameView.at = time.Time{}
}

func usedNamesNow(ref *configRef, nodes []NodeConfig) (map[string]string, string, error) {
	nameView.Lock()
	defer nameView.Unlock()
	if nameView.ref == ref && time.Since(nameView.at) < nameViewFor {
		return nameView.used, nameView.domain, nil
	}
	c, _, _, err := currentEditableConfig(nodes)
	if err != nil {
		return nil, "", err
	}
	var view config.Cluster
	if view, _, err = shelfView(nodes, c); err != nil {
		return nil, "", err
	}
	used := usedNames(view, "")
	for name, who := range draftNames(localDomain(view)) {
		if used[name] == "" {
			used[name] = who
		}
	}
	nameView.ref, nameView.at, nameView.used, nameView.domain = ref, time.Now(), used, localDomain(view)
	return nameView.used, nameView.domain, nil
}

// storeNames adds the DNS store's host names holding q to found; a cluster without the store adds none.
func storeNames(nodes []NodeConfig, domain, q string, found map[string]string) {
	for _, n := range nodes {
		var resp storeNamePage
		status, err := doGet(httpClient, n, fmt.Sprintf("/api/v1/dnsstore/hosts?q=%s&limit=%d", url.QueryEscape(q), nameSearchLimit), &resp)
		if status == http.StatusNotFound || (status == http.StatusOK && err != nil) {
			return
		}
		if err != nil || status != http.StatusOK {
			continue
		}
		for _, it := range resp.Items {
			for _, d := range it.Domains {
				if f := fullName(it.Label+"."+strings.TrimSuffix(d, "."), domain); found[f] == "" {
					found[f] = "a DNS record"
				}
			}
		}
		return
	}
}

// handleNameSearch (GET /devices/names/search?q=) lists the names in use that hold q, for the name fields.
func handleNameSearch(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		if len(q) < 2 || len(q) > 253 {
			writeNameMatches(w, nil, 0)
			return
		}
		nodes := nodesIncludingSelf(ref.Load())
		used, domain, err := usedNamesNow(ref, nodes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		found := map[string]string{}
		storeNames(nodes, domain, q, found)
		for n, by := range used {
			if strings.Contains(n, q) {
				found[n] = by
			}
		}
		items, total := matchNames(found, q)
		for n, by := range used {
			found[n] = by
		}
		memo := map[string]string{}
		for i := range items {
			items[i].Copy = copyName(items[i].Name, found, memo)
		}
		writeNameMatches(w, items, total)
	}
}

func writeNameMatches(w http.ResponseWriter, items []nameMatch, total int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "total": total})
}

// nameFindHTML lists, under a [data-namefind] field, the names in use like the one being typed (the last of a comma
// separated list). The list has a fixed height, so the dialog does not move while typing.
const nameFindHTML = `<style>
.namefind{height:7.5rem;overflow:auto;border:1px solid var(--border);border-radius:6px;margin:-.3rem 0 .6rem;font-size:12px}
.namefind div{display:flex;gap:.5rem;align-items:center;padding:1px .4rem;white-space:nowrap}
.namefind .n{font-weight:600}.namefind .by{flex:1;overflow:hidden;text-overflow:ellipsis}
</style>
<script>
if(!window.nameFind){window.nameFind=true;
(function(){
 var timer,seq=0;
 function list(i){var f=i.closest('form');return f&&f.querySelector('[data-namelist="'+i.name+'"]')}
 function last(v){return v.split(',').pop().trim()}
 function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;e.textContent=text;return e}
 function show(i,box,data){
  box.textContent='';
  (data.items||[]).forEach(function(m){
   var row=el('div','',''),by=el('span','by dim',m.by),b=el('button','lbtn','Copy');
   b.type='button';b.title='put '+m.copy+' into the field';by.title=m.by;
   b.addEventListener('click',function(){var p=i.value.split(',');p[p.length-1]=(p.length>1?' ':'')+m.copy;i.value=p.join(',');i.focus();find(i)});
   row.appendChild(el('span','n',m.name));row.appendChild(by);row.appendChild(b);box.appendChild(row);
  });
  if(data.total>(data.items||[]).length)box.appendChild(el('div','dim',(data.total-data.items.length)+' more: type further'));
 }
 function find(i){
  var box=list(i);if(!box)return;
  var q=last(i.value),n=++seq;
  clearTimeout(timer);
  if(q.length<2){box.textContent='';return}
  timer=setTimeout(function(){
   fetch('/devices/names/search?q='+encodeURIComponent(q),{headers:{'Accept':'application/json'}})
    .then(function(r){if(!r.ok)throw new Error(r.status);return r.json()})
    .then(function(d){if(n===seq)show(i,box,d)})
    .catch(function(){if(n===seq){box.textContent='';box.appendChild(el('div','warn','the names in use cannot be read'))}});
  },250);
 }
 document.addEventListener('input',function(e){if(e.target.matches&&e.target.matches('[data-namefind]'))find(e.target)});
 document.addEventListener('click',function(e){if(e.target.closest&&e.target.closest('[data-res],[data-devnames]'))document.querySelectorAll('.namefind').forEach(function(b){b.textContent=''})});
})();
}
</script>
`

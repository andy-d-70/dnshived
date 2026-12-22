// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"dnshived/internal/config"
)

// deviceNames are the names the operator gave a device (its MAC, lower case).
type deviceNames struct {
	// Given is every name from reservations and the shelf entry, under the first local domain, comma separated.
	Given map[string]string
	// Shelf is the shelf entry's extra names, which the names dialog edits.
	Shelf map[string]string
}

// deviceNamesOf reads them from c, whose shelf must be complete (see shelfView).
func deviceNamesOf(c config.Cluster) deviceNames {
	domain := ""
	if len(c.LocalDomains) > 0 {
		domain = strings.ToLower(strings.Trim(c.LocalDomains[0].Name, "."))
	}
	all := map[string][]string{}
	add := func(mac string, names []string) {
		k := strings.ToLower(mac)
		for _, n := range names {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			if !strings.Contains(n, ".") && domain != "" {
				n += "." + domain
			}
			if !slices.Contains(all[k], n) {
				all[k] = append(all[k], n)
			}
		}
	}
	for _, sc := range c.Scopes {
		for _, r := range sc.Reservations {
			add(r.MAC, r.DNSNames())
		}
	}
	out := deviceNames{Given: map[string]string{}, Shelf: map[string]string{}}
	for _, r := range c.Shelf() {
		add(r.MAC, r.Names)
		out.Shelf[strings.ToLower(r.MAC)] = strings.Join(r.Names, ", ")
	}
	for mac, names := range all {
		slices.Sort(names)
		out.Given[mac] = strings.Join(names, ", ")
	}
	return out
}

func parseNames(s string) []string {
	var out []string
	for _, n := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if n = strings.ToLower(n); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// withDeviceNames is shelf with the extra names of mac set; a device that is not on it yet is added with ip. was is
// the entry as it stood, nil for a new one. changed is false when there is nothing to write.
func withDeviceNames(shelf []config.Reservation, mac, ip string, names []string) (list []config.Reservation, next config.Reservation, was *config.Reservation, changed bool) {
	list = slices.Clone(shelf)
	for i, r := range list {
		if strings.EqualFold(r.MAC, mac) {
			old := r
			r.Names = names
			list[i] = r
			return list, r, &old, !slices.Equal(old.Names, names)
		}
	}
	if len(names) == 0 {
		return list, config.Reservation{}, nil, false
	}
	next = config.Reservation{MAC: mac, IP: ip, Names: names}
	return append(list, next), next, nil, true
}

// handleDeviceNames (POST /devices/names) sets the extra DNS names of a dynamic or shelved client. They are kept on
// its shelf entry, so nothing about its addresses changes.
func handleDeviceNames(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		hw, err := net.ParseMAC(strings.TrimSpace(r.PostForm.Get("mac")))
		if err != nil || len(hw) != 6 {
			http.Error(w, "not a MAC address", http.StatusBadRequest)
			return
		}
		back, backText := "/hosts", "back to Hosts"
		switch b := r.PostForm.Get("back"); {
		case b == "shelf":
			back, backText = "/shelf", "back to the shelf"
		case strings.HasPrefix(b, "scope:"):
			back, backText = "/scopes/"+url.PathEscape(strings.TrimPrefix(b, "scope:")), "back to the scope"
		}
		cfg := ref.Load()
		nodes := nodesIncludingSelf(cfg)
		c, _, _, err := currentEditableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		view, moved, err := shelfView(nodes, c)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		list, next, was, changed := withDeviceNames(view.Shelf(), hw.String(), strings.TrimSpace(r.PostForm.Get("ip")), parseNames(r.PostForm.Get("names")))
		if !changed {
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		}
		if err := config.ValidateShelf([]config.Reservation{next}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if refuseTakenNames(w, nodes, view, next.MAC, next.Names) {
			return
		}
		user, _ := userFromContext(r)
		if !moved {
			payload := clusterPushPayloadOn(replicatedBase(c), shelfWrite(c, list))
			pushCandidateAndRenderResult(w, cfg, payload, user, back, backText)
			return
		}
		_, left, node, err := postShelfImport(nodes, user.Name, []shelfImportItem{{Res: next, Was: was}})
		if err != nil {
			http.Error(w, "the names were not saved: "+err.Error(), http.StatusBadGateway)
			return
		}
		if len(left) > 0 {
			http.Error(w, "the names were not saved: "+strings.Join(left, "; "), http.StatusConflict)
			return
		}
		pushAudit(node, user.Name, "shelf.names", fmt.Sprintf("set the DNS names of %s to %q", next.MAC, strings.Join(next.Names, ", ")))
		http.Redirect(w, r, back, http.StatusSeeOther)
	}
}

// devNamesDialogHTML is opened by a [data-devnames] button carrying data-mac, data-ip, data-names and data-back.
const devNamesDialogHTML = nameFindHTML + `<dialog id="dn-dialog" class="sel-dialog"><form method="post" action="/devices/names">
<h3 style="margin:0 0 .6rem">DNS names</h3>
<input type="hidden" name="mac"><input type="hidden" name="ip"><input type="hidden" name="back">
<p class="dim" id="dn-who"></p>
<p><label>Extra DNS names (comma separated, up to 8)<br><input name="names" size="40" data-namefind autocomplete="off"></label></p>
<div class="namefind" data-namelist="names"></div>
<p class="dim">The names answer with the address the client currently has. The client stays as it is: no reservation is made.</p>
<div class="sel-actions"><button type="button" class="lbtn" data-dn-close>Cancel</button><button type="submit" class="lbtn primary">Save</button></div></form></dialog>
<script>
document.addEventListener('click',function(e){
 var d=document.getElementById('dn-dialog');if(!d||!d.showModal||!e.target.closest)return;
 var b=e.target.closest('[data-devnames]');
 if(b){var f=d.querySelector('form');['mac','ip','names','back'].forEach(function(k){f.elements[k].value=b.getAttribute('data-'+k)||''});document.getElementById('dn-who').textContent=(b.getAttribute('data-mac')||'')+' '+(b.getAttribute('data-ip')||'');d.showModal();f.elements.names.focus()}
 else if(e.target.closest('[data-dn-close]'))d.close();
});
</script>`

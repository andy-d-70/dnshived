// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"dnshived/internal/config"
)

// scopeCopyForm is what the operator edits when copying a scope; everything else is taken from the source.
type scopeCopyForm struct {
	Source, Name, Parent, VLANID, VRRPID, Subnet, VIP string
	Gateway, DHCPStart, DHCPEnd, ClientDNS, LeaseTime string
	PreferredWorker, FromSubnet                       string
	Reservations                                      bool
	ReservationCount                                  int
	Parents, Cores                                    []string
	Errors                                            []string
}

func (f *scopeCopyForm) choices(c config.Cluster) {
	f.Parents = parentChoices(c)
	f.Cores = []string{"core-1", "core-2", "core-3"}
	src := c.Scopes[f.Source]
	f.ReservationCount = len(src.Reservations)
	if p, err := netip.ParsePrefix(src.VIP); err == nil {
		f.FromSubnet = p.Masked().String()
	}
}

// newScopeCopyForm prefills the popup: the source's values, with the next free VLAN id and a free VRRP id.
func newScopeCopyForm(c config.Cluster, source string) scopeCopyForm {
	sc := c.Scopes[source]
	f := scopeCopyForm{Source: source, Parent: sc.Parent, VIP: sc.VIP, Gateway: sc.Gateway,
		DHCPStart: sc.DHCPRange[0], DHCPEnd: sc.DHCPRange[1], ClientDNS: sc.ClientDNSServer, LeaseTime: sc.DHCPLeaseTime,
		PreferredWorker: sc.PreferredWorker}
	f.choices(c)
	f.Subnet = f.FromSubnet
	used := usedVLANIDsSet(c, sc.Parent)
	for id := max(sc.VLANID+1, 1); id <= 4094; id++ {
		if !used[id] {
			f.VLANID = strconv.Itoa(id)
			break
		}
	}
	if ids := wizardVRRPIDs(c, f.VLANID); len(ids) > 0 {
		f.VRRPID = ids[0]
	}
	return f
}

// moveAddr puts addr's host part into the subnet to; false when addr is not in from or does not fit.
func moveAddr(addr netip.Addr, from, to netip.Prefix) (netip.Addr, bool) {
	if !addr.Is4() || !from.Addr().Is4() || !to.Addr().Is4() || !from.Contains(addr) {
		return netip.Addr{}, false
	}
	num := func(a netip.Addr) uint64 {
		b := a.As4()
		return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	}
	host := num(addr) - num(from.Masked().Addr())
	if size := uint64(1) << (32 - to.Bits()); host == 0 || host >= size-1 {
		return netip.Addr{}, false
	}
	n := num(to.Masked().Addr()) + host
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}

// movedOverrides are src's per-core addresses in the subnet of vip; one that does not fit is left to be derived.
func movedOverrides(src config.ScopeConfig, vip string) map[string]string {
	from, errFrom := netip.ParsePrefix(src.VIP)
	to, errTo := netip.ParsePrefix(vip)
	if errFrom != nil || errTo != nil {
		return nil
	}
	var out map[string]string
	for role, v := range src.NodeIPOverrides {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			continue
		}
		if a, ok := moveAddr(p.Addr(), from.Masked(), to); ok {
			if out == nil {
				out = map[string]string{}
			}
			out[role] = netip.PrefixFrom(a, to.Bits()).String()
		}
	}
	return out
}

// buildScopeCopy makes the new scope from the source and the form, or says why it cannot.
func buildScopeCopy(c config.Cluster, f scopeCopyForm) (config.ScopeConfig, []string) {
	src, ok := c.Scopes[f.Source]
	if !ok {
		return config.ScopeConfig{}, []string{"the source scope is not in the configuration any more"}
	}
	var errs []string
	if _, taken := c.Scopes[f.Name]; taken {
		errs = append(errs, "a scope with this name already exists")
	}
	if _, parked := c.ParkedScopes[f.Name]; parked {
		errs = append(errs, "a parked scope already has this name")
	}
	if f.Name == "" {
		errs = append(errs, "the new scope needs a name")
	}
	vlan, err := strconv.Atoi(f.VLANID)
	if err != nil {
		errs = append(errs, "the VLAN id must be a number")
	}
	vrrp, err := strconv.Atoi(f.VRRPID)
	if err != nil {
		errs = append(errs, "the VRRP id must be a number")
	}
	lease, err := leaseTimeFromForm(f.LeaseTime)
	if err != nil {
		errs = append(errs, err.Error())
	}

	sc := src
	sc.Parent, sc.VLANID, sc.VRRPID, sc.VIP = f.Parent, vlan, vrrp, f.VIP
	sc.Gateway, sc.DHCPRange = f.Gateway, [2]string{f.DHCPStart, f.DHCPEnd}
	sc.ClientDNSServer, sc.DHCPLeaseTime, sc.PreferredWorker = f.ClientDNS, lease, f.PreferredWorker
	// What belongs to the source scope only.
	sc.ParkedNote, sc.Shelved, sc.RebalanceApprovedAt = nil, nil, 0
	// Each core derives its own node address; only the operator's per-core overrides are carried over, moved.
	sc.NodeIP, sc.NodeIPOverrides = "", movedOverrides(src, f.VIP)
	sc.DNSRecords, sc.Reservations = nil, nil
	sc.DHCPOptions = slices.Clone(src.DHCPOptions)
	sc.ContentLinks = map[string]config.ContentLink{}
	for field, link := range src.ContentLinks {
		keep := field != "dns_records" && (field != "reservations" || f.Reservations) &&
			(field != "client_dns_server" || f.ClientDNS == src.ClientDNSServer)
		if keep {
			sc.ContentLinks[field] = link
		}
	}

	if f.Reservations {
		from, errFrom := netip.ParsePrefix(src.VIP)
		to, errTo := netip.ParsePrefix(f.VIP)
		if errFrom != nil || errTo != nil {
			return sc, append(errs, "the VIP must be an address with prefix to move the reservations")
		}
		for _, r := range src.Reservations {
			ip, err := netip.ParseAddr(r.IP)
			moved, ok := moveAddr(ip, from.Masked(), to)
			if err != nil || !ok {
				errs = append(errs, fmt.Sprintf("reservation %s (%s) does not fit into the new subnet", r.MAC, r.IP))
				continue
			}
			r.IP, r.ID, r.Names = moved.String(), config.NewReservationID(), slices.Clone(r.Names)
			sc.Reservations = append(sc.Reservations, r)
		}
	}
	return sc, errs
}

// copyFindings are the validator's errors the new scope adds.
func copyFindings(c config.Cluster, name string, sc config.ScopeConfig) (scopes map[string]config.ScopeConfig, added []string) {
	scopes = make(map[string]config.ScopeConfig, len(c.Scopes)+1)
	for k, v := range c.Scopes {
		scopes[k] = v
	}
	scopes[name] = sc
	before := map[string]bool{}
	for _, e := range c.ValidateExtended().Errors {
		before[e] = true
	}
	next := c
	next.Scopes = scopes
	for _, e := range next.ValidateExtended().Errors {
		if !before[e] {
			added = append(added, e)
		}
	}
	return scopes, added
}

func handleScopeCopy(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := ref.Load()
		source := r.PathValue("name")
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		if _, ok := c.Scopes[source]; !ok {
			http.Error(w, "scope not present in cluster config: "+source, http.StatusNotFound)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		get := func(k string) string { return strings.TrimSpace(r.PostForm.Get(k)) }
		f := scopeCopyForm{Source: source, Name: get("name"), Parent: get("parent"), VLANID: get("vlan_id"), VRRPID: get("vrrp_id"),
			Subnet: get("subnet"), VIP: get("vip"), Gateway: get("gateway"), DHCPStart: get("dhcp_start"),
			DHCPEnd: get("dhcp_end"), ClientDNS: get("client_dns_server"), LeaseTime: get("lease_time"),
			PreferredWorker: get("preferred_worker"), Reservations: get("reservations") != ""}
		f.choices(c)

		sc, errs := buildScopeCopy(c, f)
		var scopes map[string]config.ScopeConfig
		if len(errs) == 0 {
			scopes, errs = copyFindings(c, f.Name, sc)
		}
		if len(errs) > 0 {
			f.Errors = errs
			renderTemplate(w, scopeCopyPageTmpl, f, "scope-copy")
			return
		}
		payload := clusterPushPayloadFrom(c)
		payload.Scopes = scopes
		user, _ := userFromContext(r)
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+f.Name, "open the new scope")
	}
}

const scopeCopyFormHTML = `{{define "copyscope"}}
<form method="post" action="/scopes/{{.Source}}/copy" class="copy-scope">
{{range .Errors}}<p class="crit">{{.}}</p>{{end}}
<table>
<tr><td>name</td><td><input name="name" value="{{.Name}}" required autocomplete="off"></td></tr>
<tr><td>parent</td><td><select name="parent" class="js-combo">{{$p := .Parent}}{{range .Parents}}<option value="{{.}}"{{if eq . $p}} selected{{end}}>{{.}}</option>{{end}}</select></td></tr>
<tr><td>VLAN id</td><td><input name="vlan_id" value="{{.VLANID}}" inputmode="numeric" required></td></tr>
<tr><td><span class="info-ico" title="Changing the subnet moves the VIP, gateway, range and DNS server below into it; each can be edited afterwards.">&#9432;</span> subnet</td><td><input name="subnet" value="{{.Subnet}}" data-from="{{.Subnet}}" autocomplete="off"></td></tr>
<tr><td>VIP</td><td><input name="vip" value="{{.VIP}}" data-move required></td></tr>
<tr><td>gateway</td><td><input name="gateway" value="{{.Gateway}}" data-move></td></tr>
<tr><td>range start</td><td><input name="dhcp_start" value="{{.DHCPStart}}" data-move></td></tr>
<tr><td>range end</td><td><input name="dhcp_end" value="{{.DHCPEnd}}" data-move></td></tr>
<tr><td>DNS server for clients</td><td><input name="client_dns_server" value="{{.ClientDNS}}" data-move placeholder="empty = dnshived"></td></tr>
<tr><td>lease time</td><td><input name="lease_time" value="{{.LeaseTime}}" placeholder="default"></td></tr>
<tr><td>VRRP id</td><td><input name="vrrp_id" value="{{.VRRPID}}" inputmode="numeric" required></td></tr>
<tr><td>preferred core</td><td><select name="preferred_worker" class="js-combo">{{$w := .PreferredWorker}}{{range .Cores}}<option value="{{.}}"{{if eq . $w}} selected{{end}}>{{.}}</option>{{end}}</select></td></tr>
{{if .ReservationCount}}<tr><td>reservations</td><td><label title="Each keeps its host part in the new subnet. The same host name then has an address in both scopes."><input type="checkbox" name="reservations" value="on"{{if .Reservations}} checked{{end}}> copy all {{.ReservationCount}}</label></td></tr>{{end}}
</table>
<p class="dim">DHCP options are copied as they are. DNS records of the scope and the shelf are not copied.</p>
<div class="sel-actions"><button type="button" class="lbtn" data-copy-cancel>Cancel</button><button type="submit" class="lbtn">Add to pending</button></div>
</form>
<script>
(function(){
var f=document.querySelector('form.copy-scope');if(!f)return;
var s=f.elements['subnet'];
function num(a){var p=a.split('.');if(p.length!==4)return null;var n=0;for(var i=0;i<4;i++){if(!/^\d{1,3}$/.test(p[i])||+p[i]>255)return null;n=n*256+ +p[i]}return n}
function str(n){return[Math.floor(n/16777216)%256,Math.floor(n/65536)%256,Math.floor(n/256)%256,n%256].join('.')}
function net(c){var p=c.trim().split('/');if(p.length!==2||!/^\d{1,2}$/.test(p[1]))return null;var a=num(p[0]),bits=+p[1];if(a===null||bits<8||bits>30)return null;var size=Math.pow(2,32-bits);return{base:a-a%size,size:size,bits:bits}}
s.addEventListener('change',function(){
 var from=net(s.getAttribute('data-from')),to=net(s.value);if(!from||!to)return;
 f.querySelectorAll('[data-move]').forEach(function(el){
  el.value=el.value.split(',').map(function(part){
   var v=part.trim(),slash=v.indexOf('/'),a=num(slash<0?v:v.slice(0,slash));
   if(a===null||a<from.base||a>=from.base+from.size||a-from.base>=to.size)return v;
   return str(to.base+a-from.base)+(slash<0?'':'/'+to.bits);
  }).join(',');
 });
 s.setAttribute('data-from',s.value);
});
var d=f.closest('dialog');
f.querySelector('[data-copy-cancel]').addEventListener('click',function(){if(d){d.close()}else{location.href='/scopes/'+encodeURIComponent({{.Source}})}});
})();
</script>
{{end}}`

var scopeCopyPageTmpl = template.Must(newTemplate("scope-copy").Parse(scopeCopyFormHTML + `<!doctype html>
<title>dnshived-web — copy scope</title>
` + styleHTML + `
` + navHTML + `
<h1>Copy scope {{.Source}}</h1>
<section class="card" style="max-width:40rem">{{template "copyscope" .}}</section>
` + comboboxScriptHTML))

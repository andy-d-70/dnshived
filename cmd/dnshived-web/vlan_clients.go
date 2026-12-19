// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/addrprobe"
	"dnshived/internal/backup"
	"dnshived/internal/config"
	"dnshived/internal/relayrender"
)

const (
	choiceSkip    = "skip"
	choicePool    = "pool"
	choiceReserve = "reserve"
	maxVLANClient = 2048
)

// vlanClient is one host of a search with what the operator decided about it.
type vlanClient struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Name   string `json:"name,omitempty"`
	Choice string `json:"choice,omitempty"`

	Vendor, Note        string `json:"-"`
	CanPool, CanReserve bool   `json:"-"`
}

// rowState is what a result row carries back besides the choice and the name. One field per row keeps a large list
// inside Go's limit on form fields.
type rowState struct {
	IP, MAC, Vendor, Note string
	Pool, Reserve         bool
}

// Row is the hidden field of the client's row.
func (c vlanClient) Row() (string, error) {
	b, err := json.Marshal(rowState{c.IP, c.MAC, c.Vendor, c.Note, c.CanPool, c.CanReserve})
	return string(b), err
}

type vlanClientsPage struct {
	Host, Interface string
	VLAN            int
	Scope           string
	Network, Source string
	Searched        bool
	Errors          []string
	Clients         []vlanClient
}

// vlanClientsCall is replaced in tests.
var vlanClientsCall = func(host NodeConfig, iface string, vlan int, network, source string) ([]addrprobe.Host, error) {
	body, err := json.Marshal(map[string]any{"interface": iface, "vlan_id": vlan, "network": network, "source": source})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, host.baseURL()+"/api/v1/vlan-clients", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if host.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+host.AdminToken)
	}
	cl := *refreshProbeClient
	cl.Timeout = 90 * time.Second
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the probe host did not answer: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the probe host's answer: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return nil, errors.New("this probe host cannot search for clients yet: update it to this version")
	default:
		return nil, fmt.Errorf("the probe host says: %s", strings.TrimSpace(string(data)))
	}
	var out struct {
		Clients []addrprobe.Host `json:"clients"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("read the probe host's answer: %w", err)
	}
	return out.Clients, nil
}

// scopeOnVLAN is the scope the VLAN already is. A probe host may name its trunks differently from the cores, so a
// VLAN that is exactly one scope counts too.
func scopeOnVLAN(c config.Cluster, iface string, vlan int) string {
	var same []string
	for name, sc := range c.Scopes {
		if sc.VLANID != vlan {
			continue
		}
		if sc.Parent == iface {
			return name
		}
		same = append(same, name)
	}
	if len(same) == 1 {
		return same[0]
	}
	return ""
}

// clientName makes a host label out of what a device calls itself; "" when nothing usable is left.
func clientName(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), ".")
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			return r
		case r == ' ', r == '_':
			return '-'
		}
		return -1
	}, s)
	if len(s) > 63 {
		s = s[:63]
	}
	return strings.Trim(s, "-")
}

// ownAddresses are the addresses of this cluster and the gateway in the client's subnet: never a client.
func ownAddresses(c config.Cluster, sc config.ScopeConfig, p netip.Prefix) map[string]string {
	out := map[string]string{}
	for _, a := range vlanCoreAddrs(c, p) {
		out[a] = "a core's address"
	}
	add := func(v, what string) {
		h, _, _ := strings.Cut(strings.TrimSpace(v), "/")
		if h != "" {
			out[h] = what
		}
	}
	add(sc.NodeIP, "a core's address")
	for _, v := range sc.NodeIPOverrides {
		add(v, "a core's address")
	}
	for _, g := range strings.Split(sc.Gateway, ",") {
		add(g, "the gateway")
	}
	add(sc.VIP, "our virtual address")
	return out
}

func inPool(sc config.ScopeConfig, a netip.Addr) bool {
	from, err1 := netip.ParseAddr(sc.DHCPRange[0])
	to, err2 := netip.ParseAddr(sc.DHCPRange[1])
	return err1 == nil && err2 == nil && !a.Less(from) && !to.Less(a)
}

// describeClients adds vendor and name, and what can be done with each host. scope is "" for a VLAN without one.
func describeClients(c config.Cluster, scope string, network netip.Prefix, hosts []addrprobe.Host) []vlanClient {
	sc := c.Scopes[scope]
	ours := ownAddresses(c, sc, network)
	macs := map[string]int{}
	for _, h := range hosts {
		macs[h.IP]++
	}
	out := make([]vlanClient, 0, len(hosts))
	for _, h := range hosts {
		cl := vlanClient{IP: h.IP, MAC: h.MAC, Name: clientName(h.Name), Choice: choiceSkip, CanPool: true, CanReserve: true}
		cl.Vendor, _ = vendorOf(h.MAC)
		reserved := slices.ContainsFunc(sc.Reservations, func(r config.Reservation) bool { return strings.EqualFold(r.MAC, h.MAC) })
		switch a, err := netip.ParseAddr(h.IP); {
		case err != nil:
			continue
		case ours[h.IP] != "":
			cl.Note, cl.CanPool, cl.CanReserve = ours[h.IP], false, false
		case reserved:
			cl.Note, cl.CanPool, cl.CanReserve = "reserved already", false, false
		case scope != "" && !inPool(sc, a):
			cl.Note, cl.CanPool = "outside the pool", false
		}
		if macs[h.IP] > 1 {
			cl.Note = strings.TrimPrefix(cl.Note+", two devices use this address", ", ")
		}
		out = append(out, cl)
	}
	return out
}

func clientLeaseDuration(sc config.ScopeConfig) time.Duration {
	v := sc.DHCPLeaseTime
	if v == "" {
		v = "12h"
		if sc.DHCPIoTDefaults {
			v = "24h"
		}
	}
	d, err := relayrender.ParseLeaseTime(v)
	if err != nil || d <= 0 {
		return 12 * time.Hour
	}
	return d
}

// planClients turns the choices into the scope with its new reservations and the leases to write.
func planClients(c config.Cluster, scope string, sc config.ScopeConfig, picks []vlanClient, now time.Time) (config.ScopeConfig, []backup.LeaseEntry, []string) {
	var errs []string
	var leases []backup.LeaseEntry
	prefix, err := netip.ParsePrefix(sc.VIP)
	if err != nil {
		return sc, nil, []string{"the scope has no usable virtual address"}
	}
	ours := ownAddresses(c, sc, prefix.Masked())
	sc.Reservations = slices.Clone(sc.Reservations)
	seenIP, seenMAC := map[string]bool{}, map[string]bool{}
	for _, p := range picks {
		if p.Choice != choicePool && p.Choice != choiceReserve {
			continue
		}
		a, errIP := netip.ParseAddr(p.IP)
		hw, errMAC := net.ParseMAC(p.MAC)
		if errIP != nil || errMAC != nil || len(hw) != 6 {
			errs = append(errs, fmt.Sprintf("%q %q: not an address and a MAC", p.IP, p.MAC))
			continue
		}
		mac := hw.String()
		fail := func(format string, args ...any) {
			errs = append(errs, p.IP+" ("+mac+"): "+fmt.Sprintf(format, args...))
		}
		switch {
		case !prefix.Masked().Contains(a):
			fail("not in %s", prefix.Masked())
		case ours[p.IP] != "":
			fail("this is %s", ours[p.IP])
		case seenIP[p.IP]:
			fail("this address is chosen twice")
		case seenMAC[mac]:
			fail("this device is chosen twice, take one of its addresses")
		case slices.ContainsFunc(sc.Reservations, func(r config.Reservation) bool { return strings.EqualFold(r.MAC, mac) || r.IP == p.IP }):
			fail("the device or the address is reserved already")
		case p.Choice == choicePool && !inPool(sc, a):
			fail("outside the pool %s to %s: reserve it or skip it", sc.DHCPRange[0], sc.DHCPRange[1])
		case p.Choice == choiceReserve:
			sc.Reservations = append(sc.Reservations, config.Reservation{MAC: mac, IP: p.IP, Hostname: clientName(p.Name), ID: config.NewReservationID()})
		default:
			e := backup.LeaseEntry{Scope: scope, MAC: mac, IP: p.IP, Hostname: clientName(p.Name)}
			if d := clientLeaseDuration(sc); d < 1<<31*time.Second {
				e.LeaseSecs, e.ExpiresAt = uint32(d/time.Second), now.Add(d).Unix()
			}
			leases = append(leases, e)
		}
		seenIP[p.IP], seenMAC[mac] = true, true
	}
	return sc, leases, errs
}

// writeClientLeases hands the leases to the lease database and says what became of them.
func writeClientLeases(cfg *WebConfig, leases []backup.LeaseEntry) pageNotice {
	self, ok := selfNodeConfig(cfg)
	if !ok {
		return pageNotice{"crit", "The leases were NOT written: this web interface does not know its own core."}
	}
	ans, err := restoreLeasesOnNode(self, backup.LeaseData{Leases: leases})
	if err != nil {
		log.Printf("[CLIENTS] write %d lease(s) on %s: %v", len(leases), self.displayName(), err)
		return pageNotice{"crit", "The leases were NOT (all) written: " + err.Error()}
	}
	s := ans.LeaseStore
	if left := s.Superseded + s.Conflicts + s.NoScope + s.Unsupported; left > 0 {
		return pageNotice{"crit", fmt.Sprintf("%d of %d leases were not written: %d addresses are held by another client, %d devices have a newer lease, %d other.",
			left, len(leases), s.Conflicts, s.Superseded, s.NoScope+s.Unsupported)}
	}
	return pageNotice{"ok", fmt.Sprintf("%d client(s) have their address as a lease now.", len(leases))}
}

// keepChoices reads the posted result list back, so a refused import loses nothing.
func keepChoices(r *http.Request) []vlanClient {
	n, _ := strconv.Atoi(r.PostForm.Get("rows"))
	out := []vlanClient{}
	for i := range min(max(n, 0), maxVLANClient) {
		k := strconv.Itoa(i)
		var st rowState
		if json.Unmarshal([]byte(r.PostForm.Get("row_"+k)), &st) != nil {
			continue
		}
		out = append(out, vlanClient{IP: st.IP, MAC: st.MAC, Vendor: st.Vendor, Note: st.Note, CanPool: st.Pool, CanReserve: st.Reserve,
			Name: r.PostForm.Get("name_" + k), Choice: r.PostForm.Get("act_" + k)})
	}
	return out
}

// picksFromForm are the rows of the result list that are to be imported.
func picksFromForm(r *http.Request) []vlanClient {
	var out []vlanClient
	for _, c := range keepChoices(r) {
		if c.Choice == choicePool || c.Choice == choiceReserve {
			c.Name = clientName(c.Name)
			out = append(out, c)
		}
	}
	return out
}

// auditClientImport records who imported what; pool leases change data without going through Pending.
func auditClientImport(cfg *WebConfig, user string, vlan int, scope string, leases, reservations int) {
	if self, ok := selfNodeConfig(cfg); ok {
		pushAudit(self, user, "vlan.clients.import", fmt.Sprintf("VLAN %d, scope %s: %d lease(s), %d reservation(s)", vlan, scope, leases, reservations))
	}
}

func handleVLANClients(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		host, ok := probeHostByAddr(cfg, r.PostForm.Get("host"))
		if !ok {
			http.Error(w, "that probe host is not configured", http.StatusBadRequest)
			return
		}
		vlan, err := strconv.Atoi(r.PostForm.Get("vlan"))
		if err != nil || vlan < 2 || vlan > 4094 {
			http.Error(w, "the VLAN must be between 2 and 4094", http.StatusBadRequest)
			return
		}
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		user, _ := userFromContext(r)
		page := vlanClientsPage{Host: host.Addr, Interface: r.PostForm.Get("interface"), VLAN: vlan,
			Network: strings.TrimSpace(r.PostForm.Get("network")), Source: strings.TrimSpace(r.PostForm.Get("source"))}
		page.Scope = scopeOnVLAN(c, page.Interface, vlan)
		if p, err := netip.ParsePrefix(c.Scopes[page.Scope].VIP); err == nil {
			page.Network = p.Masked().String()
		}
		show := func() { renderTemplate(w, vlanClientsTmpl, page, "vlan-clients") }
		action := r.PostForm.Get("action")
		if action == "" {
			show()
			return
		}
		network, err := netip.ParsePrefix(page.Network)
		if err != nil || !network.Addr().Is4() {
			page.Errors = []string{"network: enter it as 10.20.120.0/24"}
			show()
			return
		}
		network = network.Masked()
		page.Network = network.String()

		switch action {
		case "find":
			if self, ok := selfNodeConfig(cfg); ok {
				pushAudit(self, user.Name, "vlan.clients.search", fmt.Sprintf("searched VLAN %d (%s) for clients", vlan, page.Network))
			}
			hosts, err := vlanClientsCall(host, page.Interface, vlan, page.Network, page.Source)
			if err != nil {
				page.Errors = []string{err.Error()}
				break
			}
			// The probe's own address is not a client.
			hosts = slices.DeleteFunc(hosts, func(h addrprobe.Host) bool { return h.IP == page.Source })
			if len(hosts) > maxVLANClient {
				hosts = hosts[:maxVLANClient]
			}
			page.Searched, page.Clients = true, describeClients(c, page.Scope, network, hosts)
		case "import":
			page.Searched, page.Clients = true, keepChoices(r)
			picks := picksFromForm(r)
			if len(picks) == 0 {
				page.Errors = []string{"No client is chosen: mark one as pool or reserved."}
				break
			}
			if page.Scope == "" {
				js, err := json.Marshal(picks)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				o := vlanOffer{Offered: network.Addr().String(), Options: map[uint8][]byte{1: net.CIDRMask(network.Bits(), 32)}}
				f := vlanFormFromOffer(c, host.Addr, page.Interface, vlan, o)
				f.Clients, f.ClientCount = string(js), len(picks)
				renderTemplate(w, vlanScopeTmpl, vlanScopePage{Host: host.Addr, Interface: page.Interface, VLAN: vlan, Form: &f}, "vlan-scope")
				return
			}
			next, leases, errs := planClients(c, page.Scope, c.Scopes[page.Scope], picks, time.Now())
			var scopes map[string]config.ScopeConfig
			reserve := len(next.Reservations) - len(c.Scopes[page.Scope].Reservations)
			if len(errs) == 0 && reserve > 0 {
				scopes, errs = copyFindings(c, page.Scope, next)
			}
			if len(errs) > 0 {
				page.Errors = errs
				break
			}
			var notices []pageNotice
			auditClientImport(cfg, user.Name, vlan, page.Scope, len(leases), reserve)
			if len(leases) > 0 {
				notices = append(notices, writeClientLeases(cfg, leases))
			}
			if reserve > 0 {
				payload := clusterPushPayloadFrom(c)
				payload.Scopes = scopes
				pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+page.Scope, "back to scope", notices...)
				return
			}
			renderTemplate(w, vlanClientsDoneTmpl, struct {
				Scope  string
				Notice pageNotice
			}{page.Scope, notices[0]}, "vlan-clients-done")
			return
		}
		show()
	}
}

var vlanClientsDoneTmpl = template.Must(newTemplate("vlan-clients-done").Parse(`<!doctype html>
<title>dnshived-web — clients imported</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>Clients of {{.Scope}}</h1></div>
<p class="{{.Notice.Class}}" role="status">{{.Notice.Text}}</p>
<p><a href="/scopes/{{.Scope}}">open the scope &rarr;</a> &nbsp;|&nbsp; <a href="/probes#tab-vlans">back to VLANs seen</a></p>`))

var vlanClientsTmpl = template.Must(newTemplate("vlan-clients").Parse(`<!doctype html>
<title>dnshived-web — clients on VLAN {{.VLAN}}</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>Clients on VLAN {{.VLAN}}</h1></div>
{{range .Errors}}<p class="crit" role="alert">{{.}}</p>{{end}}
<p class="dim">{{if .Scope}}This VLAN is scope <a href="/scopes/{{.Scope}}">{{.Scope}}</a>.{{else}}This VLAN has no scope yet: the chosen clients go into the scope you create next.{{end}}</p>
<form method="post" action="/probes/vlans/clients" data-busy>
<input type="hidden" name="action" value="find"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}">
<div class="listbar">
<label>network <input type="text" name="network" value="{{.Network}}" {{if .Scope}}readonly{{end}} required style="width:12rem" placeholder="10.20.120.0/24"></label>
<label title="Optional. A free address on this VLAN: the probe host asks from it, which finds devices that ignore an address-less question and reads the names they announce (mDNS).">use address <input type="text" name="source" value="{{.Source}}" style="width:10rem" placeholder="none"></label>
<button type="submit" class="btn-primary" title="Asks every address of the network once who has it. Takes up to half a minute.">Find clients</button>
</div></form>
{{if .Searched}}{{if .Clients}}
<form method="post" action="/probes/vlans/clients">
<input type="hidden" name="action" value="import"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><input type="hidden" name="network" value="{{.Network}}"><input type="hidden" name="source" value="{{.Source}}"><input type="hidden" name="rows" value="{{len .Clients}}">
<div class="listbar"><span>{{len .Clients}} found</span><span class="grow"></span><span class="dim">all:</span>
<button type="button" class="lchip" data-all="skip">skip</button><button type="button" class="lchip" data-all="pool">pool</button><button type="button" class="lchip" data-all="reserve">reserve</button></div>
<table class="list" style="width:100%;table-layout:fixed">
<colgroup><col style="width:10rem"><col style="width:11rem"><col style="width:16rem"><col><col style="width:14rem"><col style="width:17rem"></colgroup>
<thead><tr><th>Address</th><th>MAC</th><th>Vendor</th><th>Note</th><th>Name</th><th>Import as</th></tr></thead><tbody>
{{range $i, $c := .Clients}}<tr>
<td>{{$c.IP}}<input type="hidden" name="row_{{$i}}" value="{{$c.Row}}"></td>
<td class="mono">{{$c.MAC}}</td>
<td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{$c.Vendor}}">{{$c.Vendor}}</td>
<td class="dim">{{$c.Note}}</td>
<td><input type="text" name="name_{{$i}}" value="{{$c.Name}}" maxlength="63" aria-label="Name for {{$c.IP}}" style="width:100%"></td>
<td style="white-space:nowrap">
<label><input type="radio" name="act_{{$i}}" value="skip"{{if and (ne $c.Choice "pool") (ne $c.Choice "reserve")}} checked{{end}}> skip</label>
<label><input type="radio" name="act_{{$i}}" value="pool"{{if eq $c.Choice "pool"}} checked{{end}}{{if not $c.CanPool}} disabled{{end}}> pool</label>
<label><input type="radio" name="act_{{$i}}" value="reserve"{{if eq $c.Choice "reserve"}} checked{{end}}{{if not $c.CanReserve}} disabled{{end}}> reserve</label>
</td></tr>{{end}}</tbody></table>
<p class="dim">Pool: the client keeps its address as a lease, written at once. Reserve: a reservation, added to the pending changes.</p>
<p class="form-actions"><a href="/probes#tab-vlans" class="btn-cancel">Cancel</a><button type="submit" class="btn-primary">{{if .Scope}}Import{{else}}Continue to the scope{{end}}</button></p>
</form>
{{else if not .Errors}}<p>Nothing answered on {{.Network}}.</p>{{end}}{{end}}
<script>
document.querySelectorAll('[data-all]').forEach(function(b){b.addEventListener('click',function(){
 document.querySelectorAll('input[type=radio][value="'+b.getAttribute('data-all')+'"]:not(:disabled)').forEach(function(r){r.checked=true})})});
document.querySelectorAll('form[data-busy]').forEach(function(f){f.addEventListener('submit',function(){var b=f.querySelector('button[type=submit]');b.disabled=true;b.textContent='Searching…'})});
</script>`))

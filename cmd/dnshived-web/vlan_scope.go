package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/backup"
	"dnshived/internal/config"
)

type vlanOffer struct {
	Server  string           `json:"server"`
	Offered string           `json:"offered"`
	Options map[uint8][]byte `json:"options"`
}

type vlanProbeReply struct {
	Offers []vlanOffer `json:"offers"`
	InUse  []string    `json:"in_use"`
}

// vlanProbeCall is replaced in tests.
var vlanProbeCall = func(host NodeConfig, iface string, vlan int, discover bool, arp []string) (vlanProbeReply, error) {
	var out vlanProbeReply
	body, err := json.Marshal(map[string]any{"interface": iface, "vlan_id": vlan, "discover": discover, "arp": arp})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequest(http.MethodPost, host.baseURL()+"/api/v1/vlan-probe", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if host.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+host.AdminToken)
	}
	cl := *refreshProbeClient
	cl.Timeout = 20 * time.Second
	resp, err := cl.Do(req)
	if err != nil {
		return out, fmt.Errorf("the probe host did not answer: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return out, fmt.Errorf("read the probe host's answer: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return out, fmt.Errorf("this probe host cannot do this yet: update it to 0.9.8.13~dev-20 or newer")
	default:
		return out, fmt.Errorf("the probe host says: %s", strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("read the probe host's answer: %w", err)
	}
	return out, nil
}

type vlanExtraOption struct {
	Code  int
	Hex   string
	Taken bool
}

func (o vlanExtraOption) Value() string { return fmt.Sprintf("%d:%s", o.Code, o.Hex) }

type vlanScopeForm struct {
	Host, Interface string
	VLAN            int
	Server          string

	Name, Parent            string
	Parents                 []string
	Network, VIP, CoreAddrs string
	Start, End              string
	Gateway, DNS, Domain    string
	Search                  string
	TakeSearch              bool
	Lease, NTP, MTU         string
	TakeGateway, TakeDNS    bool
	TakeDomain, TakeLease   bool
	TakeNTP, TakeMTU        bool
	Extra                   []vlanExtraOption
	WPADDNS                 string
	// Clients are the hosts chosen in a client search (JSON), imported with the scope.
	Clients     string
	ClientCount int
}

type vlanScopePage struct {
	Host, Interface string
	// Scope is the scope this VLAN already is, if any.
	Scope  string
	Probed bool
	Errors []string
	Offers []vlanPick
	Form   *vlanScopeForm
	VLAN   int
}

type vlanPick struct {
	vlanScopeForm
	Offered   string
	OfferJSON string
}

var vlanDomainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

// Options that have a field of their own or belong to the exchange itself.
var vlanOptionsNotListed = map[uint8]bool{1: true, 3: true, 6: true, 15: true, 26: true, 42: true, 50: true,
	51: true, 52: true, 53: true, 54: true, 55: true, 56: true, 57: true, 58: true, 59: true, 61: true, 82: true, 255: true}

func optionAddrs(b []byte) string {
	var out []string
	for ; len(b) >= 4; b = b[4:] {
		out = append(out, netip.AddrFrom4([4]byte(b[:4])).String())
	}
	return strings.Join(out, ", ")
}

func leaseFromSeconds(s uint32) string {
	switch {
	case s == 0:
		return ""
	case s == 0xffffffff:
		return "infinite"
	case s%3600 == 0:
		return fmt.Sprintf("%dh", s/3600)
	case s%60 == 0:
		return fmt.Sprintf("%dm", s/60)
	}
	return strconv.FormatUint(uint64(s), 10)
}

// vlanFormFromOffer fills the form in from what a DHCP server offered. The values come from an unknown machine: they
// are shown for editing and checked again in vlanBuildScope.
func vlanFormFromOffer(c config.Cluster, host, iface string, vlan int, o vlanOffer) vlanScopeForm {
	f := vlanScopeForm{Host: host, Interface: iface, VLAN: vlan, Server: o.Server, Name: fmt.Sprintf("vlan%d", vlan)}
	if c.Platform != nil {
		f.Parents = c.Platform.ServingInterfaces()
	}
	if slices.Contains(f.Parents, iface) {
		f.Parent = iface
	} else if len(f.Parents) > 0 {
		f.Parent = f.Parents[0]
	}
	bits := 24
	if m := o.Options[1]; len(m) == 4 {
		v := binary.BigEndian.Uint32(m)
		n := 0
		for v&0x80000000 != 0 {
			n++
			v <<= 1
		}
		if v == 0 && n > 0 {
			bits = n
		}
	}
	if a, err := netip.ParseAddr(o.Offered); err == nil && a.Is4() {
		if p, err := a.Prefix(bits); err == nil {
			f.Network = p.String()
			suffix := uint64(250)
			if n, err := strconv.Atoi(scopeVIPSuffix(c)); err == nil && n > 0 && n < 255 {
				suffix = uint64(n)
			}
			if vip := batchNum4(ip4Base(p) + suffix); p.Contains(vip) {
				f.VIP = vip.String()
			}
			f.CoreAddrs = strings.Join(vlanCoreAddrs(c, p), ", ")
		}
	}
	if g := o.Options[3]; len(g) >= 4 {
		f.Gateway, f.TakeGateway = optionAddrs(g[:4]), true
	}
	f.DNS = optionAddrs(o.Options[6])
	f.TakeDNS = f.DNS != ""
	if d := strings.TrimRight(string(o.Options[15]), "\x00"); vlanDomainRe.MatchString(d) {
		f.Domain, f.TakeDomain = d, true
	}
	if names, ok := decodeDomainSearch(o.Options[119]); ok {
		f.Search, f.TakeSearch = strings.Join(names, ", "), true
	}
	if l := o.Options[51]; len(l) == 4 {
		f.Lease = leaseFromSeconds(binary.BigEndian.Uint32(l))
		f.TakeLease = f.Lease != ""
	}
	f.NTP = optionAddrs(o.Options[42])
	f.TakeNTP = f.NTP != ""
	if m := o.Options[26]; len(m) == 2 {
		f.MTU = strconv.Itoa(int(binary.BigEndian.Uint16(m)))
	}
	for _, code := range slices.Sorted(maps.Keys(o.Options)) {
		if v := o.Options[code]; !vlanOptionsNotListed[code] && (code != 119 || f.Search == "") && code != 0 && len(v) > 0 && len(v) <= 255 {
			f.Extra = append(f.Extra, vlanExtraOption{Code: int(code), Hex: vlanHex(v)})
		}
	}
	return f
}

// decodeDomainSearch reads option 119 (RFC 3397): DNS names, compressed against the start of the option.
func decodeDomainSearch(b []byte) ([]string, bool) {
	var names []string
	for pos := 0; pos < len(b); {
		var labels []string
		i, next, limit, size := pos, 0, pos, 0
		for {
			if i >= len(b) {
				return nil, false
			}
			n := int(b[i])
			if n == 0 {
				if next == 0 {
					next = i + 1
				}
				break
			}
			if n&0xc0 == 0xc0 {
				if i+1 >= len(b) {
					return nil, false
				}
				target := (n&0x3f)<<8 | int(b[i+1])
				// Only ever further back, so a pointer cannot loop.
				if target >= limit {
					return nil, false
				}
				if next == 0 {
					next = i + 2
				}
				i, limit = target, target
				continue
			}
			if n > 63 || i+1+n > len(b) {
				return nil, false
			}
			if size += n + 1; size > 254 {
				return nil, false
			}
			labels = append(labels, string(b[i+1:i+1+n]))
			i += 1 + n
		}
		name := strings.Join(labels, ".")
		if !vlanDomainRe.MatchString(name) || len(names) == 32 {
			return nil, false
		}
		names = append(names, name)
		pos = next
	}
	return names, len(names) > 0
}

func vlanHex(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = hex.EncodeToString([]byte{x})
	}
	return strings.Join(parts, ":")
}

// vlanCoreAddrs are the addresses the cores will give themselves in the network, from the cluster's scope defaults.
func vlanCoreAddrs(c config.Cluster, p netip.Prefix) []string {
	if c.ScopeDefaults == nil {
		return nil
	}
	var out []string
	for _, s := range c.ScopeDefaults.NodeIPSuffixes {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 && n < 255 {
			if a := batchNum4(ip4Base(p) + uint64(n)); p.Contains(a) && !slices.Contains(out, a.String()) {
				out = append(out, a.String())
			}
		}
	}
	slices.Sort(out)
	return out
}

func vlanFormFromPost(c config.Cluster, r *http.Request) vlanScopeForm {
	v := func(k string) string { return strings.TrimSpace(r.PostForm.Get(k)) }
	on := func(k string) bool { return r.PostForm.Get(k) != "" }
	vlan, _ := strconv.Atoi(v("vlan"))
	f := vlanScopeForm{Host: v("host"), Interface: v("interface"), VLAN: vlan, Server: v("server"),
		Name: v("name"), Parent: v("parent"), Network: v("network"), VIP: v("vip"), Start: v("start"), End: v("end"),
		Gateway: v("gateway"), DNS: v("dns"), Domain: v("domain"), Search: v("search"), TakeSearch: on("take_search"), Lease: v("lease"), NTP: v("ntp"), MTU: v("mtu"),
		TakeGateway: on("take_gateway"), TakeDNS: on("take_dns"), TakeDomain: on("take_domain"),
		TakeLease: on("take_lease"), TakeNTP: on("take_ntp"), TakeMTU: on("take_mtu")}
	if c.Platform != nil {
		f.Parents = c.Platform.ServingInterfaces()
	}
	if p, err := netip.ParsePrefix(f.Network); err == nil && p.Addr().Is4() {
		f.CoreAddrs = strings.Join(vlanCoreAddrs(c, p.Masked()), ", ")
	}
	taken := r.PostForm["take_extra"]
	for _, e := range r.PostForm["extra"] {
		code, h, _ := strings.Cut(e, ":")
		n, err := strconv.Atoi(code)
		if err != nil {
			continue
		}
		f.Extra = append(f.Extra, vlanExtraOption{Code: n, Hex: h, Taken: slices.Contains(taken, e)})
	}
	f.Clients = r.PostForm.Get("clients")
	f.ClientCount, _ = strconv.Atoi(r.PostForm.Get("client_count"))
	return f
}

func vlanAddrList(field, s string) ([]string, error) {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		a, err := netip.ParseAddr(part)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("%s: %q is not an IPv4 address", field, part)
		}
		out = append(out, a.String())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: enter an address or untick it", field)
	}
	return out, nil
}

// vlanBuildScope checks the form and returns the new, disabled scope.
func vlanBuildScope(c config.Cluster, f vlanScopeForm) (config.ScopeConfig, []string) {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	if !config.ValidScopeName(f.Name) {
		add("name: %q cannot be used as a scope name", f.Name)
	} else if _, taken := c.Scopes[f.Name]; taken {
		add("name: a scope called %s exists already", f.Name)
	}
	if f.VLAN < 2 || f.VLAN > 4094 {
		add("the VLAN must be between 2 and 4094")
	}
	if !slices.Contains(f.Parents, f.Parent) {
		add("interface: choose one of the cluster's serving interfaces")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Scopes)) {
		if sc := c.Scopes[name]; sc.Parent == f.Parent && sc.VLANID == f.VLAN {
			add("VLAN %d on %s is already scope %s", f.VLAN, f.Parent, name)
		}
	}
	p, err := netip.ParsePrefix(f.Network)
	if err != nil || !p.Addr().Is4() {
		add("network: enter it as 10.20.120.0/24")
		return config.ScopeConfig{}, errs
	}
	p = p.Masked()
	inside := func(field, s string) {
		if a, err := netip.ParseAddr(s); err != nil || !a.Is4() || !p.Contains(a) {
			add("%s: enter an address in %s", field, p)
		}
	}
	inside("virtual address", f.VIP)
	inside("DHCP range, from", f.Start)
	inside("DHCP range, to", f.End)
	d := wizardData{Parent: f.Parent, VLANID: strconv.Itoa(f.VLAN), VIP: fmt.Sprintf("%s/%d", f.VIP, p.Bits()),
		DHCPStart: f.Start, DHCPEnd: f.End}
	if ids := wizardVRRPIDs(c, d.VLANID); len(ids) > 0 {
		d.VRRPID = ids[0]
	} else {
		add("no VRRP ID is free for VLAN %d", f.VLAN)
	}
	var rows []scopeFormRow
	for name, sc := range c.Scopes {
		rows = append(rows, scopeFormRow{Name: name, ScopeConfig: sc})
	}
	d.PreferredWorker = lessLoadedWorker(rows)
	opts := append([]string(nil), c.DefaultDHCPOptions...)
	if f.TakeGateway {
		if l, err := vlanAddrList("gateway", f.Gateway); err != nil {
			errs = append(errs, err.Error())
		} else if len(l) != 1 {
			add("gateway: one address")
		} else {
			inside("gateway", l[0])
			d.Gateway = l[0]
		}
	}
	if f.TakeDNS {
		if l, err := vlanAddrList("DNS servers", f.DNS); err != nil {
			errs = append(errs, err.Error())
		} else {
			d.ClientDNSServerText = strings.Join(l, ",")
		}
	}
	if f.TakeDomain {
		if !vlanDomainRe.MatchString(f.Domain) {
			add("domain: %q is not a domain name", f.Domain)
		} else {
			opts = append(opts, "15,"+f.Domain)
		}
	}
	if f.TakeSearch {
		names := strings.FieldsFunc(f.Search, func(r rune) bool { return r == ',' || r == ' ' })
		bad := slices.IndexFunc(names, func(n string) bool { return !vlanDomainRe.MatchString(n) })
		switch {
		case len(names) == 0:
			add("search domains: enter at least one or untick them")
		case bad >= 0:
			add("search domains: %q is not a domain name", names[bad])
		default:
			opts = append(opts, "119,"+strings.Join(names, ","))
		}
	}
	if f.TakeLease {
		if f.Lease == "" {
			add("lease time: enter a time or untick it")
		} else if _, err := leaseTimeFromForm(f.Lease); err != nil {
			errs = append(errs, err.Error())
		} else {
			d.LeaseTime = f.Lease
		}
	}
	if f.TakeNTP {
		if l, err := vlanAddrList("NTP servers", f.NTP); err != nil {
			errs = append(errs, err.Error())
		} else {
			opts = append(opts, "42,"+strings.Join(l, ","))
		}
	}
	if f.TakeMTU {
		if n, err := strconv.Atoi(f.MTU); err != nil || n < 68 || n > 65535 {
			add("MTU: a number from 68 to 65535")
		} else {
			opts = append(opts, "26,"+strconv.Itoa(n))
		}
	}
	for _, e := range f.Extra {
		if !e.Taken {
			continue
		}
		raw, err := hex.DecodeString(strings.ReplaceAll(e.Hex, ":", ""))
		if err == nil && e.Code == 121 {
			typed := d.Gateway
			raw, d.Gateway = vlanRoutesWithGateway(raw, typed)
			if typed != "" && d.Gateway != typed {
				add("gateway: option 121 has its default route via %s, and clients use that instead of %s. Enter %s, or untick option 121.", d.Gateway, typed, d.Gateway)
				continue
			}
		}
		if err != nil || len(raw) == 0 || len(raw) > 255 || e.Code < 1 || e.Code > 254 || vlanOptionsNotListed[uint8(e.Code)] {
			add("option %d cannot be taken over", e.Code)
			continue
		}
		display, stored := vlanOptionValue(e.Code, raw)
		if stored == "" {
			add("%s (option %d): %q cannot be taken over exactly, untick it and set it by hand", e.Label(), e.Code, display)
			continue
		}
		opts = append(opts, fmt.Sprintf("%d,%s", e.Code, stored))
	}
	d.DHCPOptionsText = strings.Join(opts, "\n")
	if len(errs) > 0 {
		return config.ScopeConfig{}, errs
	}
	sc, _, err := wizardBuildScope(d)
	if err != nil {
		return config.ScopeConfig{}, []string{err.Error()}
	}
	sc.DNSMasqDisabled = true
	candidate := maps.Clone(c.Scopes)
	if candidate == nil {
		candidate = map[string]config.ScopeConfig{}
	}
	candidate[f.Name] = sc
	check := c
	check.Scopes = candidate
	if found := filterFindingsForScope(check.ValidateExtended().Errors, f.Name); len(found) > 0 {
		return config.ScopeConfig{}, found
	}
	return sc, nil
}

func handleVLANScope(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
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
		iface := r.PostForm.Get("interface")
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
		page := vlanScopePage{VLAN: vlan, Host: host.Addr, Interface: iface}
		for _, name := range slices.Sorted(maps.Keys(c.Scopes)) {
			if sc := c.Scopes[name]; sc.VLANID == vlan && sc.Parent == iface {
				page.Scope = name
				break
			}
		}
		switch r.PostForm.Get("action") {
		case "pick":
			var o vlanOffer
			if err := json.Unmarshal([]byte(r.PostForm.Get("offer")), &o); err != nil {
				http.Error(w, "bad offer", http.StatusBadRequest)
				return
			}
			f := vlanFormFromOffer(c, host.Addr, iface, vlan, o)
			page.Form = &f
		case "stage":
			f := vlanFormFromPost(c, r)
			page.Form = &f
			sc, errs := vlanBuildScope(c, f)
			if len(errs) > 0 {
				page.Errors = errs
				break
			}
			check := []string{f.VIP}
			if p, err := netip.ParsePrefix(sc.VIP); err == nil {
				check = append(check, vlanCoreAddrs(c, p.Masked())...)
			}
			// On the interface the scope will use, which need not be the one the VLAN was heard on.
			reply, err := vlanProbeCall(host, f.Parent, f.VLAN, false, check)
			if err != nil {
				page.Errors = []string{"Nothing was staged, because the addresses could not be checked: " + err.Error()}
				break
			}
			if len(reply.InUse) > 0 {
				page.Errors = []string{fmt.Sprintf("Nothing was staged: %s answers on VLAN %d already. Choose another virtual address, or change the cores' address suffixes under the scope defaults.", strings.Join(reply.InUse, " and "), vlan)}
				break
			}
			candidate := maps.Clone(c.Scopes)
			if candidate == nil {
				candidate = map[string]config.ScopeConfig{}
			}
			candidate[f.Name] = sc
			var leases []backup.LeaseEntry
			if f.Clients != "" {
				var picks []vlanClient
				if err := json.Unmarshal([]byte(f.Clients), &picks); err != nil {
					http.Error(w, "bad client list", http.StatusBadRequest)
					return
				}
				var next config.ScopeConfig
				next, leases, errs = planClients(c, f.Name, sc, picks, time.Now())
				if len(errs) == 0 {
					candidate, errs = copyFindings(c, f.Name, next)
				}
				if len(errs) > 0 {
					page.Errors = errs
					break
				}
			}
			if f.Clients != "" {
				user, _ := userFromContext(r)
				auditClientImport(cfg, user.Name, f.VLAN, f.Name, len(leases), len(candidate[f.Name].Reservations))
			}
			var notices []pageNotice
			if len(leases) > 0 {
				notices = append(notices, writeClientLeases(cfg, leases))
			}
			payload := clusterPushPayloadFrom(c)
			payload.Scopes = candidate
			user, _ := userFromContext(r)
			pushCandidateAndRenderResult(w, cfg, payload, user, "/probes/vlans", "back to VLANs seen", notices...)
			return
		default:
			reply, err := vlanProbeCall(host, iface, vlan, true, nil)
			if err != nil {
				page.Errors = []string{err.Error()}
			} else {
				page.Probed = true
				for _, o := range reply.Offers {
					js, err := json.Marshal(o)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					page.Offers = append(page.Offers, vlanPick{vlanScopeForm: vlanFormFromOffer(c, host.Addr, iface, vlan, o), Offered: o.Offered, OfferJSON: string(js)})
				}
				vlanCheckWPAD(r.Context(), page.Offers)
			}
		}
		renderTemplate(w, vlanScopeTmpl, page, "vlan-scope")
	}
}

const vlanProbeAgainHTML = `<div style="display:flex;gap:.5rem;align-items:center"><a href="/probes#tab-vlans" class="btn-cancel">Back</a>
<form method="post" action="/probes/vlans/scope"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><button type="submit">Probe again</button></form>
{{if not .Scope}}<a class="lbtn" href="/scopes/wizard?vlan_id={{.VLAN}}">Add a scope by hand…</a>{{end}}</div>`

var vlanScopeTmpl = template.Must(newTemplate("vlan-scope").Parse(`<!doctype html>
<title>dnshived-web — scope from VLAN {{.VLAN}}</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>{{if .Form}}Scope from VLAN {{.VLAN}}{{else}}DHCP on VLAN {{.VLAN}}{{end}}</h1></div>
{{range .Errors}}<p class="crit" role="alert">{{.}}</p>{{end}}
{{if .Offers}}
{{if gt (len .Offers) 1}}<p class="warn" title="One of them may not belong on this VLAN: check before you take its values over.">{{len .Offers}} DHCP servers answer on VLAN {{.VLAN}}.</p>{{else}}<p class="ok">One DHCP server answers on VLAN {{.VLAN}}.</p>{{end}}
{{with .Scope}}<p class="dim">This VLAN is scope <a href="/scopes/{{.}}">{{.}}</a>.</p>{{end}}
<div class="card-grid" style="grid-template-rows:auto">{{range .Offers}}<section class="card"><h2 class="mono">{{.Server}}</h2>
<table class="kv-table small"><tr><td>Offered</td><td>{{.Offered}}</td></tr><tr><td>Network</td><td>{{.Network}}</td></tr>
<tr><td>Gateway</td><td>{{or .Gateway "not sent"}}</td></tr><tr><td>DNS</td><td>{{or .DNS "not sent"}}</td></tr>
<tr><td>Domain</td><td>{{or .Domain "not sent"}}</td></tr><tr><td>Search domains</td><td>{{or .Search "not sent"}}</td></tr>
<tr><td>NTP servers</td><td>{{or .NTP "not sent"}}</td></tr><tr><td>MTU</td><td>{{or .MTU "not sent"}}</td></tr>
<tr><td>Lease time</td><td>{{or .Lease "not sent"}}</td></tr>
{{range .OtherOptions}}<tr><td>{{.Label}}</td><td style="overflow-wrap:anywhere">{{.Value}}</td></tr>
{{end}}</table>
{{if not $.Scope}}<form method="post" action="/probes/vlans/scope"><input type="hidden" name="action" value="pick"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><input type="hidden" name="offer" value="{{.OfferJSON}}">
<p class="form-actions"><button type="submit" class="btn-primary">Create a scope from this…</button></p></form>{{end}}
</section>{{end}}</div>
` + vlanProbeAgainHTML + `
{{else}}{{with .Form}}
<section class="card pend-card" style="max-width:1100px">
<form method="post" action="/probes/vlans/scope">
<input type="hidden" name="action" value="stage"><input type="hidden" name="host" value="{{.Host}}">{{if .Clients}}<input type="hidden" name="clients" value="{{.Clients}}"><input type="hidden" name="client_count" value="{{.ClientCount}}">{{end}}<input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><input type="hidden" name="server" value="{{.Server}}">
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4" cellspacing="0" style="table-layout:fixed;width:100%">
<colgroup><col style="width:13rem"><col><col style="width:15rem"><col style="width:4rem"></colgroup>
<thead><tr><th>Setting</th><th>Value</th><th>Where it comes from</th><th>Take</th></tr></thead><tbody>
<tr><td>Name</td><td><input type="text" name="name" value="{{.Name}}" required style="width:100%"></td><td class="dim">suggested</td><td></td></tr>
<tr><td>VLAN, interface</td><td>{{.VLAN}} on <select name="parent" class="js-combo" aria-label="Interface">{{$p := .Parent}}{{range .Parents}}<option value="{{.}}"{{if eq . $p}} selected{{end}}>{{.}}</option>{{end}}</select></td><td class="dim">heard on {{.Interface}}</td><td></td></tr>
<tr><td>Network</td><td><input type="text" name="network" value="{{.Network}}" required style="width:100%"></td><td class="dim">offer, option 1</td><td></td></tr>
<tr><td>Gateway</td><td><input type="text" name="gateway" value="{{.Gateway}}" style="width:100%"></td><td class="dim">offer, option 3</td><td><input type="checkbox" name="take_gateway"{{if .TakeGateway}} checked{{end}} aria-label="Take the gateway"></td></tr>
<tr><td>DNS servers</td><td><input type="text" name="dns" value="{{.DNS}}" style="width:100%"></td><td class="dim">offer, option 6</td><td><input type="checkbox" name="take_dns"{{if .TakeDNS}} checked{{end}} aria-label="Take the DNS servers"></td></tr>
<tr><td>Domain</td><td><input type="text" name="domain" value="{{.Domain}}" style="width:100%"></td><td class="dim">offer, option 15</td><td><input type="checkbox" name="take_domain"{{if .TakeDomain}} checked{{end}} aria-label="Take the domain"></td></tr>
<tr><td>Search domains</td><td><input type="text" name="search" value="{{.Search}}" style="width:100%"></td><td class="dim">offer, option 119</td><td><input type="checkbox" name="take_search"{{if .TakeSearch}} checked{{end}} aria-label="Take the search domains"></td></tr>
<tr><td>Lease time</td><td><input type="text" name="lease" value="{{.Lease}}" style="width:100%"></td><td class="dim">offer, option 51</td><td><input type="checkbox" name="take_lease"{{if .TakeLease}} checked{{end}} aria-label="Take the lease time"></td></tr>
<tr><td>NTP servers</td><td><input type="text" name="ntp" value="{{.NTP}}" style="width:100%"></td><td class="dim">offer, option 42</td><td><input type="checkbox" name="take_ntp"{{if .TakeNTP}} checked{{end}} aria-label="Take the NTP servers"></td></tr>
<tr><td>MTU</td><td><input type="text" name="mtu" value="{{.MTU}}" style="width:100%"></td><td class="dim">offer, option 26</td><td><input type="checkbox" name="take_mtu"{{if .TakeMTU}} checked{{end}} aria-label="Take the MTU"></td></tr>
{{range .Extra}}<tr><td>{{.Label}}</td><td class="mono" title="{{.Display}}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{.Display}}<input type="hidden" name="extra" value="{{.Value}}"></td>{{if .Takeable}}<td class="dim">offer, option {{.Code}}</td><td><input type="checkbox" name="take_extra" value="{{.Value}}"{{if .Taken}} checked{{end}} aria-label="Take option {{.Code}}"></td>{{else}}<td class="warn" title="There is no way to store this value so that clients get exactly the bytes that were offered. Set the option by hand on the scope if you need it.">option {{.Code}}, set by hand</td><td><input type="checkbox" disabled aria-label="Option {{.Code}} cannot be taken over"></td>{{end}}</tr>
{{end}}
<tr><td>Virtual address (VIP)</td><td><input type="text" name="vip" value="{{.VIP}}" required style="width:100%"></td><td class="warn">checked before staging</td><td></td></tr>
<tr><td>Core addresses</td><td class="mono">{{if .CoreAddrs}}{{.CoreAddrs}}{{else}}<span class="dim">given when the change is committed</span>{{end}}</td><td class="warn" title="From the address suffixes in the scope defaults.">checked before staging</td><td></td></tr>
<tr><td>DHCP range</td><td><input type="text" name="start" value="{{.Start}}" placeholder="from" required style="width:48%"> – <input type="text" name="end" value="{{.End}}" placeholder="to" required style="width:48%"></td><td class="warn">an offer does not tell</td><td></td></tr>
</tbody></table></div>
{{with .ClientCount}}<p>{{.}} chosen client(s) come with this scope. Pool clients need an address inside the DHCP range; their leases are written now and run for the scope's lease time.</p>{{end}}
<p class="dim">{{with .Server}}Filled in from the offer of {{.}}. {{end}}The scope is staged disabled and waits on Pending changes. Import its reservations on the scope's page, and enable it when you decide to: if the old DHCP server is still on by then, both will answer on this VLAN.</p>
<p class="form-actions"><a href="/probes/vlans" class="btn-cancel">Cancel</a><button type="submit" class="btn-primary">Check the addresses and stage</button></p>
</form>
</section>
{{else}}{{if .Probed}}<p>No DHCP server answered on VLAN {{.VLAN}} within 4 seconds.</p>
{{with .Scope}}<p class="dim">This VLAN is scope <a href="/scopes/{{.}}">{{.}}</a>.</p>{{end}}{{end}}
` + vlanProbeAgainHTML + `
{{end}}{{end}}
`))

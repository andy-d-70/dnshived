package main

import (
	"net/netip"
	"strconv"
	"strings"
)

type scopeFact struct {
	Label, Value, Warn string
	Wide               bool
}

// Facts are the read-only details of the scope shown above the editor.
func (d scopeDetailData) Facts() []scopeFact {
	sc := d.EditScope
	or := func(v, empty string) string {
		if strings.TrimSpace(v) == "" {
			return empty
		}
		return v
	}
	network := "—"
	if p, err := netip.ParsePrefix(d.VIP); err == nil {
		network = p.Masked().String()
	}
	vlan := "untagged"
	if sc.VLANID != 0 {
		vlan = strconv.Itoa(sc.VLANID)
	}
	options, lines := "none", sc.DHCPOptions
	if len(sc.DHCPOptions) > 0 {
		options = strings.Join(sc.DHCPOptions, "  ·  ")
	} else if len(d.DefaultDHCPOptions) > 0 {
		lines = d.DefaultDHCPOptions
		options = "cluster default: " + strings.Join(lines, "  ·  ")
	}
	gateway := scopeFact{Label: "Gateway", Value: or(d.Gateway, "—")}
	if router, ok := routerOption(lines); ok && router != strings.TrimSpace(d.Gateway) {
		gateway.Warn = "clients get " + or(router, "no gateway") + ": an option 3 line replaces this field"
	}
	return []scopeFact{
		{Label: "Network", Value: network},
		{Label: "VIP", Value: or(d.VIP, "—")},
		gateway,
		{Label: "DHCP pool", Value: or(d.DHCPStart, "—") + " – " + or(d.DHCPEnd, "—")},
		{Label: "Lease time", Value: or(sc.DHCPLeaseTime, "default")},
		{Label: "DNS for clients", Value: or(sc.ClientDNSServer, "dnshived")},
		{Label: "Trunk", Value: or(sc.Parent, "—")},
		{Label: "VLAN", Value: vlan},
		{Label: "VRRP ID", Value: strconv.Itoa(sc.VRRPID)},
		{Label: "Preferred core", Value: or(sc.PreferredWorker, "—")},
		{Label: "DNS records", Value: strconv.Itoa(len(sc.DNSRecords))},
		{Label: "DHCP options", Value: options, Wide: true},
	}
}

func (d scopeDetailData) PoolBarClass() string { return poolUsageClass(d.PoolUsagePct) }

// AuthorityProblem opens the authority section by itself.
func (d scopeDetailData) AuthorityProblem() bool {
	if d.EditScope.DNSMasqDisabled {
		return false
	}
	for _, c := range d.Check.Checks {
		if !c.Pass {
			return true
		}
	}
	return false
}

const scopeViewStyleHTML = `<style>
.scope-card{padding:.6rem .9rem .7rem}
.sc-head{display:flex;align-items:center;justify-content:space-between}
.sc-head h2{margin:0 0 .5rem}
.sc-usage{display:flex;align-items:center;gap:.6rem;margin-bottom:.6rem}
.sc-bar{flex:1;height:.55rem;border-radius:6px;background:color-mix(in srgb,var(--text) 10%,transparent);overflow:hidden}
.sc-bar i{display:block;height:100%;max-width:100%;background:var(--accent)}
.sc-bar.warn i{background:#d98a00}
.sc-bar.crit i{background:#d33a3a}
.sc-num{font-variant-numeric:tabular-nums;min-width:15rem;text-align:right}
.sc-facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.45rem 1.2rem;margin:0}
.sc-facts .wide{grid-column:1/-1}
.sc-facts dt{font-size:12px;opacity:.7}
.sc-facts dd{margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sc-facts .wide dd{white-space:normal;max-height:4.4em;overflow:auto;overflow-wrap:anywhere}
.sc-facts dd .warn{display:block;white-space:normal;font-size:12px}
.sc-all{margin:.6rem 0 .3rem;text-align:right;font-size:12px}
details.sc-sec{border:1px solid var(--border);border-radius:10px;background:var(--panel);padding:0 .9rem;margin:0 0 .6rem}
details.sc-sec[open]{padding-bottom:.7rem}
details.sc-sec>summary{cursor:pointer;padding:.55rem 0;font-weight:600}
details.sc-sec[open]>summary{margin-bottom:.3rem}
</style>`

const scopeSectionsHTML = `<script>
(function(){
var all=function(){return Array.prototype.slice.call(document.querySelectorAll('details.sc-sec'))};
function key(d){return'scope-sec:'+d.dataset.sec}
function reveal(){
  var t=location.hash.length>1&&document.getElementById(location.hash.slice(1));
  var d=t&&t.closest('details.sc-sec');
  if(d){d.open=true;t.scrollIntoView()}
}
all().forEach(function(d){
  if(!d.hasAttribute('data-problem')){
    try{var v=localStorage.getItem(key(d));if(v!==null)d.open=v==='1'}catch(e){}
  }
  d.querySelector('summary').addEventListener('click',function(){
    setTimeout(function(){try{localStorage.setItem(key(d),d.open?'1':'0')}catch(e){}});
  });
});
document.addEventListener('click',function(e){
  var a=e.target.closest('[data-sec-all]');if(!a)return;
  e.preventDefault();
  all().forEach(function(d){d.open=a.dataset.secAll==='1';try{localStorage.setItem(key(d),a.dataset.secAll)}catch(x){}});
});
window.addEventListener('hashchange',reveal);
reveal();
})();
</script>`

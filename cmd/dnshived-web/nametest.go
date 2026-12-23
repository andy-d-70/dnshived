// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const nameTestMax = 64

type nameTestItem struct {
	Name string `json:"name"`
	Type string `json:"type"`
	want string
}

type nameTestAnswer struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Answered bool     `json:"answered"`
	RCode    int      `json:"rcode"`
	Data     []string `json:"data"`
	Error    string   `json:"error"`
}

type nameTestReply struct {
	Scope   string           `json:"scope"`
	Server  string           `json:"server"`
	Results []nameTestAnswer `json:"results"`
}

// nameVerdict is one tested name as the page shows it. State is ok, other, none or err.
type nameVerdict struct {
	State string `json:"state"`
	Short string `json:"short"`
	Text  string `json:"text"`
}

// nameTestCall is replaced in tests.
var nameTestCall = func(host NodeConfig, scope string, items []nameTestItem) (nameTestReply, error) {
	var out nameTestReply
	body, err := json.Marshal(map[string]any{"scope": scope, "names": items})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequest(http.MethodPost, host.baseURL()+"/api/v1/name-test", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if host.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+host.AdminToken)
	}
	cl := *refreshProbeClient
	cl.Timeout = 45 * time.Second
	resp, err := cl.Do(req)
	if err != nil {
		return out, fmt.Errorf("the probe host did not answer: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, fmt.Errorf("read the probe host's answer: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return out, errors.New("this probe host cannot test names yet: update it to this version")
	default:
		return out, fmt.Errorf("the probe host says: %s", strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("read the probe host's answer: %w", err)
	}
	return out, nil
}

func sameDNSData(a, b string) bool {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX == nil && errY == nil {
		return x == y
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func judgeName(item nameTestItem, a nameTestAnswer) nameVerdict {
	v := func(state, short, text string) nameVerdict {
		return nameVerdict{State: state, Short: short, Text: item.Name + " " + item.Type + ": " + text}
	}
	switch {
	case a.Error != "":
		return v("err", "not tested", a.Error)
	case !a.Answered:
		return v("err", "no reply", "the DNS server did not reply in time")
	case a.RCode == 3:
		return v("none", "no such name", "the DNS server does not know this name")
	case a.RCode != 0:
		return v("none", fmt.Sprintf("rcode %d", a.RCode), fmt.Sprintf("the DNS server refused or failed (rcode %d)", a.RCode))
	case len(a.Data) == 0:
		return v("none", "no "+item.Type+" record", "the name exists, but has no "+item.Type+" record")
	}
	got := strings.Join(a.Data, ", ")
	switch item.Type {
	case "A", "AAAA":
		if item.want != "" && !slices.ContainsFunc(a.Data, func(d string) bool { return sameDNSData(d, item.want) }) {
			return v("other", got, "answers "+got+", expected "+item.want)
		}
	}
	return v("ok", got, "answers "+got)
}

// parseNameTests reads the "name|type|expected" entries of the form.
func parseNameTests(entries []string) ([]nameTestItem, error) {
	if len(entries) == 0 || len(entries) > nameTestMax {
		return nil, fmt.Errorf("1 to %d names are needed", nameTestMax)
	}
	items := make([]nameTestItem, len(entries))
	for i, e := range entries {
		name, rest, _ := strings.Cut(e, "|")
		typ, want, _ := strings.Cut(rest, "|")
		if name == "" || len(name) > 253 || typ == "" || len(typ) > 8 || len(want) > 512 {
			return nil, errors.New("an entry is not name|type|expected")
		}
		items[i] = nameTestItem{Name: name, Type: typ, want: want}
	}
	return items, nil
}

// handleNameTest (POST /names/test) has a probe host ask DNS for names and judges the answers.
func handleNameTest(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		items, err := parseNameTests(r.PostForm["t"])
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hosts := ref.Load().ProbeHosts
		if len(hosts) == 0 {
			http.Error(w, "no probe host is set up, so there is nothing to test from", http.StatusConflict)
			return
		}
		var reply nameTestReply
		var from string
		for _, h := range hosts {
			if reply, err = nameTestCall(h, r.PostForm.Get("scope"), items); err == nil {
				from = h.Name
				break
			}
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if len(reply.Results) != len(items) {
			http.Error(w, "the probe host's answer does not match the question", http.StatusBadGateway)
			return
		}
		out := make([]nameVerdict, len(items))
		for i, item := range items {
			out[i] = judgeName(item, reply.Results[i])
			out[i].Text += fmt.Sprintf(" (probe host %s asked %s, scope %s)", from, reply.Server, reply.Scope)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": out}) // the client went away; nothing to report to
	}
}

// nameTestHTML tests the names of rows marked with data-tn (names), data-tw (expected), data-tt (type) and
// data-tscope. A [data-ntest] button tests its row, [data-ntest-sel] the selected rows, [data-ntest-all] every row.
const nameTestHTML = `<style>
.nt-mark{display:inline-block;width:1.1em;font-weight:700}
.nt-mark[data-nt=ok]{color:var(--ok)}.nt-mark[data-nt=other],.nt-mark[data-nt=none]{color:#d33a3a}.nt-mark[data-nt=err],.nt-mark[data-nt=wait]{color:var(--muted)}
.nt-text{margin-right:.45rem;font-size:12px;color:var(--muted)}
.nt-mark:empty,.nt-text:empty{display:none}
</style>
<script>
(function(){
if(window.dhNameTest)return;window.dhNameTest=1;
var queue=Promise.resolve();
var icons={ok:'\u2713',other:'\u2717',none:'\u2717',err:'?',wait:'\u2026'},rank={ok:0,err:1,other:2,none:3};
function show(tr,state,text,title){
 var cell=tr.querySelector('[data-nt-cell]');if(!cell)return;
 var m=cell.querySelector('.nt-mark'),t=cell.querySelector('.nt-text');
 if(!m){m=document.createElement('span');m.className='nt-mark';cell.insertBefore(m,cell.firstChild);t=document.createElement('span');t.className='nt-text';cell.insertBefore(t,m.nextSibling)}
 m.dataset.nt=state;m.textContent=icons[state]||'';t.textContent=state==='ok'?'':text;cell.title=title;
}
function entries(tr){
 var type=tr.dataset.tt||'A',want=type==='A'||type==='AAAA'?tr.dataset.tw||'':'';
 return (tr.dataset.tn||'').split(/[,\s]+/).filter(function(n){return n.length<254&&/^[A-Za-z0-9._@-]+$/.test(n)}).map(function(n){return n+'|'+type+'|'+want});
}
function ask(scope,part){
 var body=new URLSearchParams();body.append('scope',scope);
 var list=[];part.forEach(function(p){p.list.forEach(function(e){list.push(e);body.append('t',e)})});
 return fetch('/names/test',{method:'POST',body:body,headers:{Accept:'application/json'},credentials:'same-origin'}).then(function(r){
  if(r.redirected||r.status===401)throw new Error('you are logged out, reload the page');
  if(!r.ok)return r.text().then(function(t){throw new Error(t.trim()||'status '+r.status)});
  return r.json();
 }).then(function(res){
  var at=0;
  part.forEach(function(p){
   var got=res.results.slice(at,at+p.list.length);at+=p.list.length;
   var worst=got.reduce(function(a,b){return rank[b.state]>rank[a.state]?b:a},got[0]);
   show(p.tr,worst.state,worst.short,got.map(function(g){return g.text}).join('\n'));
  });
 }).catch(function(x){part.forEach(function(p){show(p.tr,'err','test failed',x.message)})});
}
function test(rows){
 var by={};
 rows.forEach(function(tr){
  var list=entries(tr).slice(0,64);
  if(!list.length){show(tr,'err','no name','this entry has no name to test');return}
  show(tr,'wait','testing…','');
  var k=tr.dataset.tscope||'';(by[k]=by[k]||[]).push({tr:tr,list:list});
 });
 Object.keys(by).forEach(function(scope){
  var parts=[],part=[],n=0;
  by[scope].forEach(function(p){if(n+p.list.length>64){parts.push(part);part=[];n=0}part.push(p);n+=p.list.length});
  if(part.length)parts.push(part);
  parts.forEach(function(q){queue=queue.then(function(){return ask(scope,q)})});
 });
}
function rowsOf(sel){
 var picked=[];try{picked=JSON.parse(sessionStorage.getItem('sel:'+sel)||'[]')}catch(e){}
 return Array.prototype.filter.call(document.querySelectorAll('input.rowsel[data-sel="'+sel+'"]'),function(b){return picked.indexOf(b.value)>=0}).map(function(b){return b.closest('tr')});
}
document.addEventListener('click',function(e){
 var b=e.target.closest&&e.target.closest('[data-ntest],[data-ntest-sel],[data-ntest-all],[data-ntest-checked]');
 if(!b)return;
 e.preventDefault();
 var d=b.closest('details.row-menu');if(d)d.open=false;
 if(b.hasAttribute('data-ntest'))test([b.closest('tr')]);
 else if(b.hasAttribute('data-ntest-sel'))test(rowsOf(b.getAttribute('data-ntest-sel')));
 else if(b.hasAttribute('data-ntest-checked'))test(Array.prototype.map.call(document.querySelectorAll('input.sel:checked'),function(c){return c.closest('tr')}));
 else test(Array.prototype.slice.call(document.querySelectorAll('tr[data-tn]')));
});
})();
</script>`

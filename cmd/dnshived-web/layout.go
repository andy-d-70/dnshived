// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"html/template"
	"log"
	"net/http"
	"strings"
)

// navHTML is the shared, two-line nav bar for every page.
const comboboxScriptHTML = `<script>
var comboMax=200;
function dnshivedInitCombos(){
  document.querySelectorAll('select.js-combo').forEach(function(sel){
    if(sel.dataset.comboReady) return;
    sel.dataset.comboReady='1';
    var wrap=document.createElement('span');
    wrap.className='combo';
    sel.parentNode.insertBefore(wrap,sel);
    var input=document.createElement('input');
    input.type='text';
    input.className='combo-input';
    input.autocomplete='off';
    input.setAttribute('role','combobox');
    input.setAttribute('aria-expanded','false');
    input.setAttribute('aria-label',sel.getAttribute('name')||'');
    var list=document.createElement('div');
    list.className='combo-list';
    list.hidden=true;
    wrap.appendChild(input);
    wrap.appendChild(list);
    wrap.appendChild(sel);
    sel.style.display='none';
    sel.tabIndex=-1;
    var active=-1;
    function selectedLabel(){
      var o=sel.options[sel.selectedIndex];
      return o?o.textContent:'';
    }
    function syncFromSelect(){ input.value=selectedLabel(); }
    syncFromSelect();
    function close(){ list.hidden=true; input.setAttribute('aria-expanded','false'); active=-1; }
    function highlight(){
      var items=list.querySelectorAll('.combo-item');
      items.forEach(function(el,i){
        if(i===active){ el.classList.add('combo-item-active'); el.scrollIntoView({block:'nearest'}); }
        else el.classList.remove('combo-item-active');
      });
    }
    function choose(opt){
      sel.value=opt.value;
      input.value=opt.textContent;
      close();
      sel.dispatchEvent(new Event('change',{bubbles:true}));
    }
    function open(query){
      var q=(query||'').toLowerCase();
      var exact=[],prefix=[],rest=[];
      for(var i=0;i<sel.options.length;i++){
        var o=sel.options[i];
        var t=o.textContent.toLowerCase();
        if(t===q || o.value.toLowerCase()===q) exact.push(o);
        else if(t.indexOf(q)===0) prefix.push(o);
        else if(t.indexOf(q)!==-1) rest.push(o);
      }
      var all=exact.concat(prefix,rest);
      var matches=all.slice(0,comboMax);
      list.innerHTML='';
      if(matches.length===0){
        var e=document.createElement('div');
        e.className='combo-empty';
        e.textContent='no match';
        list.appendChild(e);
        list.hidden=false;
        input.setAttribute('aria-expanded','true');
        active=-1;
        return;
      }
      matches.forEach(function(o){
        var item=document.createElement('div');
        item.className='combo-item';
        item.textContent=o.textContent;
        item.addEventListener('mousedown',function(ev){ ev.preventDefault(); choose(o); });
        list.appendChild(item);
      });
      if(all.length>matches.length){
        var more=document.createElement('div');
        more.className='combo-more';
        more.textContent=(all.length-matches.length)+' more — type to narrow';
        more.addEventListener('mousedown',function(ev){ ev.preventDefault(); });
        list.appendChild(more);
      }
      active=0;
      highlight();
      list.hidden=false;
      input.setAttribute('aria-expanded','true');
    }
    var keepSelection=false;
    input.addEventListener('focus',function(){
      open(input.value===selectedLabel()?'':input.value);
      input.select();
      keepSelection=true;
    });
    input.addEventListener('mouseup',function(ev){
      if(keepSelection){ ev.preventDefault(); keepSelection=false; }
    });
    input.addEventListener('input',function(){ open(input.value); });
    input.addEventListener('keydown',function(ev){
      var items=list.querySelectorAll('.combo-item');
      if(ev.key==='ArrowDown'){
        ev.preventDefault();
        if(list.hidden){ open(input.value); return; }
        active=Math.min(active+1,items.length-1);
        highlight();
      }else if(ev.key==='ArrowUp'){
        ev.preventDefault();
        active=Math.max(active-1,0);
        highlight();
      }else if(ev.key==='Enter'){
        if(!list.hidden && active>=0 && items[active]){
          ev.preventDefault();
          items[active].dispatchEvent(new Event('mousedown'));
        }
      }else if(ev.key==='Escape'){
        close();
        syncFromSelect();
      }
    });
    input.addEventListener('blur',function(){
      keepSelection=false;
      setTimeout(function(){
        if(input.value.toLowerCase()!==selectedLabel().toLowerCase()){
          var found=null;
          for(var i=0;i<sel.options.length;i++){
            if(sel.options[i].textContent.toLowerCase()===input.value.toLowerCase()){ found=sel.options[i]; break; }
          }
          if(found){
            sel.value=found.value;
            input.value=found.textContent;
            sel.dispatchEvent(new Event('change',{bubbles:true}));
          }else{
            syncFromSelect();
          }
        }
        close();
      },150);
    });
  });
}
document.addEventListener('DOMContentLoaded', dnshivedInitCombos);
</script>`

const logModalScriptHTML = `<script>
function showLogModal(title, url, linkEl){
  var dlg=document.getElementById('log-modal');
  if(!dlg) return true; // no modal on this page — let the real link navigate
  document.getElementById('log-modal-title').textContent=title;
  document.getElementById('log-modal-body').textContent='loading…';
  dlg.showModal();
  fetch(url).then(function(r){ return r.text(); }).then(function(t){
    document.getElementById('log-modal-body').textContent=t || '(empty)';
  }).catch(function(e){
    document.getElementById('log-modal-body').textContent='fetch failed: '+e;
  });
  return false;
}

// dnshivedReloadUnlessEdited reloads after a result dialog closes, but asks first
// when a field outside the submitted form holds text that was never saved.
function dnshivedReloadUnlessEdited(form){
  var edited=false;
  document.querySelectorAll('input,textarea,select').forEach(function(el){
    if(edited||(form&&form.contains(el))||el.type==='hidden'||el.type==='submit'||el.type==='button') return;
    if(el.tagName==='SELECT'){ for(var i=0;i<el.options.length;i++){ if(el.options[i].selected!==el.options[i].defaultSelected) edited=true; } }
    else if(el.type==='checkbox'||el.type==='radio'){ if(el.checked!==el.defaultChecked) edited=true; }
    else if(el.value!==el.defaultValue){ edited=true; }
  });
  if(!edited||confirm('This page has changes you have not saved. Reload anyway?')) location.reload();
}

// submitFormInModal POSTs the form via fetch, shows the plain-text result
// in the log modal and reloads the page on close.
function submitFormInModal(form, title){
  var dlg=document.getElementById('log-modal');
  if(!dlg) return true; // no modal on this page — let the form submit normally
  document.getElementById('log-modal-title').textContent=title;
  document.getElementById('log-modal-body').textContent='working…';
  dlg.showModal();
  fetch(form.action, {method:'POST', body:new FormData(form)}).then(function(r){ return r.text(); }).then(function(t){
    document.getElementById('log-modal-body').textContent=t || '(empty)';
  }).catch(function(e){
    document.getElementById('log-modal-body').textContent='request failed: '+e;
  });
  dlg.addEventListener('close', function(){ dnshivedReloadUnlessEdited(form); }, {once:true});
  return false;
}

// submitFormAsConsole narrates steps line by line while the real request
// runs, then shows the server's actual response.
function submitFormAsConsole(form, title, steps){
  var dlg=document.getElementById('log-modal');
  if(!dlg) return true; // no modal on this page — let the form submit normally
  document.getElementById('log-modal-title').textContent=title;
  var body=document.getElementById('log-modal-body');
  body.textContent='';
  dlg.showModal();
  var i=0;
  var timer=setInterval(function(){
    if(i>=steps.length){ clearInterval(timer); return; }
    body.textContent += (body.textContent?'\n':'') + steps[i];
    i++;
  }, 450);
  fetch(form.action, {method:'POST', body:new FormData(form)}).then(function(r){ return r.text(); }).then(function(t){
    clearInterval(timer);
    body.textContent = steps.join('\n') + '\n\n' + (t || '(empty)');
  }).catch(function(e){
    clearInterval(timer);
    body.textContent = steps.join('\n') + '\n\nrequest failed: '+e;
  });
  dlg.addEventListener('close', function(){ dnshivedReloadUnlessEdited(form); }, {once:true});
  return false;
}
</script>`

const navBrandMarkSVG = `<svg class="brand-mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" aria-hidden="true"><path d="M 16 46 A 24 24 0 0 1 32 10" fill="none" class="ring-dim" stroke-width="4" stroke-linecap="round"/><path d="M 48 46 A 24 24 0 0 1 16 46" fill="none" class="ring-dim" stroke-width="4" stroke-linecap="round"/><path d="M 32 10 A 24 24 0 0 1 48 46" fill="none" class="auth" stroke-width="5" stroke-linecap="round"/><circle cx="32" cy="10" r="6" class="nd" stroke="none"/><circle cx="16" cy="46" r="6" class="nd" stroke="none"/><circle cx="48" cy="46" r="6" class="nd" stroke="none"/></svg>`

const navHTML = `<script>document.documentElement.classList.add('js')</script>
<script>(function(){var pop=null;function close(){if(pop){pop.remove();pop=null;}}
document.addEventListener('click',function(e){var ico=e.target.closest&&e.target.closest('.info-ico');
if(!ico){close();return;}
var txt=ico.getAttribute('data-tip')||ico.getAttribute('title');if(!txt)return;
ico.setAttribute('data-tip',txt);ico.removeAttribute('title');
var again=pop&&pop._for===ico;close();if(again)return;
pop=document.createElement('div');pop._for=ico;pop.className='info-pop';pop.setAttribute('role','tooltip');pop.textContent=txt;
document.body.appendChild(pop);var r=ico.getBoundingClientRect();
var left=Math.max(8,Math.min(r.left+window.scrollX,window.scrollX+document.documentElement.clientWidth-pop.offsetWidth-8));
pop.style.left=left+'px';pop.style.top=(r.bottom+window.scrollY+6)+'px';});
document.addEventListener('keydown',function(e){if(e.key==='Escape')close();});
document.addEventListener('mouseover',function(e){var ico=e.target.closest&&e.target.closest('.info-ico[data-tip]');if(ico&&!ico.title&&!(pop&&pop._for===ico))ico.title=ico.getAttribute('data-tip');});
})();</script>
` + jobScriptHTML + `
<div class="nav-outer">
<nav id="mainnav" aria-label="{{t "nav.label"}}">
<a href="/" class="nav-item brand" title="{{t "nav.overview.title"}}" data-match="/,/status"><span class="nav-name">` + navBrandMarkSVG + ` dnshived</span></a>
<button type="button" class="nav-menu-toggle" id="nav-menu-toggle" aria-expanded="false" aria-controls="mainnav" onclick="dnshivedToggleNav()">&#9776; {{t "nav.menu"}}</button>
<a href="/scopes" class="nav-item" title="{{t "nav.scopes.title"}}" data-match="/scopes,/topology,/config/scopes"><span class="nav-name">{{t "nav.scopes"}}</span></a>
<a href="/probes" class="nav-item" title="{{t "nav.probes.title"}}" data-match="/probes,/config/probe-parallel"><span class="nav-name">{{t "nav.probes"}}</span></a>
<span class="nav-sep" aria-hidden="true"></span>
<a href="/hosts" class="nav-item" title="{{t "nav.dhcp.title"}}" data-match="/hosts,/simulator,/config/dhcp,/optionsets,/groups,/rollout"><span class="nav-name">{{t "nav.dhcp"}}</span></a>
<a href="/shelf" class="nav-item" title="{{t "nav.shelf.title"}}" data-match="/shelf"><span class="nav-name">{{t "nav.shelf"}}</span></a>
<a href="/config/domains" class="nav-item" title="{{t "nav.dns.title"}}" data-match="/config/dns,/config/domains,/templates,/dns/store"><span class="nav-name">{{t "nav.dns"}}</span></a>
<a href="/users" class="nav-item" title="{{t "nav.security.title"}}" data-match="/security,/users,/config/mail,/password"><span class="nav-name">{{t "nav.security"}}</span></a>
<a href="/notify" class="nav-item" title="{{t "nav.notify.title"}}" data-match="/notify"><span class="nav-name">{{t "nav.notify"}}</span></a>
<a href="/backup" class="nav-item" title="{{t "nav.maintenance.title"}}" data-match="/backup,/config/export"><span class="nav-name">{{t "nav.maintenance"}}</span></a>
<a href="/config" class="nav-item" title="{{t "nav.cluster.title"}}" data-match="/config"><span class="nav-name">{{t "nav.cluster"}}</span></a>
<a href="/logs" class="nav-item" title="{{t "nav.logs.title"}}" data-match="/logs,/audit,/daemons"><span class="nav-name">{{t "nav.logs"}}</span></a>
</nav>
<a href="/pending" class="nav-item nav-pending-btn" title="{{t "nav.pending.title"}}" data-match="/pending"><span class="nav-name">{{t "nav.pending"}}<span id="pending-marker" title="{{t "nav.pending.marker"}}" style="visibility:hidden;margin-left:.3rem">&#9679;</span></span></a>
<button type="button" id="theme_switcher" class="nav-theme-select" onclick="dnshivedCycleTheme()" title="{{t "theme.scheme"}} — {{t "theme.cycle"}}">{{t "theme.button"}}</button>
<details class="user-menu" id="user-menu"><summary class="nav-theme-select" title="{{t "account.title"}}"><span id="user-name">{{t "account.label"}}</span><span aria-hidden="true">&#9662;</span></summary>
<div class="user-menu-list"><a href="/whatsnew">{{t "account.whatsnew"}}</a><a href="/password">{{t "account.password"}}</a><form method="post" action="/logout"><button type="submit" title="{{t "account.logout.title"}}">{{t "account.logout"}}</button></form>{{range languages}}{{if ne .Code lang}}<a href="/language?lang={{.Code}}">{{.Name}}</a>{{end}}{{end}}</div></details>
</div>
<script>
document.addEventListener('click',function(e){var m=document.getElementById('user-menu');if(m&&m.open&&!m.contains(e.target)){m.removeAttribute('open')}});
function pollPendingMarker(){
  if(document.hidden) return;
  fetch('/api/pending-summary').then(function(r){return r.json();}).then(function(d){
    if(window.dnshivedJobChip)window.dnshivedJobChip(d.job);
    var m=document.getElementById('pending-marker');
    var u=document.getElementById('user-name');if(u&&d.user){u.textContent=d.user;u.title=d.user}
    if(d.hasChanges){
      m.className='warn';
      m.style.visibility='visible';
    }else{
      m.style.visibility='hidden';
    }
  }).catch(function(){});
}
pollPendingMarker();
setInterval(pollPendingMarker, 1000);
document.addEventListener('visibilitychange', function(){ if(!document.hidden) pollPendingMarker(); });
function dnshivedToggleNav(){
  var n=document.getElementById('mainnav'),b=document.getElementById('nav-menu-toggle');
  var open=n.classList.toggle('open');
  b.setAttribute('aria-expanded',open?'true':'false');
}
// The item with the longest matching path prefix is the current page.
(function(){
  var path=location.pathname,best=null,bestLen=-1;
  document.querySelectorAll('.nav-outer a[data-match]').forEach(function(a){
    a.getAttribute('data-match').split(',').forEach(function(p){
      var hit=(p==='/')?(path==='/'):(path===p||path.indexOf(p+'/')===0);
      if(hit&&p.length>bestLen){best=a;bestLen=p.length;}
    });
  });
  if(best)best.setAttribute('aria-current','page');
})();
// Click-to-cycle color scheme, persisted in
// localStorage['dnshived-theme'].
var DNSHIVED_THEME_CYCLE = ['normal', 'glowing', 'dark'];
var DNSHIVED_THEME_LABELS = {normal: {{t "theme.normal"}}, glowing: {{t "theme.glowing"}}, dark: {{t "theme.dark"}}};
function dnshivedApplyTheme(t){
  if(t==='normal'){ document.documentElement.removeAttribute('data-theme'); }
  else { document.documentElement.setAttribute('data-theme', t); }
  var btn=document.getElementById('theme_switcher');
  if(btn) btn.title={{t "theme.scheme"}}+': '+(DNSHIVED_THEME_LABELS[t]||DNSHIVED_THEME_LABELS.normal)+' — '+{{t "theme.cycle"}};
}
(function(){
  try{ dnshivedApplyTheme(localStorage.getItem('dnshived-theme')||'normal'); }catch(e){}
})();
// Tabs: every .tab-host holds .tab-pane[data-tab] sections, in any nesting. Without
// this script all panes simply stay visible. A hash such as #discovered opens the
// pane that holds that element; an invalid field in a hidden pane opens its pane.
function dnshivedInitTabs(){
  document.querySelectorAll('.tab-host').forEach(function(host,hostIndex){
    var tabKey='dnshived-tab:'+location.pathname+':'+hostIndex;
    var panes=[].slice.call(host.querySelectorAll('.tab-pane[data-tab]'));
    var extra=[];
    try{ extra=JSON.parse(host.getAttribute('data-extra-tabs')||'[]'); }catch(e){}
    if(panes.length+extra.length<2){ host.classList.add('tabs-skip'); return; }
    panes.forEach(function(p,i){p.__i=i;});
    panes.sort(function(a,b){return ((+a.dataset.tabOrder||999)-(+b.dataset.tabOrder||999))||(a.__i-b.__i);});
    var strip=document.createElement('div');
    strip.className='tabs';
    strip.setAttribute('role','tablist');
    var btns=[];
    function show(p){
      panes.forEach(function(x){x.classList.toggle('active',x===p);});
      btns.forEach(function(b){b.setAttribute('aria-selected',b.__pane===p?'true':'false');});
      host.querySelectorAll('.tab-submit').forEach(function(el){
        var f=el.closest('form');
        el.style.display=(f&&f.contains(p))?'':'none';
      });
    }
    panes.forEach(function(p){
      var b=document.createElement('button');
      b.type='button';
      b.setAttribute('role','tab');
      b.textContent=p.getAttribute('data-tab');
      b.__pane=p;
      b.onclick=function(){
        show(p);
        try{ if(p.id) history.replaceState(null,'','#'+p.id); }catch(e){}
        try{ if(p.id) sessionStorage.setItem(tabKey,p.id); }catch(e){}
      };
      strip.appendChild(b);
      btns.push(b);
    });
    extra.forEach(function(x){
      var a=document.createElement('a');
      a.className='tab-link';
      a.textContent=x[0];
      a.href=x[1];
      var before=null;
      if(x[2]){ btns.forEach(function(b){ if(!before&&b.textContent===x[2]) before=b; }); }
      strip.insertBefore(a,before);
    });
    host.insertBefore(strip,host.firstChild);
    host.classList.add('tabs-ready');
    function fromHash(){
      var id=location.hash.slice(1);
      try{ id=decodeURIComponent(id); }catch(e){}
      if(!id) return null;
      var el=document.getElementById(id);
      if(!el) return null;
      for(var i=0;i<panes.length;i++){ if(panes[i]===el||panes[i].contains(el)) return {p:panes[i],el:el}; }
      return null;
    }
    var h=fromHash();
    var first=panes.filter(function(p){return p.hasAttribute('data-tab-default');})[0]||panes[0];
    var start=h?h.p:first;
    if(!h){
      var saved='', nav=performance.getEntriesByType&&performance.getEntriesByType('navigation')[0];
      try{ if(nav&&(nav.type==='reload'||nav.type==='back_forward')) saved=sessionStorage.getItem(tabKey)||''; }catch(e){}
      for(var k=0;k<panes.length;k++){ if(saved&&panes[k].id===saved) start=panes[k]; }
    }
    show(start);
    if(h&&h.el!==h.p) h.el.scrollIntoView();
    window.addEventListener('hashchange',function(){var n=fromHash(); if(n) show(n.p);});
    host.addEventListener('invalid',function(e){
      for(var i=0;i<panes.length;i++){
        if(panes[i].contains(e.target)){ if(!panes[i].classList.contains('active')) show(panes[i]); break; }
      }
    },true);
  });
}
document.addEventListener('DOMContentLoaded', dnshivedInitTabs);
// A cell whose text is cut off by the fixed layout gets the full text as its tooltip.
function dnshivedFitTitles(root){
  (root||document).querySelectorAll('.scope-table td,.scope-table th,.card td').forEach(function(el){
    if(el.title||el.scrollWidth<=el.clientWidth+1) return;
    el.title=el.textContent.replace(/\s+/g,' ').trim();
  });
}
document.addEventListener('DOMContentLoaded', function(){ dnshivedFitTitles(); });
// Line lists: a textarea marked data-line-list is shown as one line per entry with a
// menu (Edit, Copy, Delete). The textarea stays the source of truth and is what the
// form submits, so the server side does not change; "Edit as text" brings it back.
function dnshivedLineLists(){
  var menu=null,menuOwner=null,menuTimer=null;
  function closeMenu(){ if(menu){menu.hidden=true;} menuOwner=null; if(menuTimer){clearTimeout(menuTimer);menuTimer=null;} }
  function ensureMenu(){
    if(menu) return menu;
    menu=document.createElement('div');
    menu.className='row-menu-list ll-menu';
    menu.setAttribute('role','menu');
    menu.hidden=true;
    document.body.appendChild(menu);
    menu.addEventListener('mouseenter',function(){ if(menuTimer){clearTimeout(menuTimer);menuTimer=null;} });
    menu.addEventListener('mouseleave',function(){ menuTimer=setTimeout(closeMenu,400); });
    document.addEventListener('click',function(e){ if(menu&&!menu.hidden&&!menu.contains(e.target)&&!(e.target.closest&&e.target.closest('.ll-menu-btn'))) closeMenu(); });
    document.addEventListener('keydown',function(e){ if(e.key==='Escape') closeMenu(); });
    window.addEventListener('scroll',closeMenu,true);
    window.addEventListener('resize',closeMenu);
    return menu;
  }
  document.querySelectorAll('textarea[data-line-list]').forEach(function(ta){
    if(ta.dataset.llReady) return;
    ta.dataset.llReady='1';
    var wrap=document.createElement('div');
    wrap.className='line-list';
    var tools=document.createElement('div');
    tools.className='line-list-tools';
    var filter=document.createElement('input');
    filter.type='text';
    filter.placeholder='filter…';
    filter.setAttribute('aria-label','filter the lines');
    var count=document.createElement('span');
    count.className='dim';
    var spacer=document.createElement('span');
    spacer.style.flex='1';
    var toggle=document.createElement('button');
    toggle.type='button';
    toggle.className='mini';
    toggle.textContent='Edit as text';
    tools.appendChild(filter); tools.appendChild(count); tools.appendChild(spacer); tools.appendChild(toggle);
    var body=document.createElement('div');
    wrap.appendChild(tools); wrap.appendChild(body);
    ta.parentNode.insertBefore(wrap,ta);
    ta.hidden=true;
    var last=ta.value,editing=-1,showAll=false,LIMIT=100;
    function lines(){ return ta.value.split('\n').map(function(l){return l.replace(/\s+$/,'');}).filter(function(l){return l!=='';}); }
    function setLines(a){ ta.value=a.join('\n'); last=ta.value; ta.dispatchEvent(new Event('input',{bubbles:true})); render(); }
    function openMenu(btn,i){
      var m=ensureMenu();
      if(menuOwner===btn){ closeMenu(); return; }
      m.innerHTML='';
      [['Edit…',function(){editing=i;render();}],['Copy',function(){var a=lines();a.splice(i+1,0,a[i]);setLines(a);}],['Delete',function(){var a=lines();a.splice(i,1);setLines(a);},'danger']].forEach(function(it){
        var b=document.createElement('button');
        b.type='button';
        b.setAttribute('role','menuitem');
        b.textContent=it[0];
        if(it[2]) b.className=it[2];
        b.onclick=function(){ closeMenu(); it[1](); };
        m.appendChild(b);
      });
      m.hidden=false; m.style.visibility='hidden'; m.style.left='0px'; m.style.top='0px';
      var r=btn.getBoundingClientRect(),w=m.offsetWidth,h=m.offsetHeight;
      var left=Math.max(8,Math.min(r.right-w,window.innerWidth-w-8)),top=r.bottom+4;
      if(top+h>window.innerHeight-8) top=Math.max(8,r.top-h-4);
      m.style.left=left+'px'; m.style.top=top+'px'; m.style.visibility='visible';
      menuOwner=btn;
      m.querySelector('button').focus();
    }
    function render(){
      var a=lines(),q=filter.value.toLowerCase();
      filter.style.display=(a.length>8||q)?'':'none';
      body.innerHTML='';
      var shown=0,total=0;
      a.forEach(function(text,i){
        if(q&&text.toLowerCase().indexOf(q)<0) return;
        total++;
        if(!showAll&&shown>=LIMIT&&editing!==i) return;
        shown++;
        var row=document.createElement('div');
        row.className='line-list-row';
        if(editing===i){
          var inp=document.createElement('input');
          inp.type='text'; inp.className='edit'; inp.value=text;
          inp.setAttribute('aria-label','edit line '+(i+1));
          var ok=document.createElement('button'); ok.type='button'; ok.className='mini'; ok.textContent='Save';
          var no=document.createElement('button'); no.type='button'; no.className='mini'; no.textContent='Cancel';
          function save(){ var b=lines(); var v=inp.value.replace(/\s+$/,''); if(v==='') b.splice(i,1); else b[i]=v; editing=-1; setLines(b); }
          ok.onclick=save;
          no.onclick=function(){ editing=-1; render(); };
          inp.onkeydown=function(e){ if(e.key==='Enter'){e.preventDefault();save();} else if(e.key==='Escape'){editing=-1;render();} };
          row.appendChild(inp); row.appendChild(ok); row.appendChild(no);
          body.appendChild(row);
          setTimeout(function(){inp.focus();},0);
          return;
        }
        var code=document.createElement('code');
        code.textContent=text;
        var mb=document.createElement('button');
        mb.type='button';
        mb.className='mini ll-menu-btn';
        mb.textContent='☰';
        mb.setAttribute('aria-haspopup','menu');
        mb.setAttribute('aria-label','Actions for line '+(i+1));
        mb.onclick=function(e){ e.stopPropagation(); openMenu(mb,i); };
        row.appendChild(code); row.appendChild(mb);
        body.appendChild(row);
      });
      if(!a.length){ var e0=document.createElement('div'); e0.className='line-list-row dim'; e0.textContent='none yet'; body.appendChild(e0); }
      else if(total>shown){
        var more=document.createElement('div'); more.className='line-list-row';
        var mbtn=document.createElement('button'); mbtn.type='button'; mbtn.className='mini'; mbtn.textContent='Show all '+total;
        mbtn.onclick=function(){ showAll=true; render(); };
        more.appendChild(mbtn); body.appendChild(more);
      }
      count.textContent=a.length+(a.length===1?' line':' lines')+(q?' ('+total+' shown)':'');
    }
    filter.oninput=function(){ showAll=false; render(); };
    toggle.onclick=function(){
      var asText=ta.hidden;
      ta.hidden=!asText;
      body.hidden=asText; filter.hidden=asText; count.hidden=asText;
      toggle.textContent=asText?'Edit as text':'Show as list';
      if(!asText){ ta.focus(); } else { last=ta.value; render(); }
    };
    setInterval(function(){ if(!document.hidden&&ta.value!==last&&editing<0){ last=ta.value; render(); } },500);
    render();
  });
}
document.addEventListener('DOMContentLoaded', dnshivedLineLists);
// Stacked tables: a table marked data-stack turns each row into a small card on a phone;
// every cell gets its column heading as data-label for the CSS to show.
function dnshivedStackTables(){
  document.querySelectorAll('table[data-stack]').forEach(function(t){
    var rows=[].slice.call(t.rows),head=null,labels=[];
    for(var i=0;i<rows.length;i++){ if(rows[i].querySelector('th')){ head=rows[i]; break; } }
    if(!head) return;
    head.classList.add('stack-head');
    [].forEach.call(head.cells,function(c){ labels.push(c.textContent.replace(/\s+/g,' ').trim()); });
    rows.forEach(function(r){
      if(r===head) return;
      [].forEach.call(r.cells,function(c,i){ if(labels[i]&&!c.hasAttribute('colspan')) c.setAttribute('data-label',labels[i]); });
    });
  });
}
document.addEventListener('DOMContentLoaded', dnshivedStackTables);
function dnshivedCycleTheme(){
  var cur='normal';
  try{ cur=localStorage.getItem('dnshived-theme')||'normal'; }catch(e){}
  var idx=DNSHIVED_THEME_CYCLE.indexOf(cur);
  var next=DNSHIVED_THEME_CYCLE[(idx+1)%DNSHIVED_THEME_CYCLE.length];
  try{ localStorage.setItem('dnshived-theme', next); }catch(e){}
  dnshivedApplyTheme(next);
}
</script>` + idleScriptHTML + footerHTML + pagerScriptHTML + comboboxScriptHTML + columnsScriptHTML

// styleHTML is inserted right after <title> on every page (see its call
// sites).
const styleHTML = `<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/node-colors.css">
<script>(function(){try{var t=localStorage.getItem('dnshived-theme');if(t==='glowing'||t==='dark'){document.documentElement.setAttribute('data-theme',t);}}catch(e){}})();</script>
<style>
:root{
--fs-xs:.8rem;--fs-sm:.86rem;--fs-md:.9rem;--fs-lg:1rem;--fs-xl:1.1rem;--fs-h1:1.3rem;
--bg:#f2f4f7;--panel:#fff;--border:#dde1e7;--text:#1b1f24;--muted:#5f6772;
--accent:#2563eb;--head:#eaedf2;
--ok:#0a7a34;--warn:#955806;--crit:#c0392b;
--on-accent:#fff;--on-ok:#fff;--on-warn:#fff;--on-crit:#fff;
--core-1:#6d3fd1;--core-2:#0b7f8f;--core-3:#8a5a2b;--worker-probe:#080;
--tint-1:#f3eefc;--tint-2:#ebf6f7;--tint-3:#f7f0e8;--tint-crit:#fdeceb;
--nd-1:#d6455d;--nd-2:#2f9fd8;--nd-3:#ffffff;--nd-p:#7c3aed;--nd-fg-1:#fff;--nd-fg-2:#fff;--nd-fg-3:#1b1f24;--nd-fg-p:#fff;--nd-ring:rgba(0,0,0,.55);
/* --nav-h is the sticky nav's height; other sticky elements offset below it. */
--nav-h:4.8rem;
}
:root[data-theme="glowing"]{
--bg:#e6f2ff;--panel:#fff;--border:#b7d3f5;--text:#0b1220;--muted:#4a5b7a;
--accent:#0057e6;--head:#d2e8ff;
--ok:#006b27;--warn:#8f5200;--crit:#b8231a;
--on-accent:#fff;--on-ok:#fff;--on-warn:#fff;--on-crit:#fff;
--core-1:#6d3fd1;--core-2:#0b7f8f;--core-3:#8a5a2b;--worker-probe:#006b27;
--tint-1:#e3d8fa;--tint-2:#cdeaee;--tint-3:#eadccb;--tint-crit:#ffd6d0;
--nd-1:#c8283f;--nd-2:#1f8fcf;--nd-3:#ffffff;--nd-p:#6d28d9;--nd-fg-1:#fff;--nd-fg-2:#fff;--nd-fg-3:#0b1220;--nd-fg-p:#fff;--nd-ring:rgba(0,0,0,.6);
}
:root[data-theme="dark"]{
--bg:#0f1318;--panel:#171c23;--border:#2a323d;--text:#e7ebf0;--muted:#8f9bab;
--accent:#5b9dff;--head:#20262f;
--ok:#3ddc84;--warn:#ffb84d;--crit:#ff6b6b;
--on-accent:#0b1220;--on-ok:#0b1220;--on-warn:#0b1220;--on-crit:#0b1220;
--core-1:#b794ff;--core-2:#4fd1e0;--core-3:#d4a373;--worker-probe:#3ddc84;
--tint-1:rgba(183,148,255,.14);--tint-2:rgba(79,209,224,.14);--tint-3:rgba(212,163,115,.14);--tint-crit:rgba(255,107,107,.14);
--nd-1:#ff7a8c;--nd-2:#5fc2f2;--nd-3:#f4f6f8;--nd-p:#a78bfa;--nd-fg-1:#0b1220;--nd-fg-2:#0b1220;--nd-fg-3:#0b1220;--nd-fg-p:#0b1220;--nd-ring:rgba(255,255,255,.55);
}
*{box-sizing:border-box}
html{font-size:14.5px}
body{margin:0 auto;padding:0 1.5rem 1.5rem;max-width:1400px;background:var(--bg);color:var(--text);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
font-size:13px;line-height:1.45}
h1{font-size:var(--fs-h1);margin:0 0 .75rem;font-weight:650}
h2,h3{font-weight:600}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.nav-outer{display:flex;align-items:center;gap:.5rem;margin:0 0 1.1rem;padding-top:1.5rem;background:var(--bg);
position:sticky;top:0;z-index:20}
nav{display:flex;flex-wrap:wrap;align-items:stretch;gap:.15rem;background:var(--panel);
border:1px solid var(--border);border-radius:8px;padding:.35rem .5rem;
box-shadow:0 1px 2px rgba(0,0,0,.06);font-size:var(--fs-sm);flex:1;min-width:0}
/* scoped to .nav-outer so the Pending Changes button outside nav matches too. */
.nav-outer .nav-item{flex-shrink:0;display:flex;align-items:center;
padding:.4rem .7rem;border-radius:7px;color:var(--text);text-decoration:none;line-height:1.2;border-bottom:2px solid transparent}
.nav-outer .nav-item:hover{background:var(--head);text-decoration:none}
.nav-outer .nav-item[aria-current=page]{background:var(--head);border-bottom-color:var(--accent)}
.nav-outer .nav-name{font-weight:600;font-size:var(--fs-md);display:flex;align-items:center;gap:.4rem;white-space:nowrap}
nav .brand .nav-name{font-weight:700}
/* 1.5em: the mark's artwork has empty margin, so 1em reads smaller than the text. */
nav .brand svg.brand-mark{display:block;width:1.5em;height:1.5em}
/* logo colors follow the selected theme, not the OS dark-mode preference. */
nav .brand svg.brand-mark .nd{fill:var(--text)}
nav .brand svg.brand-mark .ring-dim{stroke:var(--border)}
nav .brand svg.brand-mark .auth{stroke:var(--accent)}
.nav-sep{width:1px;height:1.4rem;background:var(--border);margin:0 .3rem;align-self:center}
.nav-menu-toggle{display:none;background:transparent;color:var(--text);border:1px solid var(--border);font-weight:600}
.nav-outer .nav-pending-btn{flex-shrink:0;background:var(--accent);color:var(--on-accent);
box-shadow:0 1px 2px rgba(0,0,0,.06);position:relative}
/* the three blue buttons share one box; the marker is out of the flow so it cannot shift the label */
.nav-outer .nav-pending-btn,.nav-outer .nav-theme-select{box-sizing:border-box;height:2.4rem;padding:0 1rem;
border:1px solid var(--accent);border-radius:7px;font-size:var(--fs-md);font-weight:600;line-height:1.2;
display:inline-flex;align-items:center;justify-content:center;white-space:nowrap}
#pending-marker{position:absolute;right:.3rem;top:50%;transform:translateY(-50%);margin:0!important;font-size:.6rem}
.nav-outer .nav-pending-btn:hover{background:var(--accent);opacity:.9}
.nav-outer .nav-pending-btn[aria-current=page]{background:var(--accent);box-shadow:inset 0 -2px 0 var(--on-accent)}
.nav-theme-select{flex-shrink:0;align-self:center}
/* the label changes with the theme; a fixed width keeps the buttons beside it from moving */
#theme_switcher{width:5.6rem;text-align:center}
.nav-outer .nav-theme-select{background:var(--panel);color:var(--text);border-color:var(--border);cursor:pointer}
.nav-outer .nav-theme-select:hover{background:var(--head)}
.user-menu{position:relative;flex-shrink:0;align-self:center;border:0;background:transparent;box-shadow:none;padding:0;margin:0}
.user-menu>summary{list-style:none;width:9rem;justify-content:space-between;gap:.4rem}
.user-menu>summary::-webkit-details-marker{display:none}
#user-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.user-menu-list{position:absolute;right:0;top:calc(100% + 4px);min-width:100%;z-index:30;display:flex;flex-direction:column;background:var(--panel);border:1px solid var(--border);border-radius:8px;box-shadow:0 6px 18px rgba(0,0,0,.18);padding:.3rem}
.user-menu-list a,.user-menu-list button{display:block;width:100%;text-align:left;font:inherit;color:var(--text);background:transparent;border:0;border-radius:6px;padding:.4rem .6rem;cursor:pointer;text-decoration:none;white-space:nowrap}
.user-menu-list a:hover,.user-menu-list button:hover{background:var(--head);text-decoration:none}
.user-menu-list form{margin:0}
/* below this width the items fold into the Menu button; the brand stays visible */
@media (max-width:1180px){
nav .nav-item:not(.brand),nav .nav-sep{display:none}
.nav-menu-toggle{display:inline-flex}
nav.open .nav-item:not(.brand){display:flex}
}
@media (max-width:520px){
body{padding:.7rem}
.nav-outer{flex-wrap:wrap}
nav{flex-basis:100%}
.nav-outer .nav-item{min-height:44px}
button,input,select,textarea{min-height:44px}
button.btn-sm,.row-menu>summary{min-height:36px}
.table-wrap,table{max-width:100%}
}
/* cards: the Overview grid and every later page built from cards. */
.card-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.9rem;margin:0 0 1rem}
/* The Overview keeps its shape whatever the content: fixed card heights, each card scrolls inside itself. */
@media (min-width:701px){.card-grid{grid-template-rows:21rem 24rem}}
.card-grid>.card{overflow:auto;scrollbar-gutter:stable;min-height:0}
@media (max-width:700px){.card-grid>.card{height:17rem}.card-grid>.card:nth-child(n+4){height:24rem}}
.card-attn .card-list li{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kv-table.fixed-table td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.card-wide .scrollbox{height:12rem;max-height:none}
/* The scope list: fixed columns (a colgroup), one line per cell, a narrow window scrolls sideways. */
.scope-table{table-layout:fixed;width:100%;min-width:64rem}
.scope-table td,.scope-table th{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:.8rem 1rem;min-width:0}
.card h2{margin:0 0 .5rem;font-size:var(--fs-lg)}
.card p{margin:.3rem 0}
.card table{border:0;margin:0;border-radius:0}
.card-big{font-size:var(--fs-xl)}
.card-list{list-style:none;margin:0;padding:0}
.card-list li{padding:.35rem 0;border-bottom:1px solid var(--border)}
.card-list li:last-child{border-bottom:0}
.banner{background:var(--panel);border:1px solid var(--border);border-left-width:4px;border-radius:8px;padding:.55rem .9rem;margin:0 0 1rem;display:flex;align-items:baseline;gap:.9rem}
.banner .grow{flex:1}
.banner-detail,.banner-right{color:var(--muted);font-size:var(--fs-sm)}
.banner.ok strong{color:var(--ok)}
.banner.ok{border-left-color:var(--ok)}
.nodes-table td.nodecell{border-left:4px solid var(--ns)}
.nodes-table .nodename{color:var(--text)}
.checks li{display:flex;gap:.45rem;align-items:baseline}
.checks li::before{flex:none;width:1.1em;text-align:center}
.checks li.ok::before{content:"✔";color:var(--ok)}
.checks li.warn::before{content:"⚠";color:var(--warn)}
.checks li.crit::before{content:"✖";color:var(--crit)}
.checks li.dim::before{content:"·";color:var(--muted)}
.checks li{color:var(--text);font-weight:400}
.checks li b{font-weight:600;flex:none}
.checks li.warn,.checks li.crit{white-space:normal;overflow-wrap:anywhere}
.banner.warn{border-left-color:var(--warn)}
.banner.crit{border-left-color:var(--crit)}
table.small th,table.small td{padding:.3rem .5rem;font-size:var(--fs-md)}
.kv-table td:first-child{color:var(--muted);white-space:nowrap}
td.ver{white-space:nowrap;font-size:var(--fs-xs)}
td.st{white-space:nowrap}
.events li{padding:.3rem 0;overflow-wrap:anywhere}
.ev-time{white-space:nowrap;margin-right:.3rem}
.card-wide{margin:0 0 1rem}
.card-grid>.card-wide{grid-column:1/-1;margin:0}
.meter{display:block;height:.55rem;background:var(--border);border-radius:4px;overflow:hidden;margin:.35rem 0 .5rem}
.meter>i{display:block;height:100%;background:var(--ok)}
.meter.warn>i{background:var(--warn)}
.meter.crit>i{background:var(--crit)}
.meter.mini{display:inline-block;width:5rem;height:.5rem;margin:0 .4rem 0 0;vertical-align:middle}
.scrollbox{max-height:12rem;overflow:auto}
@media (max-width:1180px){.card-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:700px){.card-grid{grid-template-columns:1fr}.card-attn{order:-1}}
/* tabs: one strip above a set of panes; script-built (dnshivedInitTabs) or plain links (tabLinksHTML). */
.tabs{display:flex;gap:.2rem;border-bottom:1px solid var(--border);margin:0 0 1rem;overflow-x:auto;scrollbar-width:thin}
.tabs button,.tabs a.tab-link{font:inherit;flex:0 0 auto;white-space:nowrap;background:none;border:0;
border-bottom:3px solid transparent;border-radius:0;color:var(--muted);padding:.5rem .9rem;cursor:pointer;font-weight:550;text-decoration:none}
.tabs button:hover,.tabs a.tab-link:hover{color:var(--text);opacity:1;text-decoration:none}
.tabs button[aria-selected=true],.tabs a.tab-link[aria-current=page]{color:var(--text);border-bottom-color:var(--accent)}
.tab-host.tabs-ready .tab-pane{display:none}
/* Until its tabs are built a tab host would show every pane stacked; keep it out of sight
   (the animation reveals it after 2 s if the script never finishes). */
.js .tab-host:not(.tabs-ready):not(.tabs-skip){visibility:hidden;max-height:0;overflow:hidden;animation:dnshived-reveal 0s 2s forwards}
@keyframes dnshived-reveal{to{visibility:visible;max-height:none}}
/* A row menu stays hidden until the script has placed it, so it never shows at its
   unpositioned spot for a moment. */
.js details.row-menu:not([data-placed])>.row-menu-list{visibility:hidden}
.tab-host.tabs-ready .tab-pane.active{display:block}
.tab-pane>h2:first-child{margin-top:0}
/* line lists (dnshivedLineLists) */
.line-list{border:1px solid var(--border);border-radius:8px;background:var(--panel);margin:.4rem 0 .8rem}
.line-list-tools{display:flex;gap:.6rem;align-items:center;padding:.4rem .6rem;border-bottom:1px solid var(--border);background:var(--head);border-radius:8px 8px 0 0}
.line-list-tools input{min-width:12rem}
.line-list-row{display:flex;gap:.5rem;align-items:center;padding:.25rem .6rem;border-bottom:1px solid var(--border)}
.line-list-row:last-child{border-bottom:0}
.line-list-row code{flex:1;min-width:0;overflow-wrap:anywhere;font-size:var(--fs-md)}
.line-list-row input.edit{flex:1;min-width:0}
button.mini{font-size:.85em;padding:.05rem .5rem;background:transparent;color:var(--text);border:1px solid var(--border)}
button.mini:hover{background:var(--head);opacity:1}
.ll-menu button.danger{color:var(--crit)}
@media (max-width:520px){
table[data-stack]{border:0;background:transparent;border-radius:0}
table[data-stack],table[data-stack] tbody,table[data-stack] tr,table[data-stack] td{display:block;width:auto}
table[data-stack] tr.stack-head{display:none}
table[data-stack] tr{background:var(--panel);border:1px solid var(--border);border-radius:8px;margin:0 0 .6rem;padding:.4rem .7rem}
table[data-stack] td{border:0;padding:.15rem 0;display:flex;gap:.6rem;align-items:baseline;white-space:normal}
table[data-stack] td[data-label]::before{content:attr(data-label);color:var(--muted);min-width:5.5rem;flex:0 0 auto;font-size:.85em}
table[data-stack] td:first-child{font-weight:600}
}
/* view-tabs: pill tabs linking two related pages. */
.view-tabs{display:flex;gap:.3rem;margin:0 0 1rem}
.view-tabs a,.view-tabs .active{padding:.3rem .7rem;border-radius:6px;font-size:var(--fs-md);font-weight:600}
.view-tabs .active{background:var(--accent);color:var(--on-accent)}
.view-tabs a{background:var(--panel);border:1px solid var(--border);color:var(--text);text-decoration:none}
.view-tabs a:hover{background:var(--bg);text-decoration:none}
table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--border);
border-radius:8px;overflow:hidden;margin:0 0 1.1rem}
.table-wrap{overflow-x:auto;margin:0 0 1.1rem}
.table-wrap table{margin:0}
/* fixed-table: explicit <colgroup> widths, never reflowed by content. */
.fixed-table{table-layout:fixed}
.fixed-table td,.fixed-table th{overflow-wrap:break-word}
.fixed-table td{vertical-align:top;line-height:1.3}
th,td{padding:.4rem .6rem;text-align:left;border-bottom:1px solid var(--border);font-size:var(--fs-md)}
th{background:var(--head);font-weight:600}
tr:last-child td{border-bottom:none}
details{background:var(--panel);border:1px solid var(--border);border-radius:8px;
margin:0 0 .5rem;padding:.05rem .8rem}
details>summary{cursor:pointer;padding:.55rem 0;font-weight:500}
details details{margin:.4rem 0 .6rem;box-shadow:none}
p{margin:.5rem 0}
ul{margin:.3rem 0 .8rem 0}
input,select,textarea{font:inherit;padding:.35rem .5rem;border:1px solid var(--border);border-radius:5px;
background:var(--panel);color:var(--text)}
button,input[type=submit]{font:inherit;padding:.35rem .75rem;border:1px solid var(--accent);
border-radius:5px;background:var(--accent);color:var(--on-accent);cursor:pointer}
button:hover,input[type=submit]:hover{opacity:.9}
/* btn-sm: a small button inside a table cell; keeps the normal button text colour. */
button.btn-sm{font-size:.85em;padding:.05rem .45rem}
/* btn-quiet: a deliberately plain button for a serious but rare action. */
button.btn-quiet{background:transparent;color:var(--text);border:1px solid var(--warn);font-size:.85em;padding:.2rem .6rem}
button.btn-quiet:hover{background:var(--head);opacity:1}
/* row-menu: the per-row actions menu of the scope list (a details element). */
.row-menu{position:relative;display:inline-block;background:transparent;border:0;box-shadow:none;padding:0;margin:0}
.row-menu>summary{list-style:none;cursor:pointer;user-select:none;width:2rem;text-align:center;padding:.15rem 0;font-weight:400;
border:1px solid var(--border);border-radius:5px;background:var(--panel);color:var(--text);font-size:var(--fs-xl);line-height:1.2}
.row-menu>summary::-webkit-details-marker{display:none}
.row-menu[open]>summary{background:var(--head)}
.row-menu-list{position:fixed;z-index:60;min-width:13rem;background:var(--panel);border:1px solid var(--border);
border-radius:8px;box-shadow:0 6px 20px rgba(0,0,0,.2);padding:.3rem}
.row-menu-list form{margin:0}
.row-menu-list a,.row-menu-list button{display:block;width:100%;box-sizing:border-box;text-align:left;padding:.4rem .6rem;
border:0;border-radius:5px;background:transparent;color:var(--text);font:inherit;text-decoration:none;cursor:pointer}
.row-menu-list a:hover,.row-menu-list button:hover,.row-menu-list a:focus,.row-menu-list button:focus{background:var(--head);outline:none}
.row-menu-list .danger{color:var(--crit)}
.row-menu-list .menu-off{display:block}
.row-menu-list button:disabled{opacity:.5;cursor:not-allowed}
.row-menu-list button:disabled:hover{background:transparent}
.lint-slot{min-height:1.4em;margin:.2rem 0;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.pref-slot{display:inline-block;width:1.1em;margin-left:.25rem;text-align:center}
/* btn-success for commit-shaped actions, btn-danger for discard/delete. */
button.btn-success{background:var(--ok);border-color:var(--ok);color:var(--on-ok)}
button.btn-danger{background:var(--crit);border-color:var(--crit);color:var(--on-crit)}
button.btn-cancel,a.btn-cancel{display:inline-flex;align-items:center;justify-content:center;min-height:44px;font:inherit;padding:.35rem .75rem;background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:5px;text-decoration:none;cursor:pointer}
button.btn-cancel:hover,a.btn-cancel:hover{background:var(--head);opacity:1;text-decoration:none}
.form-actions{display:flex;align-items:center;justify-content:flex-end;gap:1.2rem;margin:.8rem 0 0}
/* btn-warn for disable (reversible, VIP released, VLAN stays). */
button.btn-warn{background:var(--warn);border-color:var(--warn);color:var(--on-warn)}
/* loading-dots: pure-CSS animated dots, static under prefers-reduced-motion. */
.loading-dots span{animation:loading-dots-pulse 1.4s ease-in-out infinite}
.loading-dots span:nth-child(2){animation-delay:.2s}
.loading-dots span:nth-child(3){animation-delay:.4s}
@keyframes loading-dots-pulse{0%,80%,100%{opacity:.25}40%{opacity:1}}
@media (prefers-reduced-motion:reduce){.loading-dots span{animation:none;opacity:1}}
/* find-as-you-type combobox (dnshivedInitCombos); the list overlays, never reflows. */
.combo{position:relative;display:inline-block;min-width:12rem}
.combo-input{width:100%}
.combo-list{position:absolute;z-index:30;top:100%;left:0;right:0;margin-top:2px;
max-height:14rem;overflow-y:auto;background:var(--panel);border:1px solid var(--border);
border-radius:6px;box-shadow:0 4px 10px rgba(0,0,0,.15)}
.combo-item{padding:.3rem .5rem;font-size:var(--fs-md);cursor:pointer}
.combo-item:hover,.combo-item-active{background:var(--accent);color:var(--on-accent)}
.combo-empty,.combo-more{padding:.3rem .5rem;font-size:var(--fs-sm);color:var(--muted)}
.combo-more{border-top:1px solid var(--border);cursor:default}
/* every dialog follows the theme; the id rules below refine single ones. */
dialog{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:10px;padding:1rem 1.2rem;box-shadow:0 8px 28px rgba(0,0,0,.3)}
dialog::backdrop{background:rgba(0,0,0,.45)}
/* log-modal: a small window over the page; dialog::backdrop and showModal() do the rest. */
dialog#log-modal{background:var(--panel);color:var(--text);border:1px solid var(--border);
border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,.25);padding:1rem 1.2rem;
width:min(900px,90vw);max-height:80vh}
dialog#log-modal::backdrop{background:rgba(0,0,0,.45)}
dialog#log-modal .table-wrap{max-height:60vh;overflow:auto}
/* paths-modal: the dialog is the one vertical scroll region; inner tables scroll sideways only. */
dialog#paths-modal{background:var(--panel);color:var(--text);border:1px solid var(--border);
border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,.25);padding:1rem 1.2rem;
width:min(900px,90vw);max-height:80vh;overflow-y:auto}
dialog#paths-modal::backdrop{background:rgba(0,0,0,.45)}
dialog#paths-modal .table-wrap{overflow-x:auto;overflow-y:visible;max-height:none}
/* .modal-head keeps the title and Close button visible while the content scrolls. */
dialog#paths-modal .modal-head{display:flex;align-items:center;justify-content:space-between;
gap:1rem;position:sticky;top:0;background:var(--panel);padding-bottom:.4rem;
margin-bottom:.4rem;border-bottom:1px solid var(--border)}
dialog#paths-modal .modal-head h2{margin:0}
dialog#paths-modal .modal-head form{margin:0}
/* trust-bar: a smooth green-to-red gradient (trustBarColor, status.go). */
.trust-bar{display:inline-block;width:80px;height:8px;background:var(--border);
border-radius:4px;overflow:hidden;vertical-align:middle;margin-right:.4rem}
.trust-bar-fill{height:100%}
/* pre-wrap so long note lines wrap instead of scrolling sideways. */
dialog#log-modal pre{font-size:var(--fs-sm);white-space:pre-wrap;word-break:break-word}
dialog#log-modal form{margin:.8rem 0 0;text-align:right}
.ok{color:var(--ok);font-weight:600}
.warn{color:var(--warn);font-weight:600}
.crit{color:var(--crit);font-weight:600}
.dim{color:var(--muted)}
.reach-line{font-size:12px;margin-top:4px}
/* .info-ico: a visible info glyph carrying a title= tooltip. */
.info-ico{display:inline-block;color:var(--muted);cursor:help;
font-size:1.28em;margin-left:.25em;text-decoration:none}
.info-ico:hover{color:var(--accent)}
.info-pop{position:absolute;z-index:60;max-width:min(34rem,90vw);padding:.5rem .7rem;background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:4px;box-shadow:0 4px 14px rgba(0,0,0,.25);font-size:13px;line-height:1.45;font-weight:400;white-space:normal}
/* .rogue-badge: solid crit badge for a rogue DHCP server finding. */
.rogue-badge{background:var(--crit);color:var(--on-crit);font-weight:700;
padding:.1rem .4rem;border-radius:3px;font-size:var(--fs-sm)}
/* .vip-badge: marks the node holding the mgmt VIP; a location, not a health state. */
.vip-badge{background:var(--accent);color:var(--on-accent);font-weight:700;
padding:.05rem .25rem;border-radius:3px;font-size:.7rem;line-height:1;display:inline-block}
.vip-slot{display:inline-flex;align-items:center;width:2rem;height:1em;line-height:1;vertical-align:middle}
.nodes-table td{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
/* probe cell: the text takes what is left and is cut with an ellipsis; detail and the button keep their place at the right edge */
.probe-cell{display:flex;align-items:center;gap:.4rem;min-width:0}
.pc-text{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-variant-numeric:tabular-nums}
.pc-act{flex:none;display:flex;align-items:center;gap:.4rem}
.pc-act form{margin:0}
.name-dot{display:inline-block;width:.6rem;height:.6rem;border-radius:50%;margin-right:.3rem;
vertical-align:middle;border:1px solid var(--border)}
.pool-bar{display:inline-block;width:70px;height:8px;background:var(--border);border-radius:4px;
overflow:hidden;vertical-align:middle;margin-right:.4rem}
.pool-fill{display:block;height:100%}
.pool-fill.ok{background:var(--ok)}
.pool-fill.warn{background:var(--warn)}
.pool-fill.crit{background:var(--crit)}
.probe-card{margin:.9rem 0}
.probe-card h3{margin:0 0 .5rem;font-size:1.05rem}
.fieldset{display:flex;gap:1rem;flex-wrap:wrap;align-items:flex-end}
.fieldset>.fl,.probe-card .fieldset>label{display:flex;flex-direction:column;gap:.15rem;color:var(--muted)}
.rseg{display:inline-flex;border:1px solid var(--border);border-radius:8px;overflow:hidden;background:var(--panel)}
.rseg label{display:inline-flex;margin:0;color:var(--text)}
.rseg input{position:absolute;opacity:0;pointer-events:none}
.rseg span{padding:.3rem .8rem;border-right:1px solid var(--border);cursor:pointer}
.rseg label:last-child span{border-right:0}
.rseg input:checked+span{background:var(--accent);color:var(--on-accent);font-weight:600}
.rseg input:focus-visible+span{outline:2px solid var(--accent);outline-offset:-2px}
.card-big .fig{font-size:1.6rem;line-height:1.1;margin-right:.1rem}
.card-attn .card-list li::before{content:"\2716  ";color:var(--crit)}
.card-attn .card-list li.dim::before{content:""}
.count-badge{display:inline-block;min-width:1.7rem;padding:.05rem .5rem;border:1px solid var(--border);border-radius:999px;background:var(--panel);font-size:.8em;text-align:center;vertical-align:middle}
.pend-card{margin:0 0 .9rem}
.pend-card .card-list li:last-child{border-bottom:0}
.pend-head{display:flex;align-items:center;gap:.6rem}
.pend-head .grow{flex:1}
.pend-body{margin-top:.4rem}
.pend-body ul{margin:.2rem 0 0;padding-left:1.1rem}
.actionbar button{margin-left:.4rem}
.dom-layout{display:grid;grid-template-columns:16rem minmax(0,1fr);gap:1rem;align-items:start}
.dom-rail{padding:.6rem}
.dom-rail input{width:100%;box-sizing:border-box}
.rail-list{list-style:none;margin:.5rem 0;padding:0;max-height:26rem;overflow:auto}
.rail-list li{display:flex;justify-content:space-between;gap:.4rem;padding:.25rem .4rem;border-radius:6px}
.rail-list li.on{background:var(--head);font-weight:600}
.rail-list a{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text);text-decoration:none}
.rail-add{display:flex;flex-direction:column;gap:.35rem}
.dom-head{display:flex;align-items:baseline;gap:.8rem}
.dom-head h2{margin:.2rem 0}
.quickadd{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin:.4rem 0 .8rem}
.dom-table td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.92em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dom-actions{margin-top:.8rem}
.dot{display:inline-block;width:.6rem;height:.6rem;border-radius:50%;margin-right:.35rem;background:currentColor;vertical-align:baseline}
.chip{display:inline-flex;align-items:center;gap:.25rem;padding:.05rem .55rem;border-radius:999px;border:1px solid var(--border);font-size:.86em;white-space:nowrap;background:var(--panel);font-weight:600}
.chip.ok{background:color-mix(in srgb,var(--ok) 13%,transparent);border-color:transparent;color:var(--ok)}
.chip.warn{background:color-mix(in srgb,var(--warn) 15%,transparent);border-color:transparent;color:var(--warn)}
.chip.crit{background:color-mix(in srgb,var(--crit) 13%,transparent);border-color:transparent;color:var(--crit)}
.chip.dim{color:var(--muted)}
.offpref{display:inline-block;margin-left:.3rem;padding:0 .4rem;border:1px solid var(--warn);border-radius:999px;color:var(--warn);font-size:.8em;white-space:nowrap}
.pc-act .probe-now-form button.btn-sm{background:var(--panel);color:var(--text);border:1px solid var(--border);font-weight:600}
.node-core-1{--nd:var(--nd-1);--nd-fg:var(--nd-fg-1);--ns:var(--nd-1)}
.node-core-2{--nd:var(--nd-2);--nd-fg:var(--nd-fg-2);--ns:var(--nd-2)}
.node-core-3{--nd:var(--nd-3);--nd-fg:var(--nd-fg-3);--ns:var(--nd-ring)}
.node-probe{--nd:var(--nd-p);--nd-fg:var(--nd-fg-p);--ns:var(--nd-p)}
.node-core-1::before,.node-core-2::before,.node-core-3::before,.node-probe::before{display:inline-flex;align-items:center;justify-content:center;width:1.5em;height:1.5em;border-radius:50%;background:var(--nd);color:var(--nd-fg);border:1.5px solid var(--nd-ring);font-size:.8em;font-weight:700;line-height:1;vertical-align:middle;margin-right:.45em;text-decoration:none}
.node-core-1::before{content:"1"}
.node-core-2::before{content:"2"}
.node-core-3::before{content:"3"}
.node-probe::before{content:"P"}
.mini-ep[class]::before,.rail-node[class]::before{display:none}
.dot[class]::before{display:none}
.dot.node-core-1,.dot.node-core-2,.dot.node-core-3,.dot.node-probe{background:var(--nd);border:1px solid var(--nd-ring)}
.nodes-table td.nodecell::before{content:"";width:.8em;height:.8em;margin-right:.4em}

.ndot{display:inline-flex;align-items:center;justify-content:center;width:1.5em;height:1.5em;border-radius:50%;background:var(--nd);color:var(--nd-fg);border:1.5px solid var(--nd-ring);font-size:.8em;font-weight:700;line-height:1;vertical-align:middle;margin-right:.45em;flex:none}
.ndot.d1{--nd:var(--nd-1);--nd-fg:var(--nd-fg-1)}
.ndot.d2{--nd:var(--nd-2);--nd-fg:var(--nd-fg-2)}
.ndot.d3{--nd:var(--nd-3);--nd-fg:var(--nd-fg-3)}
.ndot.dp{--nd:var(--nd-p);--nd-fg:var(--nd-fg-p)}
` + footerStyle + pagerStyle + listBarStyle + columnsStyle + `</style>`

func tabLinksHTML(items [][2]string, active string) string {
	var b strings.Builder
	b.WriteString(`<div class="tabs" role="tablist">`)
	for _, it := range items {
		cur := ""
		if it[0] == active {
			cur = ` aria-current="page"`
		}
		b.WriteString(`<a class="tab-link" href="` + it[0] + `"` + cur + `>` + it[1] + `</a>`)
	}
	b.WriteString(`</div>`)
	return b.String()
}

// dnsTabs is the strip of the DNS group's route pages; the older pane tabs of
// /config/dns link back to it.
func dnsTabs(active string) string {
	return tabLinksHTML([][2]string{
		{"/config/domains", "Domains"},
		{"/config/domains/import", "Import"},
		{"/config/dns#tab-dns", "DNS records &amp; checks"},
		{"/config/dns#tab-templates", "Templates"},
		{"/dns/store", "DNS store"},
	}, active)
}

// logsTabs is the strip the Daemons page shows so it reads as a tab of Logs.
func logsTabs(active string) string {
	return tabLinksHTML([][2]string{
		{"/logs", "General"},
		{"/logs#tab-audit", "Audit"},
		{"/daemons", "Daemons"},
		{"/stats", "Statistics"},
		{"/logs#daemons", "Daemon logs"},
	}, active)
}

// securityTabs is the strip shared by the three pages of the Security group. The
// menu item leads to /security, so that page is the first tab.
func securityTabs(active string) string {
	return tabLinksHTML([][2]string{
		{"/users", "Users"},
		{"/security", "API tokens"},
		{"/config/mail", "Mail &amp; reset"},
		{"/users/policy", "Password policy"},
	}, active)
}

// renderTemplate executes tmpl and logs (rather than panics or 500s on) a
// render failure.
func renderTemplate(w http.ResponseWriter, tmpl *template.Template, data interface{}, name string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := localized(tmpl, w).Execute(w, data); err != nil {
		log.Printf("[ERROR] render %s page: %v", name, err)
	}
}

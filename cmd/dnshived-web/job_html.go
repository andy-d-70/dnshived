// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

// jobScriptHTML is part of every page: the popup for staging and commit, the progress in the Pending button and the
// preview before a commit. It is parsed as a template, so it must not hold a double opening brace.
const jobScriptHTML = `<style>
.nav-outer .nav-pending-btn{position:relative;width:14.5rem;overflow:hidden;font-variant-numeric:tabular-nums}
.nav-pending-btn .job-bar{position:absolute;left:0;bottom:0;height:4px;background:var(--on-accent);width:0}
.nav-outer .nav-pending-btn.job-bad{background:var(--crit);border-color:var(--crit);color:var(--on-crit)}
.job-spin{display:inline-block;width:.85em;height:.85em;margin-right:.45rem;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:jobsp .8s linear infinite;vertical-align:-1px}
@keyframes jobsp{to{transform:rotate(360deg)}}
dialog.job{width:min(760px,94vw);height:min(720px,92vh);border:0;border-radius:10px;padding:20px 24px;background:var(--panel);color:var(--text);box-shadow:0 20px 60px rgba(0,0,0,.35)}
dialog.job[open]{display:flex;flex-direction:column;gap:.7rem}
dialog.job::backdrop{background:rgba(23,32,51,.55)}
dialog.job h2{margin:0;font-size:18px}
dialog.job pre{flex:1;min-height:0;margin:0;overflow:auto;background:#10151f;color:#d7deea;font:12px/1.55 ui-monospace,Consolas,monospace;white-space:pre-wrap;padding:.7rem .9rem;border-radius:7px}
dialog.job pre .bad{color:#ff8b8b}
.job-meter{height:8px;border-radius:4px;background:var(--head);overflow:hidden;flex:none}
.job-meter i{display:block;height:100%;background:var(--accent);width:0}
.job-row{display:flex;gap:1.5rem;font-variant-numeric:tabular-nums}
.job-status{margin:0;font-weight:600;min-height:1.45em}
.job-foot{display:flex;gap:10px;justify-content:flex-end;margin-top:auto}
dialog.job.preview{height:fit-content;max-height:92vh}
</style>
<script>(function(){
var dlg=null,timer=null,lastLog='';
function el(tag,attrs){var e=document.createElement(tag);for(var k in attrs||{})e.setAttribute(k,attrs[k]);
for(var i=2;i<arguments.length;i++){var c=arguments[i];if(c!=null)e.append(c);}return e;}
function store(v){try{if(v)sessionStorage.setItem('dnshived-job',v);else sessionStorage.removeItem('dnshived-job');}catch(e){}}
function stored(){try{return sessionStorage.getItem('dnshived-job');}catch(e){return null;}}
function build(){
  if(dlg)return dlg;
  var title=el('h2'),meter=el('div',{'class':'job-meter'},el('i')),cores=el('div',{'class':'job-row'}),
    held=el('details',{},el('summary'),el('ul')),log=el('pre',{tabindex:'0'}),status=el('p',{'class':'job-status',role:'status'}),
    copy=el('button',{type:'button'},'Copy log'),close=el('button',{type:'button',autofocus:''},'Close');
  dlg=el('dialog',{'class':'job','aria-label':'Progress'},title,meter,cores,held,log,status,el('div',{'class':'job-foot'},copy,close));
  dlg.parts={title:title,meter:meter,cores:cores,held:held,log:log,status:status,close:close};
  copy.onclick=function(){if(navigator.clipboard)navigator.clipboard.writeText(log.textContent);};
  close.onclick=function(){dlg.close();};
  dlg.addEventListener('close',function(){store('');clearTimeout(timer);timer=null;});
  document.body.appendChild(dlg);
  return dlg;
}
function stamp(t){var d=new Date(t);function p(n){return (n<10?'0':'')+n;}
return p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds())+'.'+Math.floor(d.getMilliseconds()/100);}
function fill(v){
  var p=build().parts;
  p.title.textContent=v.title||'Working';
  p.meter.style.display=v.total?'':'none';
  p.meter.firstChild.style.width=(v.total?100*v.done/v.total:0)+'%';
  p.cores.replaceChildren.apply(p.cores,(v.cores||[]).map(function(c){return el('span',{},c.name+': '+c.state);}));
  var h=v.held||[];
  p.held.style.display=h.length?'':'none';
  p.held.firstChild.textContent=h.length+' warning(s) held back while changes are applied';
  p.held.lastChild.replaceChildren.apply(p.held.lastChild,h.map(function(w){return el('li',{},w);}));
  var key=JSON.stringify(v.lines||[]);
  if(key!==lastLog){
    lastLog=key;
    var end=p.log.scrollHeight-p.log.scrollTop-p.log.clientHeight<20;
    p.log.replaceChildren.apply(p.log,(v.lines||[]).map(function(l){
      return el('div',{'class':l.bad?'bad':''},stamp(l.t)+'  '+(l.who+'        ').slice(0,8)+l.text);}));
    if(end)p.log.scrollTop=p.log.scrollHeight;
  }
  p.status.textContent=v.status||'';
  p.close.textContent=v.busy?'Close (keeps running)':'Close';
}
function poll(open,finished){
  clearTimeout(timer);
  fetch('/api/job').then(function(r){return r.json();}).then(function(v){
    var shown=dlg&&dlg.open;
    if(v.active&&(shown||(open&&(v.busy||finished)))){
      fill(v);
      if(!shown){dlg.showModal();store('open');}
    }
    if((dlg&&dlg.open&&v.busy)||(open&&!shown&&stored()==='wait'))timer=setTimeout(function(){poll(open,finished);},700);
  }).catch(function(){timer=setTimeout(function(){poll(open,finished);},2000);});
}
window.dnshivedJobChip=function(v){
  var b=document.querySelector('.nav-pending-btn');
  if(!b)return;
  var name=b.querySelector('.nav-name');
  if(!b.jobParts){
    b.jobParts={idle:Array.prototype.slice.call(name.childNodes),bar:b.appendChild(el('span',{'class':'job-bar'}))};
    b.addEventListener('click',function(e){if(b.jobOn){e.preventDefault();build();fill(b.jobOn);if(!dlg.open)dlg.showModal();store('open');poll(false);}});
  }
  var on=v&&v.label;
  b.jobOn=on?v:null;
  b.classList.toggle('job-bad',!!(on&&v.bad));
  b.jobParts.bar.style.width=on&&v.busy&&v.total?100*v.done/v.total+'%':'0';
  if(on)name.replaceChildren.apply(name,v.busy?[el('span',{'class':'job-spin'}),v.label]:[v.label]);
  else name.replaceChildren.apply(name,b.jobParts.idle);
};
function preview(form,button){
  var rows=form.getAttribute('data-preview').split('\n').filter(Boolean).map(function(line){return el('li',{},line);});
  var go=el('button',{type:'button','class':'btn-success'},button),back=el('button',{type:'button',autofocus:''},'Back');
  var d=el('dialog',{'class':'job preview','aria-label':'Commit pending changes'},el('h2',{},'Commit pending changes'),
    el('ul',{},...rows),el('div',{'class':'job-foot'},back,go));
  back.onclick=function(){d.close();};
  go.onclick=function(){d.close();form.dataset.confirmed='1';form.requestSubmit();};
  d.addEventListener('close',function(){d.remove();});
  document.body.appendChild(d);
  d.showModal();
}
document.addEventListener('submit',function(e){
  var f=e.target;
  if(e.defaultPrevented||(f.method||'').toLowerCase()!=='post')return;
  if(f.hasAttribute('data-preview')&&!f.dataset.confirmed){
    e.preventDefault();
    preview(f,e.submitter?e.submitter.textContent:'Commit');
    return;
  }
  store('wait');
  lastLog='';
  timer=setTimeout(function(){poll(true);},700);
});
document.addEventListener('DOMContentLoaded',function(){
  var was=stored();
  if(was){store('');poll(true,was==='open');}
});
})();</script>`

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

// Multi-selection for the list pages. A list is named by a key. Its markup:
//
//	input.rowsel[data-sel=key][value=id]   one row
//	input.pagesel[data-sel=key]            the rows shown
//	a.allsel[data-sel=key]                 every match; the ids are in script#all-key (JSON)
//	form.selform[data-sel=key]             the action bar, shown while something is selected; on submit
//	                                       it gets one input name="name" per selected id
//	[data-sel-idle=key]                    what the bar replaces
//
// A button may carry data-confirm (a question, %d is the count) or data-dialog (the id of a dialog with
// .sel-names, input.sel-typed and button.sel-go). The selection lives in sessionStorage, so it survives
// paging, filtering and a refreshed list.
const selectionHTML = `<style>
.sel-col{width:2.4rem}
form.selform .row-menu>summary.lbtn{width:auto;font-size:inherit;font-weight:inherit;line-height:inherit;padding:.3rem .65rem}
td.sel-cell,th.sel-cell{text-align:center;padding:0 !important}
input.rowsel,input.pagesel{width:1rem;height:1rem;margin:0;vertical-align:middle}
tr.picked td{background:color-mix(in srgb,var(--accent) 13%,transparent)}
form.selform{display:flex;align-items:center;gap:.4rem;white-space:nowrap;margin:0}
form.selform[hidden],[data-sel-idle][hidden]{display:none !important}
.sel-count{background:var(--accent);color:var(--on-accent);font-weight:700;border-radius:6px;padding:.3rem .65rem;font-variant-numeric:tabular-nums;min-width:12.5rem;text-align:center}
dialog.sel-dialog{border:1px solid var(--border);border-radius:10px;background:var(--panel);color:var(--text);padding:1rem 1.2rem;width:30rem;max-width:92vw}
dialog.sel-dialog::backdrop{background:rgba(0,0,0,.35)}
.sel-names{max-height:9rem;overflow:auto;margin:.4rem 0;padding-left:1.2rem}
.sel-go:disabled{opacity:.4;cursor:default}
.sel-actions{display:flex;justify-content:flex-end;gap:.5rem;margin-top:.8rem}
</style>
<script>
(function(){
if(window.dhSelection)return;window.dhSelection=1;
var mem={};
function load(k){if(!mem[k]){try{mem[k]=JSON.parse(sessionStorage.getItem('sel:'+k)||'[]')}catch(e){mem[k]=[]}}return mem[k]}
function save(k,v){mem[k]=v;try{sessionStorage.setItem('sel:'+k,JSON.stringify(v))}catch(e){}}
function all(sel){return Array.prototype.slice.call(document.querySelectorAll(sel))}
function keys(){var o={};all('form.selform').forEach(function(f){o[f.dataset.sel]=1});return Object.keys(o)}
function matching(k){var e=document.getElementById('all-'+k);if(!e)return[];try{return JSON.parse(e.textContent)||[]}catch(x){return[]}}
function onPage(b){var tr=b.closest('tr');return!tr||!tr.hidden}
function paint(k){
 var s=load(k),has={};s.forEach(function(i){has[i]=1});
 var rows=all('input.rowsel[data-sel="'+k+'"]'),shown=0;
 rows.forEach(function(b){b.checked=!!has[b.value];var tr=b.closest('tr');if(tr)tr.classList.toggle('picked',b.checked)});
 rows=rows.filter(onPage);shown=rows.filter(function(b){return b.checked}).length;
 all('input.pagesel[data-sel="'+k+'"]').forEach(function(b){b.checked=rows.length>0&&shown===rows.length;b.indeterminate=shown>0&&shown<rows.length});
 var hidden=s.length-shown;
 all('form.selform[data-sel="'+k+'"]').forEach(function(f){
  f.hidden=!s.length;
  if(f.id)all('[form="'+f.id+'"]').forEach(function(b){b.disabled=!s.length});
  var c=f.querySelector('.sel-count');if(c)c.textContent=s.length+' selected'+(hidden?' ('+hidden+' not shown)':'');
 });
 all('[data-sel-idle="'+k+'"]').forEach(function(e){e.hidden=s.length>0});
}
function paintAll(){keys().forEach(paint)}
document.addEventListener('change',function(e){
 var t=e.target;
 if(t.classList.contains('rowsel')){
  var k=t.dataset.sel,s=load(k).filter(function(i){return i!==t.value});if(t.checked)s.push(t.value);save(k,s);paint(k);
 }else if(t.classList.contains('pagesel')){
  var key=t.dataset.sel,page=all('input.rowsel[data-sel="'+key+'"]').filter(onPage).map(function(b){return b.value}),on={};
  page.forEach(function(i){on[i]=1});
  var kept=load(key).filter(function(i){return !on[i]});save(key,t.checked?kept.concat(page):kept);paint(key);
 }
});
document.addEventListener('click',function(e){
 var a=e.target.closest('a.allsel');
 if(a){e.preventDefault();save(a.dataset.sel,matching(a.dataset.sel).slice());paint(a.dataset.sel);return}
 var c=e.target.closest('.sel-clear');
 if(c){e.preventDefault();var k=(c.closest('form.selform')||c.form).dataset.sel;save(k,[]);paint(k)}
});
function fill(f){
 all('input[data-sel-name]').forEach(function(i){if(i.form===f)i.remove()});
 load(f.dataset.sel).forEach(function(id){var i=document.createElement('input');i.type='hidden';i.name='name';i.value=id;i.setAttribute('data-sel-name','');f.appendChild(i)});
}
function send(f,button){
 fill(f);
 var h=document.createElement('input');h.type='hidden';h.name=button.name;h.value=button.value;f.appendChild(h);
 if(!button.hasAttribute('data-keep'))save(f.dataset.sel,[]);
 var own=f.getAttribute('action'),to=button.getAttribute('formaction');if(to)f.setAttribute('action',to);
 HTMLFormElement.prototype.submit.call(f);
 if(to)f.setAttribute('action',own);
 h.remove();paint(f.dataset.sel);
}
document.addEventListener('submit',function(e){
 var f=e.target;if(!f.classList||!f.classList.contains('selform'))return;
 e.preventDefault();
 var b=e.submitter;if(!b)return;
 var s=load(f.dataset.sel),n=s.length;if(!n)return;
 var d=b.dataset.dialog&&document.getElementById(b.dataset.dialog);
 if(d){
  var list=d.querySelector('.sel-names');if(list){list.textContent='';s.slice(0,200).forEach(function(id){var li=document.createElement('li');li.textContent=id;list.appendChild(li)});
   if(n>200){var more=document.createElement('li');more.textContent='and '+(n-200)+' more';list.appendChild(more)}}
  all('#'+d.id+' .sel-n').forEach(function(x){x.textContent=n});
  var typed=d.querySelector('input.sel-typed'),go=d.querySelector('.sel-go');
  var check=function(){go.disabled=!!typed&&typed.value.trim()!==String(n)};
  if(typed){typed.value='';typed.oninput=check;typed.onkeydown=function(k){if(k.key==='Enter'){k.preventDefault();if(!go.disabled)go.click()}}}
  check();
  go.onclick=function(){d.close();send(f,b)};
  d.querySelector('.sel-cancel').onclick=function(){d.close()};
  d.showModal();return;
 }
 var q=b.dataset.confirm,above=parseInt(b.dataset.askAbove||'0',10);
 if(q&&n>above&&!window.confirm(q.split('%d').join(n)))return;
 send(f,b);
});
document.addEventListener('dnshived-pager',paintAll);
var queued=false;
new MutationObserver(function(m){
 if(queued||!m.some(function(x){return Array.prototype.some.call(x.addedNodes,function(n){return n.nodeType===1&&(n.matches('.table-wrap,table,tr')||n.querySelector('input.rowsel'))})}))return;
 queued=true;requestAnimationFrame(function(){queued=false;paintAll()});
}).observe(document.documentElement,{childList:true,subtree:true});
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',paintAll);else paintAll();
})();
</script>`

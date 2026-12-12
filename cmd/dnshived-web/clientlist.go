// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

// clientListHTML filters, sorts and (through the shared pager) pages a list whose rows are all on the page.
// For a list named KEY:
//
//	tbody[data-list=KEY][data-pager]    rows carry data-<column> values; data-sort / data-desc set the order
//	th[data-col]                        in the same table: sort by that column
//	input[data-list-q=KEY]              the filter, matched against the row's text
//	button[data-list=KEY][data-show]    "all", or a flag F: only rows with data-flag-F
//	script#all-KEY                      kept as the ids of the matching rows, for "select all"
const clientListHTML = `<style>.client-list th[data-col]{cursor:pointer;user-select:none}.client-list{table-layout:fixed;width:100%;min-width:56rem}.client-list td{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}</style>
<script>
(function(){
if(window.dhLists)return;window.dhLists=1;
function init(body){
 var key=body.dataset.list,table=body.closest('table'),q=document.querySelector('input[data-list-q="'+key+'"]');
 var rows=Array.prototype.slice.call(body.children),col=body.dataset.sort||'',desc=!!body.dataset.desc,show='all';
 var buttons=Array.prototype.slice.call(document.querySelectorAll('button[data-list="'+key+'"][data-show]'));
 function id(r){var b=r.querySelector('input.rowsel');return b?b.value:''}
 function apply(){
  var needle=q?q.value.trim().toLowerCase():'';
  var list=rows.filter(function(r){return(show==='all'||r.hasAttribute('data-flag-'+show))&&(!needle||r.textContent.toLowerCase().indexOf(needle)>=0)});
  if(col)list.sort(function(a,b){var c=(a.getAttribute('data-'+col)||'').localeCompare(b.getAttribute('data-'+col)||'',undefined,{numeric:true});return(desc?-c:c)||id(a).localeCompare(id(b),undefined,{numeric:true})});
  body.replaceChildren.apply(body,list);
  var all=document.getElementById('all-'+key);if(all)all.textContent=JSON.stringify(list.map(id));
  if(body._pgRender)body._pgRender();else document.dispatchEvent(new Event('dnshived-pager'));
 }
 function pick(name){show=name;buttons.forEach(function(x){x.classList.toggle('sel',x.dataset.show===name)})}
 if(q)q.addEventListener('input',apply);
 buttons.forEach(function(b){b.addEventListener('click',function(){pick(b.dataset.show);apply()})});
 table.querySelectorAll('th[data-col]').forEach(function(h){h.addEventListener('click',function(){var c=h.dataset.col;desc=col===c?!desc:false;col=c;apply()})});
 var want=body.dataset.showParam;
 if(want&&location.search.indexOf(want)>=0&&buttons.length>1)pick(buttons[1].dataset.show);
 apply();
}
function start(){document.querySelectorAll('tbody[data-list]').forEach(init)}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start);else start();
})();
</script>`

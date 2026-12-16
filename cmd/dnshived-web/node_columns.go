// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

// The widths live in CSS variables on the root element: the Overview replaces the card every few seconds, and the
// card's own markup must stay equal to what the server sends.
const nodeColumnsScriptHTML = `<style>
.nodes-table th{position:relative;overflow:visible}
.col-grip{position:absolute;top:0;bottom:0;right:-5px;width:10px;cursor:col-resize;z-index:2;touch-action:none}
.col-grip::after{content:"";position:absolute;top:22%;bottom:22%;left:4px;width:2px;border-radius:1px;background:var(--border);transition:background .12s}
.col-grip:hover::after{background:var(--accent)}
body.col-drag{cursor:col-resize;user-select:none}
</style>
<script>
(function(){
  var KEY='dnshived-overview-node-cols',DEF=[41,25,17,17],MIN=10,root=document.documentElement,cur=DEF.slice();
  function valid(w){return Array.isArray(w)&&w.length===4&&w.every(function(x){return typeof x==='number'&&x>=MIN-.5&&x<=100})}
  function apply(){cur.forEach(function(v,i){root.style.setProperty('--nc'+i,v+'%')})}
  function reset(){cur=DEF.slice();cur.forEach(function(v,i){root.style.removeProperty('--nc'+i)});try{localStorage.removeItem(KEY)}catch(e){}}
  try{var w=JSON.parse(localStorage.getItem(KEY));if(valid(w)){cur=w;apply()}}catch(e){}
  function grip(e){return e.target.closest&&e.target.closest('.nodes-table .col-grip')}
  document.addEventListener('dblclick',function(e){if(grip(e))reset()});
  document.addEventListener('pointerdown',function(e){
    var g=grip(e);if(!g||e.button!==0)return;
    e.preventDefault();
    var i=+g.getAttribute('data-col'),x0=e.clientX,a=cur[i],b=cur[i+1],W=g.closest('table').getBoundingClientRect().width,moved=false;
    if(!W)return;
    document.body.classList.add('col-drag');
    function move(ev){var d=(ev.clientX-x0)/W*100;d=Math.max(MIN-a,Math.min(b-MIN,d));cur[i]=a+d;cur[i+1]=b-d;moved=true;apply()}
    function up(){
      removeEventListener('pointermove',move);removeEventListener('pointerup',up);removeEventListener('pointercancel',up);
      document.body.classList.remove('col-drag');
      if(moved)try{localStorage.setItem(KEY,JSON.stringify(cur))}catch(x){}
    }
    addEventListener('pointermove',move);addEventListener('pointerup',up);addEventListener('pointercancel',up);
  });
})();
</script>`

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"time"
)

// idleTimeout is what the pages are built with; main sets it to the store's.
var idleTimeout = func() time.Duration { return sessionIdle }

// idleScriptHTML logs the browser out after idleTimeout without input, over all its tabs. Input also renews the
// session on the server, which background requests do not.
const idleScriptHTML = `<script>
(function(){
  var IDLE={{idle}}*1000,KEY='dnshived-active',touched=Date.now(),timer;
  function read(){try{return +localStorage.getItem(KEY)||0}catch(e){return 0}}
  function write(t){try{localStorage.setItem(KEY,t)}catch(e){}}
  var last=read()||Date.now();
  write(last);
  function check(){
    if(Date.now()-Math.max(last,read())<IDLE) return true;
    clearInterval(timer);
    var f=document.createElement('form');f.method='post';f.action='/logout';
    [['reason','idle'],['next',location.pathname+location.search]].forEach(function(p){
      var i=document.createElement('input');i.type='hidden';i.name=p[0];i.value=p[1];f.appendChild(i);
    });
    document.body.appendChild(f);f.submit();
    return false;
  }
  function active(){
    var now=Date.now();
    if(now-last<5000||!check()) return;
    last=now;write(now);
    if(now-touched<60000) return;
    touched=now;
    fetch('/session/touch',{method:'POST'}).then(function(r){if(r.status===401)location.href='/login?msg=expired&next='+encodeURIComponent(location.pathname+location.search)}).catch(function(){});
  }
  ['pointerdown','pointermove','keydown','wheel','touchstart'].forEach(function(n){
    document.addEventListener(n,active,{capture:true,passive:true});
  });
  document.addEventListener('visibilitychange',function(){if(!document.hidden)check()});
  timer=setInterval(check,15000);
  check();
})();
</script>`

// backgroundFetch says whether a browser made this request on its own, such as a poll or a stylesheet.
func backgroundFetch(r *http.Request) bool {
	mode := r.Header.Get("Sec-Fetch-Mode")
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && mode != "" && mode != "navigate"
}

func handleSessionTouch(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

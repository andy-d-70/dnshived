// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestStatusTmpl_EveryOverviewCardIsAWidget(t *testing.T) {
	for _, id := range []string{"nodes", "scopes", "probes", "attn", "paths", "health", "events"} {
		if !strings.Contains(overviewRasterScriptHTML, "'"+id+"'") {
			t.Errorf("raster script does not know widget %q", id)
		}
	}
	if strings.Contains(overviewRasterScriptHTML, "innerHTML") {
		t.Error("the raster builds its elements with the DOM API only")
	}
}

func TestOverviewRasterScript_ValidateAndResolve(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	s := overviewRasterScriptHTML
	body := s[strings.Index(s, "<script>")+8 : strings.LastIndex(s, "</script>")]
	js := `
var document={querySelector:function(){return null}};var window={};var localStorage={};
` + body + `
var o=window.dnshivedOverview, d=o.def();
var res={};
res.defNoOverlap=(function(){var l=o.resolve(d.l,[],null);return JSON.stringify(l)===JSON.stringify(d.l);})();
var bad=o.validate({l:{nodes:{x:11,y:0,w:4,h:14},scopes:{x:'a',y:0,w:4,h:14},probes:{x:0,y:0,w:4,h:2}},off:['scopes','zzz','scopes']});
res.badKeepsDefault=JSON.stringify(bad.l.nodes)===JSON.stringify(d.l.nodes)&&JSON.stringify(bad.l.scopes)===JSON.stringify(d.l.scopes)&&JSON.stringify(bad.l.probes)===JSON.stringify(d.l.probes);
res.off=bad.off;
var l=JSON.parse(JSON.stringify(d.l)); l.paths={x:0,y:0,w:4,h:14};
var r=o.resolve(l,[],'paths');
res.movedWins=r.paths.y===0&&r.nodes.y>=14;
var any=false,ids=o.IDS;
for(var i=0;i<ids.length;i++)for(var j=i+1;j<ids.length;j++){var a=r[ids[i]],b=r[ids[j]];if(a.x<b.x+b.w&&b.x<a.x+a.w&&a.y<b.y+b.h&&b.y<a.y+a.h)any=true;}
res.noOverlap=!any;
var hidden=o.resolve(l,['nodes'],'paths');
res.hiddenFreesSpace=hidden.attn.y<=r.attn.y;
var shown=o.resolve(d.l,['events'],null);
var back=o.place(d.l,['events'],'events');
res.backAtDefault=JSON.stringify(back)===JSON.stringify(d.l.events);
var moved=JSON.parse(JSON.stringify(d.l)); moved.nodes={x:0,y:30,w:12,h:14};
var below=o.place(moved,['events'],'events');
res.backBelowWhenTaken=below.y===44&&below.x===0;
var stuck=o.validate({l:{health:{x:0,y:200,w:4,h:16}},off:[]});
res.strandedGoesHome=JSON.stringify(stuck.l.health)===JSON.stringify(d.l.health);
console.log(JSON.stringify(res));
`
	f := t.TempDir() + "/o.js"
	if err := os.WriteFile(f, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got := string(out)
	for _, want := range []string{`"defNoOverlap":true`, `"badKeepsDefault":true`, `"off":["scopes"]`, `"movedWins":true`, `"noOverlap":true`, `"hiddenFreesSpace":true`, `"backAtDefault":true`, `"backBelowWhenTaken":true`, `"strandedGoesHome":true`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
}

func TestOverviewArrangeStyleComesBeforeTheHeading(t *testing.T) {
	src := statusTmpl.Tree.Root.String()
	style, heading := strings.Index(src, ".ov-h1 .ov-arrange{"), strings.Index(src, `<h1 class="ov-h1">`)
	if style < 0 || heading < 0 || style > heading {
		t.Errorf("the Arrange button's style (at %d) must come before the heading (at %d), or the button shows unstyled while the page loads", style, heading)
	}
}

func TestOverviewHiddenCardStaysHidden(t *testing.T) {
	// The events card has its own display rule by id, which the hide rule must still beat.
	if !strings.Contains(overviewRasterStyle, ".card-grid.ov-on>.card[hidden]{display:none!important}") {
		t.Error("a hidden card must stay hidden whatever else styles it")
	}
}

func TestOverviewLooksArrangedBeforeTheScriptRuns(t *testing.T) {
	// The static cards must have the arrangement's default geometry, or every card shrinks when the script runs.
	want := "@media (min-width:1181px){.card-grid:not(.ov-on){padding:.45rem .45rem 0;grid-template-rows:20.1rem 23.1rem 20.55rem}}"
	if !strings.Contains(overviewRasterStyle, want) {
		t.Errorf("raster style lacks the static default geometry %q", want)
	}
	src := statusTmpl.Tree.Root.String()
	script, dialog := strings.Index(src, "window.dnshivedOverview="), strings.Index(src, `<dialog id="paths-modal">`)
	if script < 0 || dialog < 0 || script > dialog {
		t.Errorf("the arrangement script (at %d) must come right after the cards, before the large dialog (at %d)", script, dialog)
	}
}

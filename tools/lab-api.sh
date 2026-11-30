#!/bin/sh
# Calls one core API endpoint on a core, without the admin token ever leaving the node; a JSON body is read from stdin.
#   tools/lab-api.sh admin@<core-address> GET /api/v1/dhcp/cutover/office
#   echo '{"author":"x","mine":true}' | tools/lab-api.sh admin@<core-address> POST /api/v1/pending/commit
set -eu
[ $# -eq 3 ] || { echo "usage: $0 user@core METHOD PATH  (body on stdin for POST)" >&2; exit 2; }
case "$2" in GET|DELETE) body="" ;; POST) body=$(cat) ;; *) echo "method must be GET, POST or DELETE" >&2; exit 2 ;; esac
case "$3" in /api/v1/*) ;; *) echo "path must start with /api/v1/" >&2; exit 2 ;; esac
printf '%s' "$body" | ssh -o BatchMode=yes "$1" "sudo python3 -c '
import json, os, ssl, sys, urllib.request, urllib.error
p = \"/etc/dnshived/cluster.json.d/base.json\"
if not os.path.exists(p):
    p = \"/etc/dnshived/cluster.json\"
tok = [t[\"token\"] for t in json.load(open(p)).get(\"api_tokens\", []) if t.get(\"role\") == \"admin\"][0]
body = sys.stdin.buffer.read() or None
req = urllib.request.Request(\"https://127.0.0.1:9443\" + sys.argv[2], data=body, method=sys.argv[1],
    headers={\"Authorization\": \"Bearer \" + tok, \"Content-Type\": \"application/json\"})
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    r = urllib.request.urlopen(req, context=ctx, timeout=30); code, out = r.status, r.read()
except urllib.error.HTTPError as e:
    code, out = e.code, e.read()
print(code); sys.stdout.write(out.decode(errors=\"replace\")); print()
' '$2' '$3'"

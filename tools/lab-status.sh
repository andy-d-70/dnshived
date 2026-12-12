#!/bin/sh
# Prints dnshived-status of the cluster as seen from one core, without the admin token ever leaving the node:
# it is read there into a private temporary file and removed afterwards.
#   tools/lab-status.sh admin@<core-address>
set -eu
[ $# -eq 1 ] || { echo "usage: $0 user@core" >&2; exit 2; }
ssh -o BatchMode=yes "$1" 'umask 077; f=$(mktemp); trap "rm -f $f" EXIT
sudo python3 -c "
import json, os
p = \"/etc/dnshived/cluster.json.d/base.json\"
if not os.path.exists(p):
    p = \"/etc/dnshived/cluster.json\"
d = json.load(open(p))
print([t[\"token\"] for t in d.get(\"api_tokens\", []) if t.get(\"role\") == \"admin\"][0])
" > "$f"
/usr/local/bin/dnshived-status -tls -tls-skip-verify -token-file "$f"'

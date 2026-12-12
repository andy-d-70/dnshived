#!/bin/sh
# Replaces a core role with a node in bootstrap mode through the web UI, as an operator would: log in, stage
# "replace <role> with <addr>", commit the node action, print the web's result.
#   DNSHIVED_WEB_USER=... DNSHIVED_WEB_PASS=... tools/lab-replace.sh https://<web> <role> admin@<new-node>
# The join code is read from the new node's journal over SSH; the credentials come only from the environment.
set -eu
[ $# -eq 3 ] || { echo "usage: $0 https://web:8443 core-N user@new-node" >&2; exit 2; }
web=$1 role=$2 node=$3
: "${DNSHIVED_WEB_USER:?set DNSHIVED_WEB_USER}" "${DNSHIVED_WEB_PASS:?set DNSHIVED_WEB_PASS}"
addr=${node#*@}
umask 077
jar=$(mktemp)
out=$(mktemp)
trap 'rm -f "$jar" "$out"' EXIT

code=$(ssh -o BatchMode=yes "$node" 'sudo journalctl -u dnshived -b --no-pager -o cat' |
	grep -oE 'join code: [A-Z0-9-]+' | tail -1 | cut -d' ' -f3)
[ -n "$code" ] || { echo "no join code on $node (is it in bootstrap mode?)" >&2; exit 1; }

c() { curl -sk -c "$jar" -b "$jar" -H "Origin: $web" "$@"; }
st=$(c -o /dev/null -w '%{http_code}' --form-string "username=$DNSHIVED_WEB_USER" --form-string "password=$DNSHIVED_WEB_PASS" "$web/login")
[ "$st" = 303 ] || { echo "login failed (HTTP $st)" >&2; exit 1; }
c --form-string "role=$role" --form-string "addr=$addr" --form-string "otp=$code" "$web/nodes/replace" >"$out"
grep -q 'Staged' "$out" || { sed 's/<[^>]*>/ /g' "$out" | tr -s ' \n' ' ' | cut -c1-400 >&2; echo >&2; exit 1; }
echo "$(date +%T) staged: replace $role with $addr"
c -X POST -m 300 -o "$out" "$web/pending/nodeop/commit"
echo "$(date +%T) committed"
python3 -c '
import html, re, sys
t = open(sys.argv[1]).read()
t = re.sub(r"(?s)<(style|script)[^>]*>.*?</\1>", "", t)
t = html.unescape(re.sub(r"<[^>]+>", "\n", t))
lines = [l.strip() for l in t.splitlines() if l.strip()]
keep, after = [], 0
for l in lines:
    if re.search(r"^FAILED", l):
        after = 6
    if after or re.search(r"adopted|Warning|failed|incomplete|refused|error|  ", l, re.I):
        keep.append(l)
    after = max(after - 1, 0)
print("\n".join(keep[:20]))' "$out"

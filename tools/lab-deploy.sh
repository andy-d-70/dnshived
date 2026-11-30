#!/bin/sh
# Installs one dnshived package (.deb or .rpm) on one host and leaves the daemon in the state it was in before:
# running again where it ran, stopped where it was stopped (a probe host never runs the core daemon).
#   tools/lab-deploy.sh admin@<host> path/to/dnshived_<version>.deb|.rpm
set -eu
[ $# -eq 2 ] || { echo "usage: $0 user@host package.deb|package.rpm" >&2; exit 2; }
host=$1 pkg=$2
[ -f "$pkg" ] || { echo "no such package: $pkg" >&2; exit 2; }
case "$pkg" in
*.deb) install="sudo dpkg -i" ;;
*.rpm) install="sudo dnf install -y" ;;
*) echo "package must be .deb or .rpm" >&2; exit 2 ;;
esac
name=$(basename "$pkg")
scp -q "$pkg" "$host:/tmp/$name"
ssh -o BatchMode=yes "$host" "
before=\$(systemctl is-active dnshived 2>/dev/null || true)
$install /tmp/$name >/tmp/$name.log 2>&1 || { tail -5 /tmp/$name.log; exit 1; }
case \"\$before\" in active|activating|reloading) sudo systemctl start dnshived ;; *) sudo systemctl stop dnshived 2>/dev/null || true ;; esac
sleep 3
echo \"\$(sudo /usr/local/bin/dnshived --version 2>/dev/null | head -1) dnshived: before=\$before now=\$(systemctl is-active dnshived 2>/dev/null || true)\"
rm -f /tmp/$name
"

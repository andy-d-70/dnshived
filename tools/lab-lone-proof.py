#!/usr/bin/env python3
"""Proves what one core does when its two peers fail: it serves alone (it reaches its reachability targets) or it
refuses (it does not, so it may be the one cut off).

    tools/lab-lone-proof.py admin@<survivor> admin@<peer> admin@<peer> --expect serve|refuse [--mode daemon|stack]

--mode daemon stops only dnshived on the peers; stack stops every dnshived unit (a dead node). The survivor is watched
until it serves every scope (serve) or for 3 minutes (refuse); then the peers are started again and the cluster must
come back to 3/3 STABLE with every scope served. Prints PASS/FAIL lines; the exit code is the number of failures.
The admin token never leaves a node (tools/lab-api.sh).
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
API = os.path.join(HERE, "lab-api.sh")
STACK = "dnshived dnshived-dhcp-relay dnshived-dnsrelay dnshived-keepalived dnshived-keepalived-mgmt " \
        "dnshived-dnsmasq@core-dhcp dnshived-dnsmasq@core-dns dnshived-web"


def status(host):
    r = subprocess.run([API, host, "GET", "/api/v1/status"], capture_output=True, text=True, timeout=40)
    lines = r.stdout.split("\n", 1)
    if r.returncode != 0 or len(lines) < 2 or lines[0].strip() != "200":
        return None
    return json.loads(lines[1])


def ssh(host, cmd):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", host, cmd], capture_output=True, text=True, timeout=120).stdout


def stamp():
    return time.strftime("%T")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("survivor")
    ap.add_argument("peers", nargs=2)
    ap.add_argument("--expect", choices=["serve", "refuse"], required=True)
    ap.add_argument("--mode", choices=["daemon", "stack"], default="daemon")
    a = ap.parse_args()
    fails = 0

    def check(ok, what):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + what)
        fails += 0 if ok else 1

    before = status(a.survivor)
    total = len(before.get("configured_scopes") or [])
    held = len(before.get("serving") or [])
    if a.expect == "serve" and held == total:
        print(f"the survivor already serves all {total} scopes: nothing to take over; pick a core that serves fewer")
        return 1
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    units = "dnshived" if a.mode == "daemon" else STACK
    print(f"{stamp()} stopping {units} on {', '.join(a.peers)}; survivor reach: {(before.get('reach_targets') or {}).get('why')}")
    for p in a.peers:
        ssh(p, f"sudo systemctl stop {units}")
    t0 = time.time()
    served_at, last = None, None
    limit = 240 if a.expect == "serve" else 180
    while time.time() - t0 < limit:
        time.sleep(5)
        s = status(a.survivor)
        if not s:
            continue
        n = len(s.get("serving") or [])
        r = s.get("reach_targets") or {}
        line = f"{s.get('state')} serving {n}/{total} reach ok={r.get('ok')}"
        if line != last:
            print(f"{stamp()} +{int(time.time() - t0)}s {line} ({r.get('why')})")
            last = line
        if a.expect == "serve" and n == total:
            served_at = time.time() - t0
            break
    s = status(a.survivor) or {}
    n = len(s.get("serving") or [])
    if a.expect == "serve":
        check(served_at is not None, f"survivor serves {n}/{total} scopes alone" + (f" after {int(served_at)} s" if served_at else ""))
    else:
        check(n == 0, f"survivor serves {n} scopes while it does not reach its targets (want 0)")
    time.sleep(20)
    log = ssh(a.survivor, f"sudo journalctl -u dnshived -u dnshived-dhcp-relay --since '{since}' --no-pager -o cat")
    count = lambda tag: sum(1 for l in log.splitlines() if tag in l)
    if a.expect == "serve":
        check(count("[AGENT:STANDALONE] witness confirmed") <= total, f"STANDALONE witness line at most once per scope ({count('[AGENT:STANDALONE] witness confirmed')})")
        check(count("[AGENT:STANDALONE_ALLOWED]") <= total, f"STANDALONE_ALLOWED at most once per scope ({count('[AGENT:STANDALONE_ALLOWED]')})")
        drift = count("gate_vrrp_coherence")
        print(f"INFO gate/VRRP coherence warnings: {drift}")
        if a.mode == "stack":
            check(drift == 0, "every served scope's VRRP is MASTER on the survivor (no gate/VRRP drift)")
    else:
        check(count("[AGENT:STANDALONE_REFUSED]") > 0, f"refusal logged with its reason ({count('[AGENT:STANDALONE_REFUSED]')} scopes)")
        check(count("[AGENT:STANDALONE] witness confirmed") == 0, "no standalone witness confirmed")
    print(f"{stamp()} starting the peers again")
    for p in a.peers:
        ssh(p, "sudo systemctl start dnshived-helper dnshived" if a.mode == "daemon" else f"sudo systemctl start dnshived-helper {STACK}")
    t1 = time.time()
    back = False
    while time.time() - t1 < 300:
        time.sleep(10)
        rows = [status(h) for h in [a.survivor] + a.peers]
        if all(rows) and all(r.get("state") == "STABLE" for r in rows):
            served = set()
            for r in rows:
                served.update(r.get("serving") or [])
            if len(served) == total:
                back = True
                break
    check(back, f"cluster back to 3 STABLE cores with every scope served ({int(time.time() - t1)} s)")
    print(f"{fails} check(s) failed")
    return fails


if __name__ == "__main__":
    sys.exit(main())

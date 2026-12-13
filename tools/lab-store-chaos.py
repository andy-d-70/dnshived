#!/usr/bin/env python3
"""Failure tests for the replicated lease store on a lab cluster (no lab addresses in here; pass them as arguments).

    tools/lab-store-chaos.py check        admin@<core> admin@<core> admin@<core> --scope office
    tools/lab-store-chaos.py kill-leader  admin@<core> ... --scope office
    tools/lab-store-chaos.py kill-follower admin@<core> ... --scope office
    tools/lab-store-chaos.py kill-serving admin@<core> ... --scope office
    tools/lab-store-chaos.py kill-chain   admin@<core> ... --scope office [--rounds 3]
    tools/lab-store-chaos.py disk-full    admin@<core> ... --scope office --target admin@<core> [--hold 120]

disk-full fills the filesystem of the target's data directory to the last byte (one file, removed afterwards), holds it,
frees it, waits for the cluster to agree again, then kills the target's daemon so it must read its store back from disk.

Kills use SIGKILL through systemd (the units restart on failure). After each kill the cluster must come back to every
core STABLE with a healthy lease store, the same revision, commit index and lease count on every core, and the same
lease list (address + MAC) for the scope on every core; conflict rows must not grow. Run DHCP clients in the scope
during the test (a client simulator on a probe host) and check them for NAKs and changed addresses.
Prints PASS/FAIL lines; the exit code is the number of failures. The admin token never leaves a node (tools/lab-api.sh).
"""
import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
API = os.path.join(HERE, "lab-api.sh")


def api(host, path):
    try:
        r = subprocess.run([API, host, "GET", path], capture_output=True, text=True, timeout=40)
    except subprocess.TimeoutExpired:
        return None
    lines = r.stdout.split("\n", 1)
    if r.returncode != 0 or len(lines) < 2 or lines[0].strip() != "200":
        return None
    try:
        return json.loads(lines[1])
    except ValueError:
        return None


def ssh(host, cmd):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", host, cmd], capture_output=True, text=True, timeout=120)


def stamp():
    return time.strftime("%T")


def snapshot(cores):
    """Reads every core's status at the same moment (in parallel): one after another, the store moved on between
    the reads under steady writes and the revisions never matched."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(cores)) as ex:
        futs = {h: ex.submit(api, h, "/api/v1/status") for h in cores}
        return {h: f.result() for h, f in futs.items()}


def consistent(cores, scope, timeout):
    """Waits until every core agrees; returns (ok, detail, seconds, statuses)."""
    t0 = time.time()
    last = ""
    while True:
        st = snapshot(cores)
        why = ""
        if not all(st.values()):
            why = "a core does not answer"
        elif any(s.get("state") != "STABLE" for s in st.values()):
            why = "not all STABLE: " + ", ".join(f"{s.get('role')}={s.get('state')}" for s in st.values())
        else:
            ls = {h: s.get("lease_store") or {} for h, s in st.items()}
            if not all(v.get("healthy") for v in ls.values()):
                why = "lease store not healthy on " + ", ".join(st[h].get("role", h) for h, v in ls.items() if not v.get("healthy"))
            else:
                keys = {(v.get("rev"), v.get("commit_index"), v.get("leases")) for v in ls.values()}
                if len(keys) != 1:
                    why = "stores differ (rev, commit, leases): " + ", ".join(
                        f"{st[h].get('role')}={v.get('rev')}/{v.get('commit_index')}/{v.get('leases')}" for h, v in ls.items())
                else:
                    lists = {}
                    for h in cores:
                        r = api(h, "/api/v1/leases/" + scope) or {}
                        lists[h] = sorted((l.get("ip"), (l.get("mac") or "").lower()) for l in r.get("leases") or [])
                    if len({json.dumps(v) for v in lists.values()}) != 1:
                        why = "lease lists differ: " + ", ".join(f"{st[h].get('role')}={len(v)}" for h, v in lists.items())
                    else:
                        return True, f"{len(next(iter(lists.values())))} {scope} lease(s), rev {next(iter(keys))[0]}", time.time() - t0, st
        if why != last:
            print(f"{stamp()} waiting: {why}", flush=True)
            last = why
        if time.time() - t0 > timeout:
            return False, why, time.time() - t0, st
        time.sleep(5)


def role_host(st, role):
    for h, s in st.items():
        if s and s.get("role") == role:
            return h
    return None


def conflicts(st):
    return max(((s or {}).get("lease_store") or {}).get("conflicts") or 0 for s in st.values())


FILL = "/var/lib/dnshived-disk-full-test.fill"


def disk_full(a, before_conflicts):
    fails = 0

    def check(ok, what):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + what, flush=True)
        fails += 0 if ok else 1

    t = a.target
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    r = ssh(t, f"sudo sh -c 'avail=$(df --output=avail -B1 /var/lib/dnshived | tail -1); fallocate -l $avail {FILL}; "
               f"dd if=/dev/zero of={FILL}.tail bs=4k 2>/dev/null; df -h /var/lib/dnshived | tail -1'")
    print(f"{stamp()} disk filled on {t}: {r.stdout.strip()}", flush=True)
    t0 = time.time()
    last = None
    while time.time() - t0 < a.hold:
        s = api(t, "/api/v1/status")
        ls = (s or {}).get("lease_store") or {}
        line = "no answer" if not s else f"{s.get('state')} store healthy={ls.get('healthy')} rev={ls.get('rev')} err={ls.get('last_error')!r}"
        if line != last:
            print(f"{stamp()} +{int(time.time() - t0)}s target: {line}", flush=True)
            last = line
        time.sleep(10)
    ssh(t, f"sudo rm -f {FILL} {FILL}.tail")
    print(f"{stamp()} space freed on {t}", flush=True)
    ok, detail, secs, st = consistent(a.cores, a.scope, a.timeout)
    check(ok, f"after freeing the disk: cluster consistent again in {int(secs)} s ({detail})")
    print(f"{stamp()} SIGKILL dnshived on {t}: it must read its store back from disk", flush=True)
    ssh(t, "sudo systemctl kill -s KILL dnshived")
    time.sleep(3)
    ok, detail, secs, st = consistent(a.cores, a.scope, a.timeout)
    check(ok, f"after the restart: cluster consistent again in {int(secs)} s ({detail})")
    if ok:
        check(conflicts(st) == before_conflicts, f"no new conflict rows ({before_conflicts} -> {conflicts(st)})")
    log = ssh(t, f"sudo journalctl -u dnshived --since '{since}' --no-pager -o cat").stdout
    bad = [l for l in log.splitlines() if any(k in l.lower() for k in ("panic", "corrupt", "checksum", "torn", "fatal"))]
    print(f"INFO daemon log lines on the target mentioning no space: {sum(1 for l in log.splitlines() if 'no space' in l.lower())}", flush=True)
    for l in bad[:8]:
        print("INFO   " + l[:220], flush=True)
    check(not bad, f"no panic/corruption/checksum line in the target's daemon log ({len(bad)})")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["check", "kill-leader", "kill-follower", "kill-serving", "kill-chain", "disk-full"])
    ap.add_argument("cores", nargs="+")
    ap.add_argument("--scope", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--target", help="disk-full: the core whose disk is filled")
    ap.add_argument("--hold", type=int, default=120, help="disk-full: seconds the disk stays full")
    a = ap.parse_args()
    fails = 0

    def check(ok, what):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + what, flush=True)
        fails += 0 if ok else 1

    ok, detail, _, st = consistent(a.cores, a.scope, a.timeout)
    check(ok, f"before: cluster consistent ({detail})")
    if not ok or a.action == "check":
        return fails
    before_conflicts = conflicts(st)
    if a.action == "disk-full":
        return fails + disk_full(a, before_conflicts)

    rounds = a.rounds if a.action == "kill-chain" else 1
    for i in range(rounds):
        st = snapshot(a.cores)
        any_status = next(s for s in st.values() if s)
        leader = role_host(st, (any_status.get("lease_store") or {}).get("leader"))
        units = "dnshived"
        if a.action in ("kill-leader", "kill-chain"):
            target = leader
        elif a.action == "kill-follower":
            target = next(h for h in a.cores if h != leader)
        else:
            target = next((h for h, s in st.items() if s and a.scope in (s.get("serving") or [])), None)
            units = "dnshived dnshived-dhcp-relay"
        if not target:
            check(False, "no target found (leader or serving core unknown)")
            return fails
        role = st[target].get("role")
        print(f"{stamp()} SIGKILL {units} on {role} ({target}); lease store leader {(any_status.get('lease_store') or {}).get('leader')}", flush=True)
        ssh(target, f"sudo systemctl kill -s KILL {units}")
        time.sleep(3)
        if a.action == "kill-chain" and i < rounds - 1:
            time.sleep(15)
            continue
        ok, detail, secs, st = consistent(a.cores, a.scope, a.timeout)
        check(ok, f"after the kill: cluster consistent again in {int(secs)} s ({detail})")
        if ok:
            check(conflicts(st) == before_conflicts, f"no new conflict rows ({before_conflicts} -> {conflicts(st)})")
            new_leader = (next(iter(st.values())).get("lease_store") or {}).get("leader")
            print(f"INFO lease store leader now {new_leader}", flush=True)
    print(f"{fails} check(s) failed")
    return fails


if __name__ == "__main__":
    sys.exit(main())

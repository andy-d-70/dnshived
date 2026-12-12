#!/usr/bin/env python3
"""Checks that a cluster's membership is consistent after adding, replacing or removing a core.

Run from the repo root after the cluster has settled:
    tools/lab-membership-check.py admin@<core> [admin@<core> ...] [--old admin@<host>]   (1 to 3 cores)

Every check prints PASS or FAIL with the reason; the exit code is the number of failed checks. Nothing on the hosts
is changed. The admin token never leaves a node (tools/lab-api.sh).
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
API = os.path.join(HERE, "lab-api.sh")

READ_NODE = r"""
import glob, json, os, subprocess
out = {}
p = "/etc/dnshived/cluster.json.d/base.json"
if not os.path.exists(p):
    p = "/etc/dnshived/cluster.json"
if os.path.exists(p):
    d = json.load(open(p))
    out["trusted_hosts"] = d.get("trusted_hosts") or []
    out["peers"] = d.get("peers") or []
    out["control_addr"] = d.get("control_addr", "")
    out["suffixes"] = (d.get("scope_defaults") or {}).get("node_ip_suffixes") or {}
out["configured"] = os.path.exists(p)
out["daemon"] = subprocess.run(["systemctl", "is-active", "dnshived"], capture_output=True, text=True).stdout.strip()
boot = subprocess.run(["journalctl", "-u", "dnshived", "--since", "-3min", "--no-pager", "-o", "cat"],
                      capture_output=True, text=True).stdout
out["bootstrap_ready"] = "[BOOTSTRAP:READY]" in boot
out["bootstrap_refused"] = "[BOOTSTRAP:REFUSE]" in boot
out["switches"] = sorted(os.path.basename(f) for f in glob.glob("/etc/dnshived/*.enable") if "lab-profile" not in f)
try:
    w = json.load(open("/etc/dnshived/web.json"))
    out["web_nodes"] = sorted((n.get("name"), n.get("addr")) for n in w.get("nodes", []))
except Exception:
    out["web_nodes"] = None
log = subprocess.run(["journalctl", "-u", "dnshived", "--since", "-60s", "--no-pager", "-o", "cat"],
                     capture_output=True, text=True).stdout
out["deny_untrusted"] = [l for l in log.splitlines() if "DENY_UNTRUSTED" in l]
addrs = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True).stdout.splitlines()
per_if = {}
for l in addrs:
    f = l.split()
    per_if[f[1]] = per_if.get(f[1], 0) + 1
out["vip_ifaces"] = sum(1 for n in per_if.values() if n > 1)
print(json.dumps(out))
"""


def ssh_json(host, script):
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", host, "sudo python3 -"], input=script,
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:200])
    return json.loads(r.stdout)


def api_status(host):
    r = subprocess.run([API, host, "GET", "/api/v1/status"], capture_output=True, text=True, timeout=60)
    lines = r.stdout.split("\n", 1)
    if r.returncode != 0 or not lines or lines[0].strip() != "200":
        raise RuntimeError(f"status: {r.stdout[:120]} {r.stderr[:120]}")
    return json.loads(lines[1])


def host_of(addr):
    return addr.rsplit(":", 1)[0] if ":" in addr else addr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cores", nargs="+", help="user@host of every core of the cluster (1 to 3)")
    ap.add_argument("--old", help="user@host of the node that was replaced or removed (must be unconfigured)")
    args = ap.parse_args()

    failed = 0

    def check(name, ok, detail=""):
        nonlocal failed
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f": {detail}" if detail and not ok else ""))
        if not ok:
            failed += 1

    st, nd = {}, {}
    for c in args.cores:
        try:
            st[c] = api_status(c)
        except Exception as e:
            check(f"status of {c}", False, str(e))
        try:
            nd[c] = ssh_json(c, READ_NODE)
        except Exception as e:
            check(f"node files of {c}", False, str(e))
    if len(st) != len(args.cores) or len(nd) != len(args.cores):
        print(f"{failed} check(s) failed")
        return failed

    roles = {c: st[c].get("role") for c in args.cores}
    host = {c: c.split("@", 1)[1] for c in args.cores}
    role_host = {roles[c]: host[c] for c in args.cores}
    check("distinct core roles", len(set(roles.values())) == len(args.cores)
          and all(r in ("core-1", "core-2", "core-3") for r in roles.values()), str(roles))
    check("all cores STABLE", all(st[c].get("state") == "STABLE" for c in args.cores),
          str({roles[c]: st[c].get("state") for c in args.cores}))
    check("no core decommissioning", not any(st[c].get("decommissioning") for c in args.cores))
    hashes = {st[c].get("config_hash_v2") or st[c].get("config_hash") for c in args.cores}
    check("same configuration on every core", len(hashes) == 1, str(hashes))

    members = set(host.values())
    for c in args.cores:
        th = set(nd[c]["trusted_hosts"]) - {"127.0.0.1"}
        check(f"{roles[c]} trusted_hosts == members", th == members,
              f"extra {sorted(th - members)} missing {sorted(members - th)}")
        peers = {host_of(p) for p in nd[c]["peers"]}
        check(f"{roles[c]} peers == the other two", peers == members - {host[c]}, str(sorted(peers)))
        suf = nd[c]["suffixes"]
        want = {r: h.rsplit(".", 1)[1] for r, h in role_host.items()}
        check(f"{roles[c]} node_ip_suffixes match the members", all(suf.get(r) == s for r, s in want.items())
              and not (set(suf) - set(want)), f"have {suf} want {want}")
    sw = {tuple(nd[c]["switches"]) for c in args.cores}
    check("same feature switches on every core", len(sw) == 1, str(sw))

    for store in ("config_journal", "lease_store"):
        states = [st[c].get(store) or {} for c in args.cores]
        if not any(states):
            continue
        leaders = {s.get("leader") for s in states}
        check(f"{store}: one leader seen by all", len(leaders) == 1 and "" not in leaders and None not in leaders,
              str(leaders))
        if store == "lease_store":
            check("lease_store healthy everywhere", all(s.get("healthy") for s in states))

    configured = max(len(st[c].get("configured_scopes") or []) for c in args.cores)
    served = [s for c in args.cores for s in (st[c].get("serving") or [])]
    check("every scope served exactly once", len(served) == len(set(served)) == configured,
          f"served {len(served)} distinct {len(set(served))} configured {configured}")
    warns = {roles[c]: st[c].get("plane_warnings") for c in args.cores if st[c].get("plane_warnings")}
    check("no plane warnings", not warns, json.dumps(warns)[:300])
    for c in args.cores:
        n = len(st[c].get("serving") or [])
        check(f"{roles[c]} holds a VIP for each scope it serves", nd[c]["vip_ifaces"] >= n,
              f"serving {n}, interfaces with a VIP {nd[c]['vip_ifaces']}")
        denied = [l for l in nd[c]["deny_untrusted"] if any(f"remote_addr={h}:" in l for h in members)]
        check(f"{roles[c]} refuses no member host (last 60 s)", not denied, denied[0][:160] if denied else "")

    webs = {tuple(map(tuple, nd[c]["web_nodes"])) if nd[c]["web_nodes"] is not None else None for c in args.cores}
    check("web node lists identical", len(webs) == 1, str(webs))
    web = dict(next(iter(webs)) or ())
    check("web node list == members", {r: host_of(a) for r, a in web.items()} == role_host, f"{web} vs {role_host}")

    if args.old:
        try:
            o = ssh_json(args.old, READ_NODE)
            check(f"old node {args.old} unconfigured (bootstrap)", not o["configured"])
            check(f"old node {args.old} runs in bootstrap mode", o["daemon"] == "active" and not o["bootstrap_refused"],
                  f"dnshived {o['daemon']}, refused={o['bootstrap_refused']}, ready={o['bootstrap_ready']}")
        except Exception as e:
            print(f"INFO  old node {args.old} not readable ({e}); counted as gone")

    print(f"{failed} check(s) failed")
    return failed


if __name__ == "__main__":
    sys.exit(main())

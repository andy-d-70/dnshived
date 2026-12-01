#!/usr/bin/env python3
"""Failure test for the replicated DNS store on a lab cluster (addresses are arguments, nothing lab-specific in here).

    tools/lab-dns-store-chaos.py admin@<core> admin@<core> admin@<core> [--domain demo.lan] [--seconds 90] [--kill-after 15]

A writer on one core that is not the store leader commits one test host per second (label chaos-<run>-<n>, an address
in 198.18.0.0/15) through the core's own API. After --kill-after seconds the leader's daemon gets SIGKILL. When the
writer is done and the store is healthy again, every core must hold the same revision, commit index and row count,
and every write the writer saw acknowledged must be on every core. The test hosts are deleted at the end.
Prints PASS/FAIL lines; the exit code is the number of failures. The admin token never leaves a node.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
API = os.path.join(HERE, "lab-api.sh")

WRITER = r'''
import json, os, ssl, sys, time, urllib.request, urllib.error
p = "/etc/dnshived/cluster.json.d/base.json"
if not os.path.exists(p):
    p = "/etc/dnshived/cluster.json"
tok = [t["token"] for t in json.load(open(p)).get("api_tokens", []) if t.get("role") == "admin"][0]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
run, domain, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
end = time.time() + seconds
n = 0
while time.time() < end:
    n += 1
    label = "chaos-%s-%d" % (run, n)
    ip = "198.18.%d.%d" % (n // 250, n % 250 + 1)
    body = json.dumps({"author": "chaos-test", "ops": [{"op": "put", "kind": "host",
        "host": {"label": label, "domains": [domain], "addrs": [{"ip": ip}]}}]}).encode()
    t0 = time.time()
    target, res = "127.0.0.1:9443", None
    for hop in range(3):
        req = urllib.request.Request("https://%s/api/v1/dnsstore/commit" % target, data=body, method="POST",
            headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
        try:
            r = json.loads(urllib.request.urlopen(req, context=ctx, timeout=20).read())
            res = {"n": n, "ok": True, "id": r["ids"][0], "rev": r["rev"], "via": target, "ms": int((time.time() - t0) * 1000)}
            break
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            res = {"n": n, "ok": False, "code": e.code, "err": text[:200]}
            try:
                j = json.loads(text)
            except ValueError:
                break
            if e.code == 409 and j.get("error") == "not_leader" and j.get("leader_addr") and j["leader_addr"] != target:
                target = j["leader_addr"]
                continue
            break
        except Exception as e:
            res = {"n": n, "ok": False, "err": str(e)[:200]}
            break
    print(json.dumps(res), flush=True)
    time.sleep(max(0.0, 1.0 - (time.time() - t0)))
'''


def api(host, method, path, body=None):
    try:
        r = subprocess.run([API, host, method, path], input=body or "", capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None
    lines = r.stdout.split("\n", 1)
    if r.returncode != 0 or len(lines) < 2 or lines[0].strip() != "200":
        return None
    try:
        return json.loads(lines[1])
    except ValueError:
        return None


def store(host):
    s = api(host, "GET", "/api/v1/dnsstore/status") or {}
    rep = s.get("replication") or {}
    return {"rev": s.get("rev"), "commit": s.get("commit_index"), "rows": s.get("rows"),
            "leader": rep.get("leader"), "role": rep.get("role")} if s else None


def role_of(host):
    return (api(host, "GET", "/api/v1/status") or {}).get("role")


def chaos_hosts(host, run):
    out, offset = {}, 0
    while True:
        r = api(host, "GET", f"/api/v1/dnsstore/hosts?q=chaos-{run}-&limit=100&offset={offset}") or {}
        items = r.get("items") or []
        out.update({i["id"]: i["label"] for i in items if i.get("label", "").startswith("chaos-" + run + "-")})
        offset += len(items)
        if not items or offset >= (r.get("total") or 0):
            return out


def cleanup(cores, roles, run):
    ids = sorted(chaos_hosts(cores[0], run))
    leader = (store(cores[0]) or {}).get("leader")
    target = next((h for h, r in roles.items() if r == leader), cores[0])
    for i in range(0, len(ids), 50):
        body = json.dumps({"author": "chaos-test", "ops": [{"op": "del", "kind": "host", "id": x} for x in ids[i:i + 50]]})
        if api(target, "POST", "/api/v1/dnsstore/commit", body) is None:
            print(f"INFO cleanup failed on {roles.get(target)}", flush=True)
            return None
    left = len(chaos_hosts(cores[0], run))
    print(f"INFO cleanup: {len(ids)} test host(s) of run {run} deleted, {left} left", flush=True)
    return None if left else len(ids)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cores", nargs=3)
    ap.add_argument("--domain", default="demo.lan")
    ap.add_argument("--seconds", type=float, default=90)
    ap.add_argument("--kill-after", type=float, default=15)
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--no-kill", action="store_true", help="only write and check; the failure is caused from outside")
    ap.add_argument("--writer", help="the core that runs the writer (default: one that is not the leader)")
    ap.add_argument("--cleanup-run", help="only delete the test hosts of an earlier run (its run id)")
    a = ap.parse_args()
    fails = 0
    if a.cleanup_run:
        roles = {h: role_of(h) for h in a.cores}
        return 0 if cleanup(a.cores, roles, a.cleanup_run) is not None else 1

    def check(ok, what):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + what, flush=True)
        fails += 0 if ok else 1

    roles = {h: role_of(h) for h in a.cores}
    st = {h: store(h) for h in a.cores}
    if not all(st.values()):
        check(False, "DNS store status not readable on every core")
        return fails
    leader_role = next(iter(st.values()))["leader"]
    leader = next((h for h, r in roles.items() if r == leader_role), None)
    writer = a.writer or next(h for h in a.cores if h != leader)  # follows not_leader to the leader, like the web interface
    run = time.strftime("%H%M%S")
    print(f"{time.strftime('%T')} leader {leader_role}; writer on {roles[writer]}; run {run}", flush=True)
    w = subprocess.Popen(["ssh", "-o", "BatchMode=yes", writer, f"sudo python3 - {run} {a.domain} {a.seconds}"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    w.stdin.write(WRITER)
    w.stdin.close()
    if not a.no_kill:
        time.sleep(a.kill_after)
        print(f"{time.strftime('%T')} SIGKILL dnshived on {leader_role} ({leader})", flush=True)
        subprocess.run(["ssh", "-o", "BatchMode=yes", leader, "sudo systemctl kill -s KILL dnshived"], capture_output=True)
    out = [json.loads(l) for l in w.stdout if l.strip().startswith("{")]
    w.wait()
    acked = {o["id"]: o["n"] for o in out if o.get("ok")}
    failed = [o for o in out if not o.get("ok")]
    slow = max((o.get("ms", 0) for o in out if o.get("ok")), default=0)
    print(f"INFO writes: {len(out)} sent, {len(acked)} acknowledged, {len(failed)} refused or failed, slowest ack {slow} ms", flush=True)
    for o in failed[:5]:
        print(f"INFO   n={o['n']} {o.get('code', '')} {o.get('err', '')}", flush=True)
    check(len(acked) > 0, "the writer got acknowledged writes")

    t0 = time.time()
    last = None
    while True:
        st = {h: store(h) for h in a.cores}
        keys = {(s["rev"], s["commit"], s["rows"]) for s in st.values() if s}
        if all(st.values()) and len(keys) == 1:
            break
        if str(st) != last:
            print(f"{time.strftime('%T')} waiting: " + ", ".join(f"{roles[h]}={s and (s['rev'], s['commit'], s['rows'], s['role'])}" for h, s in st.items()), flush=True)
            last = str(st)
        if time.time() - t0 > a.timeout:
            break
        time.sleep(5)
    check(len(keys) == 1 and all(st.values()), f"every core holds the same store (rev, commit, rows) = {sorted(keys)} after {int(time.time() - t0)} s")
    lists = {h: chaos_hosts(h, run) for h in a.cores}
    for h, ids in lists.items():
        missing = [acked[i] for i in acked if i not in ids]
        check(not missing, f"{roles[h]} holds every acknowledged write ({len(acked)}), missing: {missing[:10]}")
    extra = set().union(*[set(v) for v in lists.values()]) - set(acked)
    print(f"INFO writes on the cores that the writer did not see acknowledged: {len(extra)} (allowed: the answer was lost, not the write)", flush=True)

    check(cleanup(a.cores, roles, run) is not None, "cleanup: test hosts deleted")
    print(f"{fails} check(s) failed")
    return fails


if __name__ == "__main__":
    sys.exit(main())

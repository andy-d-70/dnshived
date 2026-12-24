# Tools

Small helpers that ship with, or support the build of, dnshived. Commands run
from the repo root. The `lab-*` scripts need a running test cluster; the
scripts not listed here are development and test helpers.

## Build

```sh
make build          # core binaries into builds/
make check-config   # validate cluster.json.example
make deb            # Debian package
make rpm            # RPM package (uses rpm-version.sh)
```

`dnshived-dnsrelay` is its own Go module (`cmd/dnshived-dnsrelay`, which keeps
its `golang.org/x` dependencies out of the core) and is not part of
`make build`; build it with `go build` inside that directory.
`dnshived-dnsrelay-render` is in the core module but also not in `make build`
(`go build ./cmd/dnshived-dnsrelay-render`). `make deb` and `make rpm` build
both.

## Scripts

- `rpm-version.sh` derives the RPM `Version:` and `Release:` from the top entry
  of `debian/changelog`, like the package version of the `.deb`. Called by
  `make rpm`.
- `probe-host-vlans.sh` pre-creates VLAN sub-interfaces on a probe host. It is
  a fallback; normally `dnshived-probe` manages them. Shipped in the packages
  (see the cookbook).
- `lab-outage-meter.py TARGETS.json OUT.json SECONDS` (root, on a host with an interface on every VLAN) measures
  DNS and DHCP outages per scope, for example during a scope move; it sends DISCOVER only, never REQUEST.
- `lab-api.sh user@core METHOD PATH` calls one core API endpoint over SSH; the
  admin token never leaves the node. A POST body is read from stdin.
- `lab-deploy.sh user@host package` installs a `.deb` or `.rpm` on one host and
  leaves the daemon running or stopped as it was.
- `lab-replace.sh https://web:8443 core-N user@new-node` replaces a core role
  with a node in bootstrap mode through the web UI; credentials only from the
  environment (`DNSHIVED_WEB_USER`, `DNSHIVED_WEB_PASS`).
- `lab-membership-check.py user@core ...` checks that membership, peer lists,
  configuration and web node lists agree after adding, replacing or removing a
  core.
- `lab-lone-proof.py user@survivor user@peer user@peer --expect serve|refuse`
  stops two cores and checks that the third serves alone (or refuses when it
  does not reach its reachability targets), then brings the cluster back.
- `lab-store-chaos.py check|kill-leader|kill-follower|kill-serving|kill-chain|disk-full user@core ... --scope NAME`
  kills daemons (or fills one core's disk) and checks that the replicated lease
  store agrees on every core afterwards, with no lease lost or duplicated.
- `lab-dns-store-chaos.py user@core user@core user@core` writes test hosts into
  the DNS store once a second, kills the store's leader, checks that every
  acknowledged write is on every core, and deletes the test hosts again.

## SNMP

`snmp/` holds extend scripts for `net-snmp`'s `snmpd` and a Nagios-compatible
cluster check (exit codes 0 OK, 1 WARNING, 2 CRITICAL). Setup is in
`snmp/README.md`.

## Profiling build (development hosts only)

`make lab-deb` and `make lab-rpm` build packages that carry a small profiling
tool: root sends `SIGWINCH` to the daemon or the DNS relay and the process
writes a CPU, heap and goroutine profile under its state directory (mode 0600).
It is compiled in only with the `labprofile` build tag, does nothing unless a
root-owned `/etc/dnshived/lab-profile.enable` exists (its first word may set the
profile length in seconds, default 30), and the packages are named
`*.LAB-PROFILE.*` and report `[LAB PROFILE BUILD]` in `--version`. Never install
them outside a development host. `make release-guard` (`tools/release-guard.sh`)
scans packages and binaries for the tool and must pass before every release.

- `gen-vendors.py`: regenerates the full manufacturer list of the vendor page (`tools/gen-vendors.py oui.csv mam.csv oui36.csv > cmd/dnshived-web/vendors.tsv`, files from Debian's `ieee-data`).
- `gen-oui.py`: regenerates the manufacturer table behind the Hosts page icons from the public IEEE MA-L list (`tools/gen-oui.py oui.csv > cmd/dnshived-web/oui_table.go`).


## loadgen.py

`tools/loadgen.py` stages synthetic reservations (with host names and extra DNS names) and local domains with
records on a core node, to test how a cluster behaves with a large configuration. Run it as root on a core, once per
core (`sudo python3 - apply --domains 100 --hosts 100 --reservations 25 < tools/loadgen.py`), then commit from the web UI
(the author is `loadtest`, so the commit asks for the typed confirmation). `clear` stages the removal and `count`
reports what is in the live configuration. Synthetic data is recognised by its names, so no snapshot is needed.

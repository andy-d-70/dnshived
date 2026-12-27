<img src="artwork/logo-horizontal.svg" alt="dnshived">

# dnshived

**dnshived** is a deterministic high-availability DNS and DHCP server.

It coordinates several nodes to provide highly available DNS
and DHCP for small and medium-sized networks, while remaining simple enough
to understand, operate, and recover under pressure.

*Design principle: When authority is uncertain, dnshived prefers temporary
silence over contradictory authority.*

**Try it:** the project page with an interactive simulator is online at
[dnshived.dunkl.net](https://dnshived.dunkl.net/).

[![How dnshived works: three cores, permission to serve, the client networks, the optional probe host and what happens when a core fails](artwork/big-picture.svg)](artwork/big-picture.svg?raw=true)

*Click the picture for the full size.*

## Why

Two DHCP servers. A network partition. Both hand out the same addresses.
The outage lasts minutes; the corruption lasts hours.

Most HA systems prioritize availability over safety. For DNS/DHCP, that's
backwards. A 15-second DHCP outage is invisible to clients. A 15-second
dual-active window can corrupt an entire network.

dnshived is built so that this failure mode cannot happen: a node serves DHCP for a scope only while it holds quorum, ownership, a valid lease, an unfenced epoch and an exclusive witness token, and every handover closes the old node's DHCP gate before the new one opens. The guarantee rests on those tokens expiring on time. Each core measures how far its clock runs behind the others and closes its gate that much earlier. A clock that is not synchronised is reported and does not stop serving, so run a time service on every node.

## How it works

Three fully symmetric nodes (core-1/core-2/core-3) — any single one can
serve 100% of scopes. DHCP is answered by a relay with a DHCP server of its own, DNS by an
active-active DNS relay. A
five-part pure-function predicate — quorum, ownership, lease, fencing,
witness — decides whether a node may serve a scope, checked every
reconciliation tick. Witness tokens require 2-of-3 agreement across
all three nodes' own arbiter instances, so no single node is a point
of failure.

## Screenshots

Web UI on a three-node lab cluster (dark theme; IP addresses blurred).

**Overview**: cluster state, served scopes per node, probe coverage, the worst
cluster paths and the health checks at a glance, with the newest events below
and a footer on every page.

![Overview](artwork/screenshots/overview.png)

**Scopes**: one row per VLAN with serving node, pool usage and the probe host's
live DHCP/DNS result; sortable columns and a menu per scope. A scope served away
from its preferred node is marked.

![Scopes](artwork/screenshots/scopes.png)

**Probes**: the probe host's results per scope, with tabs for manual probes,
probe hosts and TLS, history and settings.

![Probes](artwork/screenshots/probes.png)

**Cluster settings**: nodes, interfaces, addresses and the cluster-wide
settings, one tab each.

![Cluster settings](artwork/screenshots/cluster-settings.png)

**DNS**: the domains editor. A domain list, and for the chosen domain a records
list with search, bulk edit, import, export and record sets.

![DNS](artwork/screenshots/dns.png)

**Notify**: a daily summary report and alerts routed by impact, by email or
webhook, with quiet schedules and a log of every message sent.

![Notify](artwork/screenshots/notify.png)

## Components

```
dnshived           controller daemon (unprivileged with helper)
dnshived-helper    privileged helper (root, Unix socket)
dnshived-dhcp-relay     DHCP relay and DHCP server
dnshived-dnsrelay  DNS relay (active-active, separate module)
dnshived-probe     optional probe host (see below)
dnshived-web       operator web UI (TLS by default, + dnshived-web-helper)
dnshived-top       interactive operator console
dnshived-status    monitoring tool (Nagios-compatible)
dnshived-validate  invariant validation framework
dnshived-dhcp-probe  CLI DHCP dual-active detector
```

## The probe host is optional

A cluster serves DHCP and DNS completely without a probe host. No serving decision depends on one, and it is not a
cluster member: it only looks from outside and reports.

It is still worth adding. The cores can only tell you what they believe they are doing; a probe host (any small Linux
host with a trunk port) sees your networks the way your devices do:

- **Checks from outside:** real DHCP and DNS requests on every scope's VLAN, with history. A wrong switch port or a
  missing VLAN shows up even when every core looks healthy.
- **VLANs seen:** which VLANs carry traffic on the trunk, and which DHCP servers answer there, including ones nobody
  told you about. It only listens.
- **Scope from a VLAN:** ask a VLAN's DHCP server what it hands out and create a scope from the answer.
- **Find clients:** on your command only, list the devices on a VLAN and take them over as leases or reservations.

Without a probe host these four are not available; everything else works the same.

## Quick start

See [INSTALL.md](docs/INSTALL.md) for the full walkthrough, including updates and uninstalling.

The install script clones, builds, installs and shows the code for the first login:

```sh
sudo apt install -y git      # or: sudo dnf install -y git
sudo git clone https://github.com/andy-d-70/dnshived.git /opt/dnshived
sudo /opt/dnshived/install.sh
```

Each [release](https://github.com/andy-d-70/dnshived/releases) has a `.deb` and an `.rpm`
attached (`sudo apt install ./dnshived_*.deb` or `sudo dnf install ./dnshived-*.rpm`).
To build them yourself, see [INSTALL.md](docs/INSTALL.md).

Every core needs a running time service with several sources: chrony
(recommended) or ntpd/ntpsec, not systemd-timesyncd alone (see INSTALL.md).

A fresh install starts in bootstrap mode automatically — check
`journalctl -u dnshived` for the join code, then open
`https://<node-ip>/` and walk through the step-by-step wizard to found
a cluster or join an existing one. No manual config editing needed.

```sh
# Watch the cluster (terminal), once founded; copy /etc/dnshived/tls/cert.pem
# from a core node so the connection is verified against the cluster certificate
dnshived-top -addr <node-ip>:9443 -tls-cert <copy-of-cert.pem> -token-file <path>
```

## Standards

dnshived strictly respects the RFC standards for DHCP, DNS and the other protocols it speaks: strict in what it
sends, tolerant in what it accepts. Every change that touches the wire is checked against them. Behaviour that
differs from an RFC is a bug, unless it is written down in this section. If you find one that is not, please
report it.

Known differences:

- BOOTP clients (requests without a DHCP message type) are not served.
- DHCP replies leave out configured options the client did not ask for, as dnsmasq does.
- A scope set to authoritative acknowledges leases it does not know.
- New option 21 and 33 lines must list address pairs; lines stored earlier are sent unchanged.
- An NS query for an own zone is answered "no data": the cluster has no name server name to give.
- A "no data" answer for a name held outside an own zone carries no SOA record.
- Only the reverse zones of served subnets are answered locally; other private reverse zones are forwarded
  (RFC 6303).
- Resolution failures are cached per question rather than per server, and not at all for client-subnet or
  non-recursive queries.
- A forwarded query advertising more than 1232 bytes has that size lowered, which also changes a signed query.
- While a cluster still serves with dnsmasq, the DHCP relay rewrites the server identifier on the way to it.

## Documentation

- [UPGRADE.md](docs/UPGRADE.md) — upgrading to 0.9.8.13
- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — design constraints, authority model, "why"
- [DESIGN_DECISIONS.md](docs/DESIGN_DECISIONS.md) — "why not Raft?", "why our own servers?", etc.

- [FREEZE.md](docs/FREEZE.md) — the install/upgrade contract: what's frozen, what isn't
- [INSTALL.md](docs/INSTALL.md) — installation and deployment
- [RECOVERY.md](docs/RECOVERY.md) — "if X happens, do this"
- [OPERATIONS.md](docs/OPERATIONS.md) — daily operation, monitoring, troubleshooting
- [SECURITY.md](docs/SECURITY.md) — trust boundaries, TLS, auth, privilege separation
- [COOKBOOK.md](docs/COOKBOOK.md) — tested, copy-pasteable recipes
- [SCOPE_LIFECYCLE.md](docs/SCOPE_LIFECYCLE.md) — how a scope is built/torn down
- [OS_COMPATIBILITY.md](docs/OS_COMPATIBILITY.md) — supported OSes, .deb/.rpm
- [TALK.md](docs/TALK.md) — conference talk outline (engineering trade-offs)

## License

Apache-2.0

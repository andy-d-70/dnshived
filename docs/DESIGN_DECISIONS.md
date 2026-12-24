# Design Decisions

Short answers to questions that come up repeatedly.

## Why our own DHCP and DNS servers?

Up to 0.9.8.11 dnsmasq answered and dnshived only coordinated it. From
0.9.8.12 the relays answer themselves. Scope gates, lease replication,
changes without a restart and thousands of VLANs all needed control
inside the server: when a lease counts as written, what a running server
reloads, and which process may answer at all.

The price is that dnshived now has to get the protocols right itself.
The rule is strict RFC conformance; known differences are listed in the
README. A cluster upgraded from an older release can stay on dnsmasq by
switching `own_servers` off.

## Why not Kea or BIND?

Kea's HA mode requires a shared lease database (PostgreSQL/MySQL). BIND
doesn't do DHCP. Both add dependencies and complexity that don't fit a
small-to-medium network appliance. dnshived has zero external
dependencies.

## Why not Raft for authority?

Mutual exclusion doesn't require distributed consensus. A 2-of-3
witness quorum across three symmetric arbiter instances is simpler,
has fewer failure modes and needs no leader election. Who may serve a
scope is computed by each node and granted by the witnesses.

Data is different. Leases and configuration have to survive the loss of
a node without two versions of the truth, so the data store replicates
them with Raft's safety rules. A store without a leader delays writes;
it does not hand out authority.

## Why three nodes, not N?

Three gives majority quorum (2-of-3) at the minimum node count: any
one node can be lost and the cluster still proves exclusive authority.
All three are symmetric; any single node can serve 100% of scopes.
More than three isn't prohibited, just not needed yet.

## Why a witness?

Two nodes can each have majority quorum (2/3) without seeing each
other. Without a witness, both serve: dual active. Exclusive,
HMAC-signed tokens, granted only on 2-of-3 agreement across all three
arbiter instances, close this gap with no extra infrastructure.

## Why our own data store?

The first releases had none: a JSON file was the whole state. Leases of
thousands of scopes, large DNS zones and changes that must not be lost
outgrew that. The store is written in Go with the standard library only,
runs inside the dnshived processes and needs nothing installed or
administered.

## Why still a JSON config file?

JSON is readable, diffable and parseable without external libraries. The
files are written on every core next to the database and are used
whenever the database is behind or does not agree, so a node can always
be read and repaired with a text editor. Normal changes go through the
web UI, which stages a candidate and applies it on commit (scope changes
hot-reload, a few cluster-wide fields need a restart, warned about before
commit). Hand-editing still works and needs a daemon restart.

## Why silence over availability?

A 15-second DNS/DHCP outage is invisible to clients (cached records,
DHCP lease renewal timers). A 15-second dual-active window can hand
out conflicting IP addresses, corrupt ARP tables and break Dante audio
streams. The recoverable failure mode is silence; the catastrophic one
is contradiction.

## Why operator-approved rebalancing, not automatic?

A scope moves between nodes without a restart, but a returning
preferred node holds instead of immediately reclaiming a scope a peer
already serves, until the operator approves the rebalance. Automatic
reclaim-on-return risks a flap storm; the operator decides timing,
dnshived executes it without disruption.

## Why stdlib-only Go?

Zero dependencies means zero supply-chain risk, zero version conflicts
and a single static binary that runs on any Linux system. The core
module builds with `CGO_ENABLED=0 go build`. The DNS relay is a
separate module so its two `golang.org/x` dependencies never reach the
core.

## Node identity colors

Every UI marks which node is which with one consistent color per role,
kept separate from health colors (ok/warn/crit) so the two are never
confused: core-1 red, core-2 blue, core-3 black (white in
`dnshived-top`), probe hosts green.

- `cmd/dnshived-web`: `--core-1`/`--core-2`/`--core-3`/`--worker-probe`
  CSS properties in `layout.go`, applied via `.node-core-N` and
  `roleClass()`; values differ per theme but keep their hue.
- `cmd/dnshived-top`: `cNodeA`/`cNodeB`/`cNodeC`, the plain (3x) ANSI
  colors, not the bright (9x) ones health status uses; applied via
  `nodeIdentityColor(role)`.

## Network plane and authority plane

Two planes, deliberately separate:

- **Network plane**, built once at startup and left running: VLAN
  interfaces, node IPs, the consolidated keepalived instance, the
  relays, rendered configs. Its invariant
  is "this node is physically able to serve the scope". The DHCP gate
  is part of it and closed by default.
- **Authority plane**, changed on failover, rebalance or operator
  action: who may serve (the predicate), VRRP priority (where the VIP
  lives), DHCP gate open/closed. Its invariant is "this node should
  serve the scope right now".

Losing authority never tears down the network plane, so a failover is
a VRRP-priority write plus a gate flip, not infrastructure
construction.

```
Inputs (cluster state, FSM, leases, fencing)
  │
  ▼
scopeServeAllowed()        "May this node own the scope?"
  │                         Pure function. No I/O. No timers.
  ▼
EvaluateAntiFlap()         "Should ownership change now?"
  │                         Policy. Resets on instability.
  ▼
DesiredAuthority           { Serve: bool, Reason: string }
  │
  ├── control / execution boundary ──────────────
  ▼
ApplyDesiredAuthority()    "Make reality match the decision."
  ├── VRRP priority        (keepalived moves the VIP)
  └── DHCP gate: close the OLD owner, THEN open the NEW owner
```

A node is READY for a scope once the interface exists, the node IP is
assigned, VRRP is operational, the gate is closed, the config is
rendered and validated, and the helper is reachable.

## Why a gate for DHCP

VIP ownership alone does not make DHCP exclusive. A DHCP server bound
to a VLAN interface answers broadcast `DHCPDISCOVER`s on that segment
whether or not it holds the VIP; VRRP only controls unicast delivery to
an address. Reproduced in a lab: two servers, one VIP, two offers.

Exclusivity therefore comes from one gate per scope on every node that
must not answer. The gate is inside `dnshived-dhcp-relay`: it refuses to
forward on the scope's VLAN until the relay has been authorized for that
scope with a current witness token, and it closes again on revoke or
when the authorization's deadline passes.

- Closing the old owner before opening the new one produces a short
  silent window, never a dual-answer window, because each node's gate
  is its own local default. Opening first would be a code mistake, not
  something the gate itself prevents, so the order is a frozen rule
  (`docs/FREEZE.md`).
- Opening or closing the gate is a message over the relay's local
  socket, with no firewall rule involved.
- With its own DHCP server the gate sits in the same process as the
  server: a closed gate means no answer is built or sent.

DNS needs no gate: a duplicate or stale DNS answer is not a safety
violation, so `dnshived-dnsrelay` answers active-active on every node.

## Lease state on failover

A new owner without the old owner's leases would offer different
addresses to known clients. Leases are therefore replicated in the data
store, and the server sends a reply only after the lease is written. It
checks an address for another user before offering it; `dhcp_no_ping` is
an optional per-scope setting for networks that prefer speed over that
check. A cluster still serving with dnsmasq shadows leases between the
cores instead (`internal/leasesync`).

## A stopped daemon's gates run out by themselves

Stopping or restarting `dnshived`, or a crash, leaves the relay's gates
as they are; each closes at its own deadline. Until 0.9.8.12 the unit
closed every gate on any stop (`ExecStopPost`), which gave every routine
restart of the current owner a 15-20 s gap without making anything
safer: the other cores keep their grant for this core until it expires,
so none of them can serve the scope before then anyway.

What keeps it safe is the deadline itself: the moment fewer than a
majority of the cores still hold a witness grant for this core (with
three cores: the second-latest expiry), minus a 3 s margin, and minus how far the relay's clock runs
behind the arbiters. The relay measures that lag from the tokens' grant
times (a token granted "in the future" by its clock means its clock is
behind) and keeps the largest lag of the last 20 s. So a gate closes
before the arbiters' own expiry even with a wrong clock and no daemon
left, and silence still wins over contradiction. A daemon back before
the deadline renews and the scope never stops answering.
`dnshived --emergency-close-gates` closes every gate at once.

**Total node death** (power loss, kernel panic) needs nothing: the dead
node's DHCP is gone with it. The survivor takes over once the dead node's witness token expires
(~15 s), the same bound as for any node that goes silent. Faster
failover for confirmed-dead nodes would need real external fencing
(hypervisor/IPMI); "nobody can reach it" is the same signal a partition
produces, so it is not used.

## Probe hosts: clients, report-only, pulled

- **Client, not cluster peer.** A probe host reads config through the
  normal API like `dnshived-web`. As a peer it would be counted as a
  voter whenever unreachable and could turn a healthy 2-of-3 quorum
  into a false "quorum lost".
- **Report-only.** A probe finding never reaches `internal/agent`: no
  gate action, no VRRP input. Most probe-only findings are network-path
  problems that moving a scope cannot fix, and acting on a less-trusted
  external signal would be a second decision path.
- **Pulled.** Each probe host runs its own probing loop and exposes a
  read-only API; `dnshived-web`/`dnshived-top` poll it like any node.

## Why a host-driven orphan sweep, not just config-diff decommission

`DecommissionRemovedScopes` diffs `known-scopes.json` against the
config, so it only knows about scopes this node itself built and later
lost from config. Interfaces left over from before a rebuild, never
recorded there, are invisible to it.

A second, independent sweep compares what is actually on the host
(interfaces under the `Platform.Workers` trunks, and `dnshived-dnsmasq@*`
units left from older releases) with what `cluster.json` says should exist,
and removes the rest. It runs on every `CheckPlaneHealth` tick, on
every commit, and when a scope beacon loses a peer. `Platform.Mgmt` is
never touched. See `docs/COOKBOOK.md`, "Host-driven orphan sweep".

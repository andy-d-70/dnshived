# Architecture

## Problem statement

Professional AV networks and VLAN-heavy environments need reliable DNS
and DHCP. Standard approaches (a single server, or two with
failover scripts) fail under network partitions: when two DHCP servers
both believe they are authoritative, they hand out conflicting leases,
and the corruption can take hours to resolve.

dnshived makes dual-active operation structurally impossible, not just
unlikely.

## Design constraints

1. **Safety dominates availability.** A brief DNS/DHCP outage (15 s) is
   invisible to clients; a brief dual-active window is catastrophic.
   The system always chooses silence over contradiction.
2. **Authority must be continuously demonstrated.** Serving is re-earned
   every reconciliation tick by passing all safety checks.
3. **Evidence-based trust.** Every decision uses currently observable
   evidence: quorum, lease validity, fencing watermarks, witness tokens.
4. **Zero external dependencies.** Static binaries, stdlib-only Go core,
   no database server, no message queue, no external coordination
   service. The DHCP server, the DNS server and the data store are part
   of dnshived.
5. **Authority is computed, not voted.** Given the same configuration and
   cluster state, every node computes the same authority decisions
   independently. Replicating data (below) never decides who may serve.

## Cluster topology

```
┌───────────┐     ┌───────────┐     ┌───────────┐
│  core-1   │─────│  core-2   │─────│  core-3   │
│ dhcp relay│     │ dhcp relay│     │ dhcp relay│
│ dns relay │     │ dns relay │     │ dns relay │
│ data store│     │ data store│     │ data store│
│ keepalived│     │ keepalived│     │ keepalived│
│ arbiter   │     │ arbiter   │     │ arbiter   │
│ web UI    │     │ web UI    │     │ web UI    │
└─────┬─────┘     └─────┬─────┘     └─────┬─────┘
      └──── management VIP (3-way VRRP) ───┘
          optional: probe host(s), API clients only
```

Three symmetric nodes; any single one can serve 100% of scopes. Every
node builds every configured scope's VLAN interface.

- **DHCP:** `dnshived-dhcp-relay` listens on each scope's VLAN and answers
  with a DHCP server of its own. A reply is sent only after its lease is
  written durably. Each scope is a gate inside the relay, closed by
  default. The daemon opens it with the
  node's witness tokens over a local socket, and the relay closes it
  again when the authorization's deadline passes, so a daemon that stops
  renewing loses its scopes by itself.
- **DNS:** `dnshived-dnsrelay` answers on every node (active-active, no
  gate: DNS cannot dual-conflict the way DHCP can). It answers the
  cluster's own names, lease names and reverse zones itself and forwards
  the rest to the configured resolvers.
- **Witness:** every node runs an arbiter instance; a scope's witness
  token needs 2-of-3 agreement, so no single node is a point of failure.

## The authority predicate

```
scopeServeAllowed(AuthorityInputs) → (allowed, reason)
```

Five checks, evaluated in order:

| Check | What it verifies |
|-------|-----------------|
| Stable | FSM is STABLE (quorum) |
| Owned | the deterministic map assigns this scope to this node |
| Leased | valid lease, not within the safety margin |
| Unfenced | own fencing token ≥ cluster watermark |
| Witnessed | arbiter-granted exclusive token held |

All five must pass; if any fails, the scope's DHCP gate closes
immediately. The function is pure (no mutexes, no I/O) and the same one
is used by the reconcile loop, the tests, the API
(`/api/v1/authority/<scope>`) and the "Why?" drilldown in
`dnshived-top`.

## Network plane and authority plane

The network plane (VLAN interfaces, node IPs, keepalived, relays)
is built once and left running. Authority changes are
a VRRP-priority write (where the VIP lives) plus a DHCP gate flip, never
infrastructure construction or teardown. Details and reasoning:
`docs/DESIGN_DECISIONS.md`.

## Reconciliation loop

Every 5 seconds, and immediately on any peer reachability change, each
node:

1. collects cluster state (quorum, peer visibility, FSM state),
2. computes desired ownership,
3. evaluates the predicate per scope,
4. applies the result: VRRP priority, then the DHCP gate (close the old
   owner before opening the new one).

The loop is convergent: the same inputs give the same output, and
transient failures resolve on the next tick.

## Data and replication

dnshived has its own store, one replica per core, for the configuration,
pending changes, templates, the shelf and the DHCP leases.
Writes follow Raft's safety rules (`internal/dnsrepl`): one leader per
term, and a record is committed only when a majority of the cores holds
it. Without a majority nothing new is committed.

- **Configuration.** `cluster.json` and its parts are still written on
  every core and are used whenever the database is behind or does not
  agree. An upgraded cluster moves into the database by itself once every
  core runs the same version, a backup password is set and nothing is
  pending; until then the files are the source.
- **Leases.** Kept in the replicated store, so a new owner of a scope
  knows them.
- **DNS records.** A separate DNS store for large record sets exists and
  is optional. Until a cluster is switched over to it, records come from
  the configuration.
- **Web interface documents** (users, unstaged DNS edits and others) are
  copied between the web instances on their own.

A cluster upgraded from a release with dnsmasq keeps serving with it
until every core can take over, then switches to its own servers
(`own_servers`); see `docs/UPGRADE.md`.

## Config changes

`dnshived-web` stages a change as a candidate on every node; a commit
applies it. Edits of DNS records are first kept as drafts and staged
together. Scope changes hot-reload without a restart; a few
cluster-wide fields need a restart, which the web UI warns about before
commit and performs one node at a time. A hand-edited `cluster.json`
needs a daemon restart. See `docs/SCOPE_LIFECYCLE.md`.

## Privilege separation

```
dnshived (controller)
    │  JSON over a Unix socket
    ▼
dnshived-helper (root)
    ├── interfaces:   create/delete-interface (+ the scope's DHCP gate)
    ├── DHCP gate:    set/get-dhcp-gate, dhcp-gate-dump
    ├── keepalived:   ensure/reload-keepalived, get-vrrp-state, vrrp-dump
    ├── relays:       restart/reload/stop-relay, -dnsrelay
    ├── dnsmasq:      restart/reload-core-dhcp, -core-dns (only while a
    │                 cluster still serves with dnsmasq)
    ├── mgmt VIP:     ensure/reload/restart/stop-mgmt-keepalived
    └── operator:     restart-daemon, restart-web, journal-tail, add-scopes
```

The controller never runs `ip`, `systemctl` or `nft` itself. The helper
validates scope-taking commands against its allowlist, executes and
logs. Founded clusters use the helper by default. Full command table:
`docs/SECURITY.md`.

## Fencing

When a node loses quorum, its fencing watermark advances. Even after
regaining quorum it cannot serve until its epoch catches up, so a node
returning from a partition never serves with stale state.

## Database self-check

The DNS store, the lease store and the configuration journal check themselves.
Every 5 minutes each core asks every other core for the fingerprint of its copy
at the same revision; a difference counts when it is seen again 30 seconds
later. Every hour each core compares its rows with their hashes and reads its
snapshot and log files again. A failure shows on the dashboard (**Database
check** and the warnings), in the log and in notifications. Nothing is repaired
or removed automatically. The audit log is not part of this check.

## A core cut off from the others

- A core keeps its scopes while it answers the others, directly or over a scope network. If it is only heard
  broadcasting on the management network for the fail grace, and no core that does answer reaches it either, it
  no longer counts and the majority takes its scopes.
- A core that reaches no peer but reaches its external targets may serve alone. Before it opens a scope, and every
  few seconds while it does, it asks on that scope's network whether another cluster server answers DHCP. The
  question is sent and read on a packet socket by the helper, so a packet filter between the cores does not hide
  the answer. Heard: it leaves the scope to the other server. It serves again after 10, 20 or 30 seconds of
  silence (core-1, core-2, core-3), so cores that all yielded do not return together. Scopes without a dynamic
  pool do not answer such a question. A host on that network could forge an answer and so keep a lone core
  from serving it; such a host can equally run a DHCP server of its own.
- In a cluster of three or more cores a lone core serves only what it was already serving: the others may be a
  majority that changed the configuration without it, and a network they disabled would look abandoned. The list is
  kept on disk (`lone-kept.json`), so a core restarting alone takes its own networks back. A network another server
  is heard on leaves the list. `dnshived --force-standalone` takes everything over when the others are gone for good.
- API tokens do not travel with the configuration. The configuration journal keeps their names, roles, expiry and a
  keyed hash of each added and revoked one, never a value: a core that was away refuses the removed ones, accepts the
  new ones and reports that its own file differs. A revoked token stays revoked, until the cluster key changes: the hashes are made with it. A change that cannot be written is retried and reported. Cores read from each other with a
  login derived from the cluster key when none of their own tokens is left. The backup password is only compared.
- A lone core waits 10 seconds before it takes a network back, so that a majority taking it over is heard first. It
  opens a scope only on an answer at most 7 seconds old.
- The replicated stores (DNS, leases, configuration journal) reach a core over its scope network address while its
  management address does not answer.
- A core that is refused a scope takes the lowest VRRP priority for it, so the address stays with the core that
  answers.
- A rebalance approval moves ownership for five minutes after a core first sees it.

Limits that remain:

- If only the address heartbeat (VRRP) is blocked between cores, both ends hold the address until it returns.
  One core still hands out leases; names are answered by either. The health report says so.
- If every core loses the management network and all broadcast and multicast to every other core at once, while
  each still reaches its clients, no core can know whether the others are alive. A network can then be served
  twice for a short time. Stopping instead would turn that failure into a full outage.
- A second machine started with a core's identity and address (a cloned virtual machine) is not reported. It
  does not serve networks while the original holds them, but the duplicate address disturbs the original.
- After two of three cores were away, the survivor can release networks a few seconds before the returning cores
  serve them.

## Witness protocol

Two nodes can each have quorum (2/3) without seeing each other. Each
scope therefore also needs an exclusive, HMAC-signed witness token,
granted only on 2-of-3 agreement across the three arbiter instances.
The grants need no leader election and no replicated log.

In a two-core cluster both cores are needed for that agreement. When one of
them dies, the survivor closes its own scopes after a few seconds and opens
all of them again, alone, once the other has been unreachable for 30 seconds.
Expect about a minute without DHCP on those networks. The wait is
deliberate: it keeps a short network interruption between the two cores from
turning into both of them serving the same scope. Three cores do not have
this gap. A daemon restart is not affected: a permission already held lasts
until it expires.

## Management VIP

A separate, static-priority, 3-way VRRP instance gives operators one
stable address for the web UI: core-3 preferred (110), then core-1
(100), core-2 (90). No gate, no witness; it is not a scope. The web UI
is also reachable directly on every node. A browser logs in once and
holds a signed session cookie (idle timeout, 12 hours at most); the
signing key is replicated with the users, so a VIP move needs no
re-login. Scripts may use HTTP Basic.

## Coordination plane

`internal/coordplane` lets `dnshived-web` post a config change once to
one node, which relays a per-node document to each peer (PSK-HMAC
signed) and returns one combined result. Opt-in via
`WebConfig.CoordinatorNode`; without it, the web UI pushes to every
node directly. See `docs/SECURITY.md`.

## Probe hosts

**A probe host is optional.** The cluster serves DHCP and DNS completely
without one, and no serving decision depends on it. It is worth adding
because the cores can only report what they believe they are doing, while a
probe host sees the networks as a client does. A host running
`dnshived-probe` adds checks of every scope's real DHCP and DNS from outside
the cluster, the list of VLANs heard on its trunk, a scope created from a
VLAN's DHCP offer, and the client search. Probe hosts are API clients, not
cluster members; see `docs/DESIGN_DECISIONS.md`.

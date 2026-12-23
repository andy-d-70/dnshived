# Installation

How to get a release, build it, and install it on your own hosts, with
`install.sh` or by hand. Helper scripts are listed in `tools/README.md`.

## Tested platforms

| OS | Status |
|---|---|
| Debian 12+ | Primary target, tested |
| CentOS Stream 9 / Rocky Linux 9 | Tested, `.rpm` package |
| Ubuntu 24.04 / 26.04 | Builds and runs from source; no packaged `.deb` of its own yet |

See `docs/OS_COMPATIBILITY.md` for per-OS details (SELinux, AppArmor,
gotchas).

## Packages needed

**To build:**
- Debian/Ubuntu: `debhelper` (≥13), `golang-go` ≥1.24
- RHEL-family: `golang` ≥1.24, `rpm-build`
- Ubuntu 24.04's `golang-go` is only 1.22: install Go 1.24+ from
  [go.dev/dl](https://go.dev/dl/) there.
- The DNS relay module needs Go 1.26 (with `GOTOOLCHAIN=auto` Go downloads it).
- Go 1.24 builds the rest, but Go 1.24 and older no longer get security fixes; use 1.26.12,
  a current 1.27 or newer (see [SECURITY.md](SECURITY.md)).

**To run** (installed automatically as package dependencies):
- `systemd`, `iproute2` (`iproute` on RHEL-family), `adduser`
  (`shadow-utils` on RHEL-family): always required.
- `keepalived`: needed only on a core node, not on a probe-only host.
  `nftables`: recommended on a core node. The DHCP gate no longer uses
  it; it is needed only to remove the table a 0.9.8.5 install left
  behind when upgrading.
- dnsmasq is not needed: dnshived answers DHCP and DNS itself (cluster
  setting `own_servers`, on in a new cluster). A cluster upgraded from
  0.9.8.11 or older switches it on by itself once every core is upgraded
  and has copied the leases; dnsmasq stops then. If you switch
  `own_servers` off again it stays off, and every core (also one that
  joins) needs `dnsmasq-base` (`dnsmasq` on RHEL-family). Use `dnsmasq-base`, not `dnsmasq`: the full
  package enables its own `dnsmasq.service`, which takes port 53.
- Dependencies are only pulled in by `apt install ../dnshived*.deb` or
  `dnf install`. A plain `dpkg -i`/`rpm -i` skips them;
  `dnshived-preflight` runs at install time and reports anything
  missing, and stops a conflicting `dnsmasq.service`.

**Time synchronisation (required on every core and probe host):**
- Run chrony (recommended) or ntpd/ntpsec with at least three time
  sources. The cores compare times with each other: DHCP lease times,
  the permissions the cores grant each other to serve a scope, the logs
  and the audit log.
- systemd-timesyncd is not enough: it follows a single server and checks
  it at most every 34 minutes.
- Debian/Ubuntu: `apt install chrony` (it replaces systemd-timesyncd).
  CentOS Stream and Rocky Linux run chrony by default.
- Check with `chronyc tracking` (`Leap status : Normal`) or
  `timedatectl` (`System clock synchronized: yes`).

## Install with the script

On Debian, Ubuntu or a RHEL-family host:

```sh
sudo apt install -y git      # or: sudo dnf install -y git
sudo git clone https://github.com/andy-d-70/dnshived.git /opt/dnshived   # must be this path
sudo /opt/dnshived/install.sh
```

The script installs what the build needs, downloads the Go toolchain the
releases are built with (checked against its checksum, kept in
`/var/cache/dnshived-build`), builds the package from the newest release,
installs it and checks that the services run. It ends with `RUNNING`, or
with an error that says why. On a new node it then shows the code for the
first login; continue with "Configuration".

It needs internet access to the package mirrors, github.com, go.dev and
proxy.golang.org, directly or through an HTTP proxy (it asks on a first
install; `--setup proxy` asks again).

On a terminal the script then offers three optional things, each off unless
you say yes, and each asked only while it is not set up yet. A no is
remembered; `sudo /opt/dnshived/install.sh --dns-store`, `--syslog` or `--snmp`
sets one up later (the last two also change it), without updating anything:

- **DNS store.** Creates `/etc/dnshived/dns-store.enable` on a core. The store
  is a database for bulk DNS data; switching it on only starts it, your records
  move at a separate, guarded step. The daemon needs one restart.
- **Syslog.** Forwards the log of every dnshived program to a syslog server
  (host, port, UDP or TCP) through an rsyslog drop-in. It offers to install
  rsyslog when it is missing.
- **SNMP.** Installs and configures net-snmp read only, for one source address
  or network: version 3 (user, authentication and privacy password) or 2c (a
  community). Passwords are read without echo, written only to the root-only
  `/etc/snmp/snmpd.conf` inside a marked block, and never appear on a command
  line or in the install log. The original file is kept as
  `snmpd.conf.dnshived-orig`. The host firewall is not changed: open UDP 161
  yourself if you need it.

**Update:** run `sudo /opt/dnshived/install.sh` again. It lists newer
releases and installs the one you pick, after writing a copy of
configuration and data to `/var/backups/dnshived`. That copy holds the
node's keys and is readable by root only. In a cluster, update one node at
a time and wait until it is stable again. Without questions:
`install.sh --non-interactive --version v<release>`.

Besides the releases the menu offers the newest development build: the
highest version newer than the installed one on a branch of the git server,
marked as not released and meant for testing. The default answer is the newest release, or staying where you are
when there is no newer release. `install.sh --list` shows every release, subrelease and branch version
with its date, compared with the installed one; `install.sh --branch <name>` installs one
without the menu. Other builds are installed with `--branch`. The menu also lists older releases, marked as a downgrade: choosing one asks you to type `downgrade`, takes the usual copy of the configuration and data, and then installs that version with the current installer. A downgrade is not tested; `--version` and `--branch` still refuse older versions. A first install always takes the newest release. Before it offers anything, the script moves a clone that sits on a branch up to the branch's state on the git server and restarts itself; a clone on a release tag, with local commits or with changed files is left as it is.

Every run is logged in `/var/log/dnshived-install.log`, without the login
code. A failed update can be undone only by installing the earlier package
again and, if needed, restoring the copy by hand.

## Install a release package

Each [release](https://github.com/andy-d-70/dnshived/releases) has a
`.deb` and an `.rpm` attached; no build tools are needed. Download the
one for your host, then:

```sh
sudo apt install ./dnshived_*.deb    # Debian
sudo dnf install ./dnshived-*.rpm    # CentOS Stream / Rocky Linux
```

Continue with "Configuration". To build the packages yourself instead,
follow the next three sections.

## Get the source

```sh
git clone https://github.com/andy-d-70/dnshived.git
cd dnshived
git checkout v0.9.8.12   # latest release
```

`main` is ongoing development past the latest tag. Don't use `v0.9.8`
(pulled) or older tags.

## Build and install: Debian / Ubuntu

```sh
sudo apt install debhelper golang-go   # see the Ubuntu 24.04 note above
make deb
sudo apt install ../dnshived*.deb      # dpkg-buildpackage writes one directory up
```

## Build and install: CentOS Stream / Rocky Linux

```sh
sudo dnf install golang rpm-build
make rpm
sudo dnf install ./rpmbuild/RPMS/*/dnshived-*.rpm
```

On RHEL-family, `sudo`'s `secure_path` excludes `/usr/local/bin`, so call
dnshived tools under sudo with their full path, e.g.
`sudo /usr/local/bin/dnshived-preflight`.

Both packages contain every binary (core daemon, helper, web UI, probe,
both relays). The role a host takes is set by the config it ends up
with (`/etc/dnshived/cluster.json` for a core node,
`/etc/dnshived/probe.json` for a probe host), not by what is installed.

## Interface names: trunk1, trunk2, mgmt

Operating systems name the same network card differently (`ens19` on
Debian, `eth1` on an older CentOS, `enp6s0` on bare metal). A cluster
therefore uses its own neutral names, the interface aliases:

- `trunk1`, `trunk2`, ... for the trunks that carry the scope VLANs, numbered
  in the order they were picked in the setup wizard;
- `mgmt` for the management interface.

Scopes and settings only use these names (a scope sits on `trunk1`, VLAN
104). Every core maps each alias to its own interface, and so does every
probe host:

| Alias    | core-1 (Debian) | core-3 (CentOS) |
|----------|-----------------|-----------------|
| `mgmt`   | `ens18`         | `eth0`          |
| `trunk1` | `ens19`         | `eth1`          |
| `trunk2` | `ens20`         | `eth2`          |

How a core gets its mapping:

- **Setup.** The founding core maps the aliases to the interfaces picked in
  the wizard. For every other core the wizard finds its interfaces by a
  short broadcast on each trunk (the interface that hears it is the one on
  the same network). A trunk where nothing was heard gets the founding
  core's name, and the wizard says so.
- **Join or replace.** The same broadcast match runs against the new core.
- **Sharing.** Each core shares its own mapping with the others through
  the configuration journal, so every core and the web interface know all
  of them.

Where it is shown: the topology view lists each core's interfaces as
`trunk1 · ens19` and `mgmt: mgmt · ens18`, and the VLAN interfaces under
the core's own names (`eth1.104` on core-3). A core that cannot find the
interface behind an alias reports it on the Overview ("trunk1 is eth1 on
this core, but there is no interface eth1"); the scopes of that trunk
cannot be built on that core until the mapping is right.

Where it is stored: `platform.worker_overrides` and
`platform.mgmt_overrides` in `/etc/dnshived/cluster.json`, one entry per
core role. To correct a core's own mapping, change its own role's entry
on that core and restart `dnshived` there; the others take it over from
the journal. A probe host keeps its mapping in `interface_map` in
`/etc/dnshived/probe.json` (it starts with the names of the core that
adopted it; restart `dnshived-probe` after a change).

Clusters set up before aliases keep their names (for example `ens19`);
those work exactly as before, with the same per-core mapping where a core
names an interface differently. Scopes imported into a cluster with
aliases from an older export are moved to the alias that one of the
cores maps to the old name (the same on every core).

## Host network: trunk interfaces

The trunk parents (the interfaces that carry the scope VLANs, without an
address of their own) are the admin's to prepare; dnshived does not
change the host's network manager.

- **No DHCP client or network manager on a trunk parent.** On
  NetworkManager hosts (RHEL-family default) an unconfigured interface
  gets an automatic "Wired connection" DHCP profile that retries forever
  and resets the interface's settings. Mark the trunks and their VLAN
  interfaces unmanaged (example for trunks `eth1` and `eth2`):
  ```sh
  printf '[keyfile]\nunmanaged-devices=interface-name:eth1;interface-name:eth1.*;interface-name:eth2;interface-name:eth2.*\n' \
    | sudo tee /etc/NetworkManager/conf.d/90-dnshived-trunks.conf
  sudo nmcli general reload
  sudo ip link set eth1 up && sudo ip link set eth2 up
  ```
  NetworkManager takes an interface down when it releases it, so bring
  the trunks up again right away (dnshived also does it at its next
  start). Do this before the node joins, or expect a short VLAN outage
  on that node.
- **Reverse-path filtering off on trunk parents.** Peer beacons arrive
  on an address-less trunk with a source routed via management, and
  `rp_filter` 1 or 2 drops them. Debian 13 and the RHEL family switch it
  on by default.

  *What dnshived does:* every few seconds the daemon checks its trunk
  parents and has the helper set `rp_filter` back to `0` on a trunk
  without an IPv4 address. This repairs it after anything that applies the
  host's sysctl settings again (a package upgrade, `sysctl --system`); the
  daemon log says so (`[TOPOBEACON:RPFILTER]`). No sysctl file is needed
  for this.

  *What you must do:* `net.ipv4.conf.all.rp_filter` must be `0`. The
  kernel uses the higher of `all` and the interface value, and dnshived
  does not change host-wide settings:
  ```sh
  printf 'net.ipv4.conf.all.rp_filter = 0\n' \
    | sudo tee /etc/sysctl.d/90-dnshived-trunks.conf
  sudo sysctl -p /etc/sysctl.d/90-dnshived-trunks.conf
  ```
  A trunk that also has an IPv4 address (an untagged scope on it) is not
  changed either: set `net.ipv4.conf.<trunk>.rp_filter = 0` in the same
  file. If a trunk stays filtered, the Overview names the setting
  ("TRUNK PATH: ... hears no beacon from any peer on ... (...)").

- **ARP table limits (set by the package).** A core keeps an ARP entry
  on every scope network for each other core and the probe host (about 3
  per scope), plus the clients it talks to. Linux allows 1024 entries by
  default (`net.ipv4.neigh.default.gc_thresh3`), which runs out at about
  340 scopes: the kernel logs "neighbor table overflow", the VRRP
  messages between the cores fail and clients may not be reached. The
  package therefore installs `/usr/lib/sysctl.d/90-dnshived-neigh.conf`
  (4096 / 8192 / 16384 entries, enough for about 3000 scopes) and applies
  it on installation; the system applies it again at every boot. To use
  other values, put a file with the same name into `/etc/sysctl.d`; it
  replaces the package's file. If the table still comes close to its
  limit, the Overview reports it ("ARP table holds ... of at most ...").
  Check: `sysctl net.ipv4.neigh.default.gc_thresh3` prints `16384`.

- **Disk pressure on the Overview (optional).** The Telemetry card shows
  Linux's pressure figures ("IO wait"). The RHEL family builds them but
  usually leaves them off; the card then shows "–". To switch them on, add
  `psi=1` to the kernel command line and reboot:
  ```sh
  sudo grubby --update-kernel=ALL --args=psi=1
  ```
  Check: `cat /proc/pressure/io` prints a line starting with `some`.

Check: `nmcli -t -f DEVICE,STATE dev` lists the trunks as `unmanaged`,
and `cat /proc/sys/net/ipv4/conf/all/rp_filter` and `.../conf/eth1/rp_filter`
print `0`.

Reachability targets: a core pings the cluster's `reach_targets` (or the
default gateway) through an unprivileged ICMP socket. Debian 13 and RHEL
10 allow that for every group by default; check that
`cat /proc/sys/net/ipv4/ping_group_range` prints `0	2147483647` (or a
range that holds the `dnshived` group). Without it a core whose peers
have all failed never serves DHCP alone.

## Configuration

A fresh install starts in bootstrap mode; no manual `cluster.json`
editing is needed.

1. **Get the join code.** Every fresh host prints one to the journal on
   first start, valid for either role:
   ```sh
   journalctl -u dnshived | grep "join code"
   # [BOOTSTRAP:READY] join code: XXXX-XXXX-XXXX-XXXX (the same code for a core role and for a probe role)
   ```
   This proves console access to that host and is required even for the
   first node.
2. Open `https://<node-ip>/` (self-signed, the browser will warn) or
   `http://<node-ip>/`, enter the join code and follow the wizard to
   found a new cluster or join an existing one.
3. **Save the credentials shown on the final page**; they are shown
   once: the web UI admin login, and a read-only API token (named
   `monitoring`) for `dnshived-top`/`dnshived-status`.

For a scripted setup instead, see `cluster.json.example` and validate
before deploying:

```sh
dnshived --check-config --config /etc/dnshived/cluster.json
```

## Verification

A founded cluster uses self-signed TLS and token auth, so
`dnshived-top`/`dnshived-status` need `-tls -tls-skip-verify` and a
token, or a `~/.dnshived/rc` (mode `0600`, see `docs/SECURITY.md`,
"API authentication"):

```sh
mkdir -p ~/.dnshived && cat > ~/.dnshived/rc <<EOF
addr=<node-ip>:9443
tls=true
tls_skip_verify=true
token=<the monitoring token from step 3>
EOF
chmod 600 ~/.dnshived/rc

dnshived-status -v 1          # cluster health
dnshived-status --watch       # live dashboard
dnshived-top                  # interactive console (one address is enough)
```

## Uninstall

Installed with the script:

```sh
sudo /opt/dnshived/install.sh --uninstall           # asks before deleting anything
sudo /opt/dnshived/install.sh --uninstall --purge   # deletes configuration, data and the clone
```

Encrypted backups in `/var/lib/dnshived/backups` stay in both cases.
The commands below do the same by hand.

On a core of a running cluster, uninstall one node at a time: its scopes
move to the other cores once it stops. To put a new host in its place, see
[RECOVERY.md](RECOVERY.md).

Debian:

```sh
sudo apt remove dnshived    # stops every dnshived service, keeps configuration and data
sudo apt purge dnshived     # also deletes configuration, data, keys, leases and logs
```

Purge keeps the encrypted backups in `/var/lib/dnshived/backups`, if
there are any; delete them with `sudo rm -rf /var/lib/dnshived` once you
no longer need them.

In 0.9.8.11 and older, the `.deb` leaves services running and purge
leaves the data behind. Upgrade to 0.9.8.12 or newer before removing
it. If it is already removed, stop what is left with
`sudo systemctl stop 'dnshived*.service'`, then install the newer
package and purge it.

CentOS Stream / Rocky Linux:

```sh
sudo dnf remove dnshived    # stops and disables every dnshived service, keeps configuration and data
```

RPM has no purge. To delete configuration, data (including backups),
keys, leases and logs:

```sh
sudo rm -rf /etc/dnshived /var/log/dnshived /var/lib/dnshived /var/lib/dnshived-*
```

Both keep the service users, the dependencies (`keepalived`, `nftables`
and, where installed, `dnsmasq`) and the host settings you made yourself (see "Host network:
trunk interfaces"). VLAN interfaces that were created stay until the
next reboot.


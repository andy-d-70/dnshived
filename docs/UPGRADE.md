# Upgrading to 0.9.8.13

From 0.9.8.12 there is nothing to do by hand: upgrade one node at a time and
wait until the cluster is stable before the next one.

While the cores run different versions, a change of API tokens or of the
backup password is recorded for absent cores only after the last one is
updated; the health report says so.

Coming from an older release, also read the notes for 0.9.8.12 below.

# Upgrading to 0.9.8.12

Upgrade one node at a time and wait until the cluster is stable before the
next one. DNS and DHCP keep being served by the other nodes.

With the install script, from the git clone in `/opt/dnshived`:

```bash
sudo ./install.sh
```

With a release package: `sudo apt install ./dnshived_<version>_amd64.deb`
or `sudo dnf install ./dnshived-<version>.x86_64.rpm`.

Two things happen after the **last** core is upgraded.

## 1. The configuration moves into the database

The web interface shows a banner while this is waiting.

It needs a backup password, because an encrypted backup is made on every
core first:

1. Open **Maintenance**, tab **Backup**.
2. Enter an **encryption password** and press **Save**. A weak password is
   refused.
3. Open **Pending** and **commit**. Saving alone only stages the change.

Keep the password in a safe place. Without it the backups cannot be
restored.

Configuration changes wait while the move runs. If a check fails, the
configuration files stay in use and the banner says why.

## 2. dnsmasq is switched off

The cluster switches to its own DHCP and DNS servers by itself: each core
copies dnsmasq's leases while dnsmasq still serves, then `own_servers` is
turned on and dnsmasq stops. Clients keep their addresses.

It waits while a core is older or unreachable, while changes are staged, or
while a scope cannot be answered by the new server. The log says which:

```bash
journalctl -u dnshived | grep -E 'OWNSERVERS|LEASESTORE|DNSMASQ'
```

Check afterwards, on every node:

```bash
systemctl list-units '*dnsmasq*'                            # nothing
systemctl is-active dnshived-dhcp-relay dnshived-dnsrelay   # active
```

To keep dnsmasq, switch `own_servers` off again. It then stays off.

## Going back to 0.9.8.11

Not tested on a running cluster. 0.9.8.11 reads the configuration written by
0.9.8.12 and ignores the new settings. It serves with dnsmasq, so
`dnsmasq-base` (`dnsmasq` on RHEL-family) must be installed.

## Which interface is "trunk1"?

`trunk1` is the cluster's name for a worker interface. Each node maps it to
a network card of its own. On a node that has scopes:

```bash
ip -br link show type vlan
```

In a line such as `name@ens19`, the part after `@` is the network card.

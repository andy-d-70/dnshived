# dnshived RPM spec for RHEL/CentOS/Rocky, mirroring debian/rules and the
# .deb maintainer scripts. One package with every daemon; each starts in
# bootstrap mode, so keepalived/nftables are Recommends, not Requires (a
# probe-only host needs neither); dnsmasq is only Suggested.
#
# Scriptlets use plain systemctl calls rather than the systemd RPM macros.
#
# Version/Release come from tools/rpm-version.sh: a ~dev-N changelog entry
# becomes Release 0.devN.<hash> (sorts before a release), a release entry
# Release 1, both plus the dist tag.

%global core_binaries dnshived dnshived-helper dnshived-web dnshived-web-helper dnshived-top dnshived-status dnshived-validate dnshived-dhcp-probe dnshived-dhcp-relay dnshived-dhcp-lease-hook dnshived-dnsrelay-render dnshived-preflight
%global probe_binaries dnshived-probe dnshived-probe-helper

# Fallback for hosts without systemd-rpm-macros; never overrides a defined
# value.
%{!?_unitdir: %global _unitdir /usr/lib/systemd/system}
%{!?_tmpfilesdir: %global _tmpfilesdir /usr/lib/tmpfiles.d}
%{!?_sysctldir: %global _sysctldir /usr/lib/sysctl.d}

# The Go binaries are built with -s -w, so there is no debug info for
# find-debuginfo to extract.
%global debug_package %{nil}
# Binaries report the same version string as the .deb (VERSION-N+HASH);
# the Makefile passes it in.
%{!?full_version: %global full_version %{version}-%{release}}

Name:           dnshived
Version:        %{?rpm_version}%{!?rpm_version:0.0.0}
Release:        %{?rpm_release}%{!?rpm_release:1}%{?dist}
Summary:        Clustered DNS/DHCP reliability appliance
License:        Apache-2.0
Group:          System Environment/Daemons
Packager:       Andreas Dunkl <andreas@dunkl.net>
URL:            https://github.com/andy-d-70/dnshived
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  golang >= 1.24
Requires:       systemd, shadow-utils, iproute
Recommends:     keepalived, nftables
Suggests:       dnsmasq
# /usr/local/bin is the frozen install path (docs/FREEZE.md Tier 1).
%global _prefix /usr/local

%description
dnshived is a lightweight, deterministic HA DNS/DHCP platform for
VLAN-heavy networks, AV/IoT environments, and SMB datacenters.

Every core node is symmetric (core-1/core-2/core-3); ownership is
gated by a five-part safety predicate (quorum, authoritative desired
state, valid lease, unfenced token, arbiter-granted witness) so a
scope is never served by two nodes at once. The same package installs
on every node, including probe hosts — real role is set purely by
which config file ends up written (/etc/dnshived/cluster.json for a
core role, /etc/dnshived/probe.json for a probe), never by which
binaries happen to be present. keepalived/nftables are Recommends,
not hard Requires, since a probe-only node never needs them. dnsmasq
is only needed until an upgraded cluster has switched to its own
servers, or where own_servers is switched off.

Includes the privileged helper (dnshived-helper), the standalone
operator web UI (dnshived-web), the interactive console
(dnshived-top), a Nagios-compatible monitor (dnshived-status), the
invariant validation framework (dnshived-validate), a DHCP
dual-active detector (dnshived-dhcp-probe), a BOOTP/DHCP relay agent
(dnshived-dhcp-relay), a DNS relay (dnshived-dnsrelay), and the probe host
itself (dnshived-probe + its privileged companion
dnshived-probe-helper) — none of the non-always-on units start by
default, all are opt-in/config-driven, matching the .deb's identical
enablement policy.

Every bootstrap-capable daemon (dnshived, dnshived-helper,
dnshived-probe, dnshived-probe-helper) is enabled and started on a
fresh install, sitting in its own independent, unauthenticated
bootstrap mode until something configures it. Configuring one role
(writing cluster.json OR probe.json) stops and disables whichever
OTHER role's daemon pair is now irrelevant on this same host — a
node can never simultaneously believe it's both a core role and a
probe.

%prep
%setup -q

%build
# The core module has no dependencies and builds offline; dnshived-dnsrelay
# is its own module (cmd/dnshived-dnsrelay/go.mod), built in a second step.
export CGO_ENABLED=0
mkdir -p builds
for b in %{core_binaries} %{probe_binaries}; do
    go build -trimpath -ldflags "-s -w -X main.version=%{full_version}" -o builds/$b ./cmd/$b
done
( cd cmd/dnshived-dnsrelay && go build -trimpath -ldflags "-s -w -X main.version=%{full_version}" -o ../../builds/dnshived-dnsrelay . )

%install
rm -rf %{buildroot}
install -D -m 0644 debian/dnshived.tmpfiles %{buildroot}%{_tmpfilesdir}/dnshived.conf
install -D -m 0644 packaging/sysctl/90-dnshived-neigh.conf %{buildroot}%{_sysctldir}/90-dnshived-neigh.conf
install -D -m 0644 packaging/selinux/dnshived.cil %{buildroot}/usr/share/selinux/packages/dnshived.cil
install -D -m 0644 CHANGELOG.md %{buildroot}%{_datadir}/doc/dnshived/CHANGELOG.md
install -d %{buildroot}%{_prefix}/bin
for b in %{core_binaries} %{probe_binaries} dnshived-dnsrelay; do
    install -m 0755 builds/$b %{buildroot}%{_prefix}/bin/$b
done
install -m 0755 tools/probe-host-vlans.sh %{buildroot}%{_prefix}/bin/probe-host-vlans.sh
install -d %{buildroot}%{_sysconfdir}/dnshived
install -m 0644 cluster.json.example %{buildroot}%{_sysconfdir}/dnshived/cluster.json.example
install -m 0644 cmd/dnshived-dnsrelay/dnsrelay.json.example %{buildroot}%{_sysconfdir}/dnshived/dnsrelay.json.example

install -d %{buildroot}%{_unitdir}
for u in dnshived.service dnshived-helper.service dnshived-web.service \
         dnshived-web-helper.service dnshived-keepalived.service \
         dnshived-keepalived-mgmt.service dnshived-dnsmasq@.service \
         dnshived-dhcp-relay.service dnshived-dnsrelay.service \
         dnshived-probe.service dnshived-probe-helper.service \
         dnshived-probe-vlans@.service; do
    install -m 0644 packaging/systemd/$u %{buildroot}%{_unitdir}/$u
done

%pre
getent group dnshived >/dev/null || groupadd -r dnshived
getent passwd dnshived >/dev/null || \
    useradd -r -g dnshived -d /var/lib/dnshived -s /sbin/nologin \
            -c "dnshived cluster daemon" dnshived
getent group dnshived-relay >/dev/null || groupadd -r dnshived-relay
getent passwd dnshived-relay >/dev/null || \
    useradd -r -g dnshived-relay -d /nonexistent -M -s /sbin/nologin \
            -c "dnshived relay" dnshived-relay
usermod -aG dnshived-relay dnshived
getent group dnshived-dnsrelay >/dev/null || groupadd -r dnshived-dnsrelay
getent passwd dnshived-dnsrelay >/dev/null || \
    useradd -r -g dnshived-dnsrelay -d /nonexistent -M -s /sbin/nologin \
            -c "dnshived DNS relay" dnshived-dnsrelay
usermod -aG dnshived-dnsrelay dnshived
# dnshived-relay became dnshived-dhcp-relay.
if [ "$1" -ge 2 ]; then
    if [ -d /run/systemd/system ] && [ -e /usr/lib/systemd/system/dnshived-relay.service ]; then
        mkdir -p /run/dnshived-rename
        systemctl is-enabled -q dnshived-relay.service && touch /run/dnshived-rename/enabled
        systemctl is-active -q dnshived-relay.service && touch /run/dnshived-rename/active
        systemctl stop dnshived-relay.service >/dev/null 2>&1 || :
        systemctl disable dnshived-relay.service >/dev/null 2>&1 || :
    fi
fi
# The running daemon may start the new DNS relay unit while the upgrade is still under way.
chmod 0644 /etc/dnshived/dnsrelay.json /var/lib/dnshived/dnstable-files.bin /var/lib/dnshived/dnstable.bin 2>/dev/null || :
exit 0

%post
mkdir -p /etc/dnshived /var/lib/dnshived /var/log/dnshived
chown dnshived:dnshived /var/lib/dnshived /var/log/dnshived
# The DNS relay runs as its own user and reads the table of local names in here.
chmod o+x /var/lib/dnshived
systemd-tmpfiles --create %{_tmpfilesdir}/dnshived.conf || :
# ARP table limits for many scopes; by name, so a file of the same name in /etc/sysctl.d wins.
neigh_applied=no
for s in /usr/lib/systemd/systemd-sysctl /lib/systemd/systemd-sysctl; do
    if [ -x "$s" ] && "$s" 90-dnshived-neigh.conf >/dev/null 2>&1; then
        neigh_applied=yes
        break
    fi
done
[ "$neigh_applied" = yes ] || sysctl -q -p /usr/lib/sysctl.d/90-dnshived-neigh.conf >/dev/null 2>&1 || :

# Services that are not restarted here get the unit's out-of-memory score on their running processes.
for u in dnshived-keepalived.service dnshived-keepalived-mgmt.service dnshived-dnsrelay.service \
        dnshived-dnsmasq@core-dhcp.service dnshived-dnsmasq@core-dns.service; do
    cg=$(systemctl show -p ControlGroup --value "$u" 2>/dev/null) || continue
    [ -n "$cg" ] && [ -r "/sys/fs/cgroup$cg/cgroup.procs" ] || continue
    for p in $(cat "/sys/fs/cgroup$cg/cgroup.procs" 2>/dev/null); do
        echo -900 2>/dev/null >"/proc/$p/oom_score_adj" || :
    done
done

# Raise the open-file limit of a keepalived that is already running (its unit now allows more); no restart.
if command -v prlimit >/dev/null 2>&1; then
    for p in $(systemctl show -p ControlGroup --value dnshived-keepalived.service 2>/dev/null | xargs -r -I{} cat /sys/fs/cgroup{}/cgroup.procs 2>/dev/null); do
        prlimit --pid "$p" --nofile=65536:65536 >/dev/null 2>&1 || :
    done
fi

# A fresh install does not seed cluster.json (the node boots into
# bootstrap mode); cluster.json.example ships as schema reference.
# probe.json is written only by dnshived-probe-helper.
chown dnshived:dnshived /etc/dnshived
chmod 0755 /etc/dnshived
chown dnshived:dnshived /etc/dnshived/cluster.json 2>/dev/null || true
chmod 0640 /etc/dnshived/cluster.json 2>/dev/null || true

# Environment checks before anything starts. RPM scriptlets do not abort
# on a failing command, so the result is checked explicitly.
if ! %{_prefix}/bin/dnshived-preflight; then
    echo "dnshived-preflight failed — see above for details" >&2
    exit 1
fi

# SELinux: persistent fcontext rules for the files the daemon renders
# under /var/lib/dnshived. A dnsmasq_t/keepalived_t domain started by
# systemd cannot read files labelled var_lib_t (no AVC is logged), so
# restorecon relabels what exists; new files are labelled at creation.
if command -v semanage >/dev/null 2>&1 && command -v restorecon >/dev/null 2>&1; then
    semanage fcontext -a -t etc_t "/var/lib/dnshived/keepalived.*\.conf" 2>/dev/null || :
    semanage fcontext -a -t dnsmasq_etc_t "/var/lib/dnshived/dnsmasq-.*\.conf" 2>/dev/null || :
    semanage fcontext -a -t dnsmasq_etc_t "/var/lib/dnshived/reservations-.*\.conf" 2>/dev/null || :
    semanage fcontext -a -t dnsmasq_lease_t "/var/lib/dnshived/leases-.*" 2>/dev/null || :
    semanage fcontext -a -t dnsmasq_var_log_t "/var/lib/dnshived/dnsmasq-.*\.log" 2>/dev/null || :
    restorecon -R /var/lib/dnshived/ >/dev/null 2>&1 || :
fi

# SELinux: lets dnsmasq's lease script reach the daemon. Loaded before the
# daemon restarts below, so that it creates its socket with the new type.
if command -v semodule >/dev/null 2>&1; then
    semodule -X 200 -i /usr/share/selinux/packages/dnshived.cil ||
        echo "dnshived: SELinux module not loaded; DHCP client names will not resolve while SELinux is enforcing" >&2
fi

systemctl daemon-reload >/dev/null 2>&1 || :

if [ "$1" -eq 1 ]; then
    # Fresh install: enable and start the four always-on units. Every other
    # unit is started by the daemon or an operator, never at boot.
    systemctl enable --now dnshived-helper.service >/dev/null 2>&1 || :
    systemctl enable --now dnshived.service >/dev/null 2>&1 || :
    systemctl enable --now dnshived-probe-helper.service >/dev/null 2>&1 || :
    systemctl enable --now dnshived-probe.service >/dev/null 2>&1 || :
elif [ "$1" -ge 2 ]; then
    # Upgrade: one ordered restart of dnshived and dnshived-helper
    # (dnshived.service Requires= the helper; two independent restarts race on
    # the DHCP gate). The probe pair restarts independently. Ownership moves
    # to dnshived only while dnshived is stopped (a running pre-0.9.8.4 root
    # daemon would keep creating root-owned files); the lease socket an old
    # root daemon left in the sticky /run/dnshived would block the new one.
    if systemctl is-active --quiet dnshived.service; then
        systemctl stop dnshived.service >/dev/null 2>&1 || :
        chown -R dnshived:dnshived /etc/dnshived /var/lib/dnshived
        chgrp dnshived-relay /etc/dnshived/relay.json 2>/dev/null || :
        rm -f /run/dnshived/dhcp-lease.sock
        systemctl restart dnshived-helper.service >/dev/null 2>&1 || :
        systemctl start dnshived.service >/dev/null 2>&1 || :
    else
        chown -R dnshived:dnshived /etc/dnshived /var/lib/dnshived
        chgrp dnshived-relay /etc/dnshived/relay.json 2>/dev/null || :
        rm -f /run/dnshived/dhcp-lease.sock
        systemctl restart dnshived-helper.service >/dev/null 2>&1 || :
    fi
    # The relay runs as dnshived-relay from this version on; a running relay
    # keeps its old user until it restarts. Track files the old relay left
    # are owned by dnshived, and systemd cannot re-own them on SELinux hosts.
    rm -f /run/dnshived-relay/*.track
    systemctl try-restart dnshived-dhcp-relay.service >/dev/null 2>&1 || :
    # The DNS relay has a user of its own from this version on.
    chmod 0644 /etc/dnshived/dnsrelay.json /var/lib/dnshived/dnstable-files.bin /var/lib/dnshived/dnstable.bin 2>/dev/null || :
    chown -R dnshived-dnsrelay:dnshived-dnsrelay /var/lib/dnshived-dnsrelay 2>/dev/null || :
    systemctl daemon-reload >/dev/null 2>&1 || :
    systemctl try-restart dnshived-dnsrelay.service >/dev/null 2>&1 || :
    # Restart only what is running: a plain restart also starts the
    # probe pair on core nodes, and left a running web UI on the old
    # binary.
    systemctl try-restart dnshived-probe-helper.service >/dev/null 2>&1 || :
    systemctl try-restart dnshived-probe.service >/dev/null 2>&1 || :
    systemctl try-restart dnshived-web.service dnshived-web-helper.service >/dev/null 2>&1 || :
    /usr/local/bin/dnshived --upgrade-note 2>/dev/null || :
fi
exit 0

%posttrans
    if [ -d /run/systemd/system ]; then
        # Stopped on its own: "disable --now" does nothing for a unit whose file is already gone.
        systemctl stop dnshived-relay.service >/dev/null 2>&1 || :
        systemctl disable dnshived-relay.service >/dev/null 2>&1 || :
        systemctl unmask --runtime dnshived-dhcp-relay.service >/dev/null 2>&1 || :
        rm -f /etc/systemd/system/multi-user.target.wants/dnshived-relay.service
        systemctl daemon-reload >/dev/null 2>&1 || :
        [ ! -e /run/dnshived-rename/enabled ] || systemctl enable dnshived-dhcp-relay.service >/dev/null 2>&1 || :
        [ ! -e /run/dnshived-rename/active ] || systemctl start dnshived-dhcp-relay.service >/dev/null 2>&1 || :
        rm -rf /run/dnshived-rename
    fi

%preun
if [ "$1" -eq 0 ]; then
    # Full removal ($1 == 0): stop and disable every unit, including
    # per-scope dnsmasq@ and probe-vlans@ instances, like debian/dnshived.prerm.
    systemctl stop dnshived.service dnshived-helper.service dnshived-web.service \
        dnshived-web-helper.service dnshived-keepalived.service \
        dnshived-keepalived-mgmt.service dnshived-dhcp-relay.service \
        dnshived-dnsrelay.service dnshived-probe.service \
        dnshived-probe-helper.service >/dev/null 2>&1 || :
    systemctl disable dnshived.service dnshived-helper.service dnshived-web.service \
        dnshived-web-helper.service dnshived-keepalived.service \
        dnshived-keepalived-mgmt.service dnshived-dhcp-relay.service \
        dnshived-dnsrelay.service dnshived-probe.service \
        dnshived-probe-helper.service >/dev/null 2>&1 || :
    for pattern in 'dnshived-dnsmasq@*.service' 'dnshived-probe-vlans@*.service'; do
        for unit in $(systemctl list-units --no-legend --plain \
                        "$pattern" 2>/dev/null | awk '{print $1}'); do
            systemctl stop "$unit" >/dev/null 2>&1 || :
            systemctl disable "$unit" >/dev/null 2>&1 || :
        done
    done
    # The VLAN interfaces dnshived created, told apart by their alias; the admin's own have none.
    for alias in /sys/class/net/*/ifalias; do
        [ "$(cat "$alias" 2>/dev/null)" = dnshived ] || continue
        dev=${alias%%/ifalias}
        ip link delete "${dev##*/}" >/dev/null 2>&1 || :
    done
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
# Going back to a release from before the unit was renamed: it does not know this one, which holds the DHCP sockets.
if [ "$1" -ge 1 ] && [ ! -e %{_unitdir}/dnshived-dhcp-relay.service ]; then
    systemctl stop dnshived-dhcp-relay.service >/dev/null 2>&1 || :
    systemctl disable dnshived-dhcp-relay.service >/dev/null 2>&1 || :
    rm -f /etc/systemd/system/multi-user.target.wants/dnshived-dhcp-relay.service
fi
if [ "$1" -eq 0 ] && command -v semodule >/dev/null 2>&1; then
    semodule -X 200 -r dnshived >/dev/null 2>&1 || :
fi
exit 0

%files
%{_tmpfilesdir}/dnshived.conf
%{_sysctldir}/90-dnshived-neigh.conf
/usr/share/selinux/packages/dnshived.cil
%{_prefix}/bin/dnshived
%{_prefix}/bin/dnshived-helper
%{_prefix}/bin/dnshived-web
%{_prefix}/bin/dnshived-web-helper
%{_prefix}/bin/dnshived-top
%{_prefix}/bin/dnshived-status
%{_prefix}/bin/dnshived-validate
%{_prefix}/bin/dnshived-dhcp-probe
%{_prefix}/bin/dnshived-dhcp-relay
%{_prefix}/bin/dnshived-dhcp-lease-hook
%{_prefix}/bin/dnshived-dnsrelay-render
%{_prefix}/bin/dnshived-dnsrelay
%{_prefix}/bin/dnshived-preflight
%{_prefix}/bin/dnshived-probe
%{_prefix}/bin/dnshived-probe-helper
%{_prefix}/bin/probe-host-vlans.sh
%config(noreplace) %{_sysconfdir}/dnshived/cluster.json.example
%config(noreplace) %{_sysconfdir}/dnshived/dnsrelay.json.example
%doc README.md docs/INSTALL.md docs/OS_COMPATIBILITY.md
%{_datadir}/doc/dnshived/CHANGELOG.md
%{_unitdir}/dnshived.service
%{_unitdir}/dnshived-helper.service
%{_unitdir}/dnshived-web.service
%{_unitdir}/dnshived-web-helper.service
%{_unitdir}/dnshived-keepalived.service
%{_unitdir}/dnshived-keepalived-mgmt.service
%{_unitdir}/dnshived-dnsmasq@.service
%{_unitdir}/dnshived-dhcp-relay.service
%{_unitdir}/dnshived-dnsrelay.service
%{_unitdir}/dnshived-probe.service
%{_unitdir}/dnshived-probe-helper.service
%{_unitdir}/dnshived-probe-vlans@.service
%license LICENSE

%changelog
* Tue Sep 29 2026 Andreas Dunkl <andreas@dunkl.net> - %{version}-%{release}
- Merged the dnshived-probe subpackage into this single package —
  every node now installs every daemon (core + probe), starting each
  bootstrap-capable one unconfigured; real role is decided entirely by
  which config file later gets written, not by which package was
  installed. dnsmasq/keepalived/nftables moved from Requires to
  Recommends accordingly.
* Mon Sep 28 2026 Andreas Dunkl <andreas@dunkl.net> - %{version}-%{release}
- First RPM packaging path for RHEL/CentOS/Rocky, mirroring the
  existing .deb (dnshived + dnshived-probe split, identical
  enablement policy, identical postinst/prerm behavior). Closes the
  "no RPM/.deb-equivalent packaging path exists yet" gap documented
  in docs/OS_COMPATIBILITY.md.

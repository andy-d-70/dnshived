#!/usr/bin/env bash
# Install or update dnshived from this git clone on Debian, Ubuntu or a RHEL-family host.
# Ends with running, checked services, or with an error. Safe to run again: configuration
# and data are kept, and an update starts with a copy of them.
#   sudo ./install.sh [options]
#   --non-interactive    ask nothing
#   --setup proxy        ask for the outbound HTTP proxy again
#   --version TAG        switch to this release (not older than the installed one), then install it
#                        (the interactive menu also offers older versions, after a typed confirmation)
#   --list               list every release, subrelease and branch version of the git server, then stop
#   --branch NAME        install the development build on this branch of the git server (newer than the installed one)
#   --uninstall          remove the package; asks before deleting anything else
#   --uninstall --purge  remove package, configuration, data and the clone; encrypted backups stay
set -euo pipefail
umask 022

APP_DIR=/opt/dnshived
ETC_DIR=/etc/dnshived
STATE_DIR=/var/lib/dnshived
BUILD_DIR=/var/cache/dnshived-build
BACKUP_DIR=/var/backups/dnshived
PROXY_ENV=/etc/dnshived-install.env
INSTALL_LOG=/var/log/dnshived-install.log
CODE_FILE=/run/dnshived-bootstrap/otp
KEEP_COPIES=5
SELF_COPY=/run/dnshived-install-self.sh
downgrade=0

# The toolchain releases are built with; distributions ship older ones.
GO_VERSION=1.26.12
GO_SHA256_amd64=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f
GO_SHA256_arm64=f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428

usage="usage: sudo ./install.sh [--non-interactive] [--setup proxy] [--version TAG | --branch NAME | --list] | --dns-store | --syslog | --snmp | --uninstall [--purge]"

die() { echo "ERROR: $*" >&2; exit 1; }
step() { echo; echo "==> $*"; }
yes_no() {   # default yes; without a terminal yes
    local answer
    ((interactive)) || return 0
    read -r -p "$1 [Y/n]: " answer || die "no input"
    [[ -z $answer || $answer == [Yy]* ]]
}
no_yes() {   # default no; without a terminal no
    local answer
    ((interactive)) || return 1
    read -r -p "$1 [y/N]: " answer || die "no input"
    [[ $answer == [Yy]* ]]
}

# a split configuration is a directory, without cluster.json
is_core() { [[ -f $ETC_DIR/cluster.json || -d $ETC_DIR/cluster.json.d ]]; }
configured() { is_core || [[ -f $ETC_DIR/probe.json ]]; }

family() {
    if command -v apt-get >/dev/null; then
        echo deb
    elif command -v dnf >/dev/null; then
        echo rpm
    else
        die "neither apt-get nor dnf found (Debian, Ubuntu or RHEL family only)"
    fi
}

installed_version() {
    local v=
    if [[ $(family) == deb ]]; then
        v=$(dpkg-query -W -f='${db:Status-Status} ${Version}' dnshived 2>/dev/null) || return 0
        [[ $v == "installed "* ]] || return 0
        v=${v#installed }
    else
        v=$(rpm -q --qf '%{VERSION}' dnshived 2>/dev/null) || return 0
    fi
    echo "${v%%+*}"
}

# --- outbound proxy ----------------------------------------------------------
load_proxy() {
    local key value
    [[ -r $PROXY_ENV ]] || return 0
    while IFS='=' read -r key value; do
        case $key in
            http_proxy | https_proxy | no_proxy) export "$key=$value" "${key^^}=$value" ;;
        esac
    done <"$PROXY_ENV"
}

setup_proxy() {
    local url=
    if [[ $setup != proxy ]]; then
        [[ ! -e $PROXY_ENV && -z ${https_proxy-} && -z $(installed_version) ]] || return 0
        no_yes "Does this server reach the internet through an HTTP proxy?" || return 0
    fi
    while true; do
        read -r -p "Proxy, e.g. http://proxy.example.org:3128 (none = no proxy): " url || die "no input"
        [[ $url == none || $url =~ ^http://[^[:space:]]+:[0-9]{1,5}/?$ ]] && break
        echo "as http://host:port or http://user:password@host:port"
    done
    if [[ $url == none ]]; then
        rm -f -- "$PROXY_ENV"
        unset http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY
        return 0
    fi
    (umask 077
     printf 'http_proxy=%s\nhttps_proxy=%s\nno_proxy=localhost,127.0.0.1,::1\n' "$url" "$url" >"$PROXY_ENV")
    chmod 600 "$PROXY_ENV"
    echo "written: $PROXY_ENV"
}

# --- releases ----------------------------------------------------------------
repo() { GIT_TERMINAL_PROMPT=0 git -C "$APP_DIR" "$@"; }

version_gt() { [[ $1 != "$2" && $(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1) == "$1" ]]; }

# release tags that carry this installer, oldest first
release_tags() {
    local tag
    repo tag --list 'v[0-9]*' | { grep -E '^v[0-9]+(\.[0-9]+){2,4}([~-][0-9A-Za-z.]+)?$' || true; } | sed 's/^v//' | sort -V \
        | while read -r tag; do
            if repo cat-file -e "v$tag:install.sh" 2>/dev/null; then echo "v$tag"; fi
        done
}

# list_versions HAVE: every release tag (also subreleases and pre-releases, also those without the installer) and
# every branch with a package version, each compared with the installed version
list_versions() {
    local have=$1 tag ver ref b mark inst
    mark() {
        if [[ -z $have ]]; then echo ""
        elif [[ $1 == "$have" ]]; then echo "installed"
        elif version_gt "$1" "$have"; then echo "newer"
        else echo "older"; fi
    }
    echo "installed: ${have:-nothing}"
    echo "releases:"
    while read -r tag; do
        [[ -n $tag ]] || continue
        inst="installer"
        repo cat-file -e "$tag:install.sh" 2>/dev/null || inst="no installer"
        printf '  %-18s %-9s %s  %s\n' "$tag" "$(mark "${tag#v}")" "$(repo log -1 --format=%cs "$tag^{commit}")" "$inst"
    done < <(repo tag --list 'v[0-9]*' | { grep -E '^v[0-9]+(\.[0-9]+){2,4}([~-][0-9A-Za-z.]+)?$' || true; } | sed 's/^v//' | sort -V | sed 's/^/v/')
    echo "branches (development builds, not released):"
    while read -r ref; do
        b=${ref#refs/remotes/origin/}
        [[ $b != HEAD && $b =~ ^[A-Za-z0-9._/-]+$ ]] || continue
        ver=$(repo show "origin/$b:debian/changelog" 2>/dev/null | sed -n '1s/^dnshived (\([^)]*\)).*/\1/p') || true
        [[ -n $ver ]] || continue
        inst="installer"
        repo cat-file -e "origin/$b:install.sh" 2>/dev/null || inst="no installer"
        printf '  %-28s %-18s %-9s %s  %s\n' "$b" "$ver" "$(mark "$ver")" "$(repo log -1 --format=%cs "origin/$b")" "$inst"
    done < <(repo for-each-ref --sort=-committerdate --format='%(refname)' refs/remotes/origin)
    echo "install one with --version TAG or --branch NAME (only versions newer than the installed one)"
}

# refresh_installer: when the clone is on a branch that has moved on the git server, move it forward and start the
# newer installer, so that the versions it offers and the way it installs are the current ones. A clone on a release
# tag, one with local commits or hand-made changes is left as it is.
refresh_installer() {
    local br
    [[ -z ${DNSHIVED_REFRESHED-} ]] || return 0
    br=$(repo symbolic-ref --quiet --short HEAD) || return 0
    repo fetch --quiet --tags origin "+refs/heads/*:refs/remotes/origin/*" 2>/dev/null || return 0
    repo rev-parse --verify --quiet "origin/$br" >/dev/null || return 0
    [[ $(repo rev-parse HEAD) != "$(repo rev-parse "origin/$br")" ]] || return 0
    repo merge-base --is-ancestor HEAD "origin/$br" || return 0
    if [[ -n $(repo status --porcelain --untracked-files=no) ]]; then
        echo "the installer in $APP_DIR is behind the git server, but files there were changed by hand; not updating it"
        return 0
    fi
    repo merge --quiet --ff-only "origin/$br" || return 0
    echo "updated the installer from the git server ($br); starting it"
    DNSHIVED_REFRESHED=1 exec bash "$APP_DIR/install.sh" ${args[@]+"${args[@]}"}
}

# development builds: branches on the git server that carry this installer and a version newer than HAVE, newest
# first, as "branch version date commit" lines; at most LIMIT (default 5)
dev_builds() {
    local have=$1 limit=${2:-5} all=${3-} ref b ver n=0
    while read -r ref; do
        b=${ref#refs/remotes/origin/}
        [[ $b != HEAD && $b =~ ^[A-Za-z0-9._/-]+$ ]] || continue
        repo cat-file -e "origin/$b:install.sh" 2>/dev/null || continue
        ! repo describe --exact-match --tags "origin/$b" >/dev/null 2>&1 || continue
        ver=$(repo show "origin/$b:debian/changelog" 2>/dev/null | sed -n '1s/^dnshived (\([^)]*\)).*/\1/p')
        [[ -n $ver ]] || continue
        [[ -n $all || -z $have ]] || version_gt "$ver" "$have" || continue
        [[ -z $all || $ver != "$have" ]] || continue
        printf '%s\t%s\t%s\t%s\n' "$b" "$ver" "$(repo log -1 --format=%cs "origin/$b")" "$(repo rev-parse --short "origin/$b")"
        ((++n < limit)) || break
    done < <(repo for-each-ref --sort=-committerdate --format='%(refname)' refs/remotes/origin)
}

# choose_release INSTALLED: sets chosen to a tag or origin/BRANCH, or leaves it empty to stay
choose_release() {
    local have=$1 tags=() newer=() older=() builds=() olderbuilds=() names=() tag ver date commit n choice default line first_older
    chosen= stay=0
    if [[ -n ${want_branch-} ]]; then
        line=$(dev_builds "$have" 1000 | awk -F'\t' -v b="$want_branch" '$1 == b') || true
        [[ -n $line ]] || die "$want_branch: no such branch with an installer and a version newer than the installed one"
        chosen=origin/$want_branch
        return 0
    fi
    mapfile -t tags < <(release_tags)
    if [[ -n $want_version ]]; then
        [[ " ${tags[*]-} " == *" $want_version "* ]] || die "$want_version: no such release with an installer"
        [[ -z $have ]] || ! version_gt "$have" "${want_version#v}" \
            || die "$want_version is older than the installed $have"
        chosen=$want_version
        return 0
    fi
    for tag in ${tags[@]+"${tags[@]}"}; do
        if [[ -z $have ]] || version_gt "${tag#v}" "$have"; then newer=("$tag" "${newer[@]}"); fi
    done
    if [[ -z $have ]]; then
        ((!${#newer[@]})) || chosen=${newer[0]}
        return 0
    fi
    mapfile -t builds < <(dev_builds "$have")
    if ((!interactive)); then
        if ((!${#newer[@]} && !${#builds[@]})); then
            echo "installed: $have - there is no newer release"
            return 0
        fi
        echo "installed: $have"
        ((!${#newer[@]})) || echo "newest release: ${newer[0]} (use --version ${newer[0]})"
        ((!${#builds[@]})) || echo "development builds: use --branch NAME (${builds[0]%%$'\t'*} and others)"
        stay=1
        return 0
    fi
    for tag in ${tags[@]+"${tags[@]}"}; do
        if version_gt "$have" "${tag#v}"; then older=("$tag" "${older[@]}"); fi
    done
    while IFS=$'\t' read -r line ver date commit; do
        [[ -n $line ]] || continue
        if version_gt "$have" "$ver"; then olderbuilds+=("$line"$'\t'"$ver"$'\t'"$date"$'\t'"$commit"); fi
    done < <(dev_builds "$have" 30 all)
    echo "installed: $have"
    if ((${#newer[@]})); then
        echo "newer releases (notes: on the project's GitHub page):"
        for n in "${!newer[@]}"; do echo "  $((n + 1))) ${newer[n]}"; done
        names=("${newer[@]}")
    else
        echo "there is no newer release"
    fi
    if ((${#builds[@]})); then
        echo "development builds (not released, for testing):"
        for line in "${builds[@]}"; do
            names+=("origin/${line%%$'\t'*}")
            IFS=$'\t' read -r tag ver date commit <<<"$line"
            printf '  %d) %s  %s  %s  %s\n' "${#names[@]}" "$tag" "$ver" "$date" "$commit"
        done
    fi
    first_older=${#names[@]}
    if ((${#older[@]} || ${#olderbuilds[@]})); then
        echo "older versions (installing one of these is a downgrade, which is not tested):"
        for tag in ${older[@]+"${older[@]}"}; do
            names+=("$tag")
            printf '  %d) %s\n' "${#names[@]}" "$tag"
        done
        for line in ${olderbuilds[@]+"${olderbuilds[@]}"}; do
            names+=("origin/${line%%$'\t'*}")
            IFS=$'\t' read -r tag ver date commit <<<"$line"
            printf '  %d) %s  %s  %s  %s\n' "${#names[@]}" "$tag" "$ver" "$date" "$commit"
        done
    fi
    echo "  0) stay on the installed one"
    default=0
    ((!${#newer[@]})) || default=1
    while true; do
        read -r -p "Install which one [$default]: " choice || die "no input"
        choice=${choice:-$default}
        [[ $choice =~ ^(0|[1-9][0-9]?)$ ]] && ((choice <= ${#names[@]})) && break
    done
    if ((!choice)); then stay=1; return 0; fi
    chosen=${names[choice - 1]}
    if ((choice > first_older)); then
        echo "${chosen#origin/} is older than the installed $have. The configuration and data of the newer version stay as they are;"
        echo "a version that does not know them may ignore or drop settings. A copy is taken first."
        read -r -p "Type 'downgrade' to continue: " choice || die "no input"
        if [[ $choice != downgrade ]]; then chosen= stay=1; return 0; fi
        downgrade=1
    fi
}

switch_release() {
    local have=$1
    step "Releases"
    if ! command -v git >/dev/null || ! repo rev-parse --verify --quiet HEAD >/dev/null; then
        die "cannot read $APP_DIR with git"
    fi
    if ! repo fetch --quiet --tags origin "+refs/heads/*:refs/remotes/origin/*"; then
        [[ -z $want_version && -z $want_branch ]] || die "cannot get the release list"
        echo "cannot get the release list; continuing with the code in $APP_DIR"
        return 0
    fi
    choose_release "$have"
    if [[ -z $chosen ]]; then
        [[ -n $have ]] || echo "no release with an installer yet; installing the code in $APP_DIR"
        return 0
    fi
    [[ $(repo rev-parse HEAD) != "$(repo rev-parse "$chosen^{commit}")" ]] || return 0
    [[ -z $(repo status --porcelain --untracked-files=no) ]] \
        || die "files in $APP_DIR were changed by hand (see: git -C $APP_DIR status)"
    if ((downgrade)); then
        install -m 0700 "$APP_DIR/install.sh" "$SELF_COPY"
        repo checkout --quiet --detach "$chosen"
        echo "switched to $chosen; continuing with this installer"
        DNSHIVED_SWITCHED=1 DNSHIVED_DOWNGRADE=1 DNSHIVED_SELF=1 exec bash "$SELF_COPY" ${args[@]+"${args[@]}"}
    fi
    repo checkout --quiet --detach "$chosen"
    echo "switched to $chosen; starting its installer"
    DNSHIVED_SWITCHED=1 exec bash "$APP_DIR/install.sh" ${args[@]+"${args[@]}"}
}

# the version the code in APP_DIR builds
tree_version() { sed -n '1s/^dnshived (\([^)]*\)).*/\1/p' "$APP_DIR/debian/changelog"; }

# install only what is new: never the same version again, never an older one
needs_install() {
    local have=$1
    ((!stay)) && { [[ -z $have ]] || version_gt "$(tree_version)" "$have" || { [[ -n ${DNSHIVED_DOWNGRADE-} ]] && [[ $(tree_version) != "$have" ]]; }; }
}

# --- copy before an update ---------------------------------------------------
pre_update_copy() {
    local file rc=0 paths=() p
    for p in "$ETC_DIR" "$STATE_DIR" /var/lib/dnshived-relay /var/lib/dnshived-probe; do
        [[ ! -e $p ]] || paths+=("${p#/}")
    done
    ((${#paths[@]})) || return 0
    step "Copy of configuration and data before the update"
    install -d -m 700 "$BACKUP_DIR"
    file=$BACKUP_DIR/pre-update-$(date +%Y%m%d-%H%M%S).tar.gz
    # tar ends with 1 when a running service writes while it reads
    (umask 077; tar -C / --exclude="${STATE_DIR#/}/backups" -czf "$file" "${paths[@]}") || rc=$?
    ((rc <= 1)) || die "NOT CHANGED: the copy failed"
    echo "written: $file (readable by root only; it holds the node's keys)"
    find "$BACKUP_DIR" -maxdepth 1 -name 'pre-update-*.tar.gz' | sort | head -n -"$KEEP_COPIES" | xargs -r rm -f --
}

# --- software ----------------------------------------------------------------
build_requirements() {
    step "System packages"
    if [[ $(family) == deb ]]; then
        apt-get update -q
        apt-get install -y -q git curl ca-certificates make debhelper dpkg-dev
    else
        dnf install -y git curl ca-certificates make golang rpm-build
    fi
}

time_service() {
    local u
    for u in chrony chronyd ntp ntpsec ntpd; do
        systemctl is-active --quiet "$u" 2>/dev/null && return 0
    done
    step "Time service"
    echo "Every core and probe host needs chrony or ntpd/ntpsec."
    if yes_no "Install chrony now?"; then
        if [[ $(family) == deb ]]; then
            apt-get install -y -q chrony
        else
            dnf install -y chrony
            systemctl enable --now chronyd
        fi
    else
        echo "WARNING: no time service is running"
    fi
}

go_toolchain() {
    local arch sum tar_file
    case $(uname -m) in
        x86_64) arch=amd64 ;;
        aarch64) arch=arm64 ;;
        *) die "no Go toolchain for $(uname -m)" ;;
    esac
    sum=GO_SHA256_$arch
    if [[ ! -x $BUILD_DIR/go$GO_VERSION/bin/go ]]; then
        step "Go $GO_VERSION"
        tar_file=$BUILD_DIR/go$GO_VERSION.linux-$arch.tar.gz
        curl -fsSL --proto '=https' -o "$tar_file" "https://go.dev/dl/go$GO_VERSION.linux-$arch.tar.gz"
        echo "${!sum}  $tar_file" | sha256sum --check --quiet || die "the Go download does not match its checksum"
        rm -rf -- "$BUILD_DIR/go$GO_VERSION" "$BUILD_DIR/go"
        tar -C "$BUILD_DIR" -xzf "$tar_file"
        mv "$BUILD_DIR/go" "$BUILD_DIR/go$GO_VERSION"
        rm -f -- "$tar_file"
    fi
    export PATH=$BUILD_DIR/go$GO_VERSION/bin:$PATH GOTOOLCHAIN=local GOPATH=$BUILD_DIR/gopath GOCACHE=$BUILD_DIR/gocache
}

# sets package to the built file
build_package() {
    local src=$BUILD_DIR/src files=()
    install -d -m 755 "$BUILD_DIR"
    go_toolchain
    step "Build"
    rm -rf -- "$src" "$BUILD_DIR"/dnshived_*
    git clone --quiet "$APP_DIR" "$src"
    git -C "$src" checkout --quiet --detach "$(repo rev-parse HEAD)"
    if [[ $(family) == deb ]]; then
        # -d: the Go toolchain above stands in for the golang-go build dependency
        (cd "$src" && dpkg-buildpackage -us -uc -b -d >"$BUILD_DIR/build.log" 2>&1) \
            || { tail -n 30 "$BUILD_DIR/build.log" >&2; die "NOT CHANGED: the build failed ($BUILD_DIR/build.log)"; }
        files=("$BUILD_DIR"/dnshived_*.deb)
    else
        (make -C "$src" rpm >"$BUILD_DIR/build.log" 2>&1) \
            || { tail -n 30 "$BUILD_DIR/build.log" >&2; die "NOT CHANGED: the build failed ($BUILD_DIR/build.log)"; }
        files=("$src"/rpmbuild/RPMS/*/dnshived-*.rpm)
    fi
    [[ -f ${files[0]} ]] || die "NOT CHANGED: the build made no package"
    package=${files[0]}
}

install_package() {
    local cmd=(apt-get install -y -q)
    [[ -z ${DNSHIVED_DOWNGRADE-} ]] || cmd+=(--allow-downgrades)
    if [[ $(family) != deb ]]; then
        cmd=(dnf install -y)
        [[ -z ${DNSHIVED_DOWNGRADE-} ]] || cmd=(dnf downgrade -y)
    fi
    step "Install $(basename -- "$package")"
    "${cmd[@]}" "$package" || die "NOT RUNNING: the package did not install (see above)"
}

# --- check -------------------------------------------------------------------
expected_units() {
    if is_core; then
        echo dnshived-helper dnshived
    elif [[ -f $ETC_DIR/probe.json ]]; then
        echo dnshived-probe-helper dnshived-probe
    else
        echo dnshived-helper dnshived dnshived-probe-helper dnshived-probe
    fi
}

check_running() {
    local u down i
    step "Check"
    for ((i = 0; i < 30; i++)); do
        down=
        for u in $(expected_units); do
            systemctl is-active --quiet "$u" || down+=" $u"
        done
        [[ -z $down ]] && { configured || [[ -s $CODE_FILE ]]; } && return 0
        sleep 1
    done
    [[ -n $down ]] || die "NOT RUNNING: no code for the first login; see: journalctl -u dnshived"
    die "NOT RUNNING:$down; see: journalctl -u ${down##* }"
}

# Printed outside the logged part: the code must not end up in the log.
show_code() {
    local ip
    ! configured && [[ -r $CODE_FILE ]] || return 0
    ip=$(hostname -I 2>/dev/null | awk '{print $1}') || ip=
    echo
    echo "First login: open https://${ip:-<this host>}/ and enter this code:"
    echo
    echo "    $(tr -d '[:space:]' <"$CODE_FILE")"
    echo
    echo "A core is set up there; a probe host is adopted from the cluster with the same code."
}

# --- uninstall ---------------------------------------------------------------
confirm_delete() {   # --purge means yes, without a terminal means no
    ((purge)) && return 0
    ((interactive)) || return 1
    no_yes "$1"
}

only_a_clone() {
    local changes unpushed
    changes=$(repo status --porcelain --ignored 2>/dev/null) || return 1
    unpushed=$(repo log --branches --not --remotes --oneline 2>/dev/null) || return 1
    [[ -z $changes && -z $unpushed ]]
}

delete_data() {
    if [[ $(family) == deb ]]; then
        apt-get purge -y -q dnshived || true
    fi
    rm -f -- /etc/systemd/system/*.wants/dnshived* /etc/systemd/system/*.requires/dnshived*
    rm -rf -- "$ETC_DIR" /var/log/dnshived /var/lib/dnshived-relay /var/lib/dnshived-dnsrelay \
        /var/lib/dnshived-probe /var/lib/dnshived-helper "$BACKUP_DIR" "$PROXY_ENV"
    if [[ -d $STATE_DIR ]]; then
        find "$STATE_DIR" -mindepth 1 -maxdepth 1 ! -name backups -exec rm -rf {} +
        rmdir "$STATE_DIR/backups" "$STATE_DIR" 2>/dev/null || true
        [[ ! -d $STATE_DIR/backups ]] || echo "encrypted backups kept in $STATE_DIR/backups"
    fi
}

uninstall_all() {
    if configured && ((interactive)); then
        echo "If this core belongs to a running cluster, its scopes move to the other cores."
        no_yes "Remove dnshived from this host?" || die "nothing removed"
    fi
    step "Stop and remove"
    # releases before 0.9.8.11.1 leave services running on removal
    systemctl stop 'dnshived*.service' || die "could not stop the services; nothing removed"
    if [[ -n $(installed_version) ]]; then
        if [[ $(family) == deb ]]; then
            apt-get remove -y -q dnshived
        else
            dnf remove -y dnshived
        fi
    fi
    if confirm_delete "Delete configuration, data, keys, leases and logs (encrypted backups stay)?"; then
        delete_data
        rm -f -- "$INSTALL_LOG"
        echo "deleted"
    else
        echo "kept: $ETC_DIR, $STATE_DIR and the logs"
    fi
    rm -rf -- "$BUILD_DIR"
    systemctl daemon-reload || true

    local app_gone=0
    if confirm_delete "Delete the app folder $APP_DIR?"; then
        if only_a_clone; then
            cd /
            rm -rf -- "$APP_DIR"
            app_gone=1
            echo "deleted"
        else
            echo "kept: $APP_DIR has local changes or files that are not on the git server"
        fi
    fi
    echo
    echo "UNINSTALLED. Not touched: installed packages, service users, host network settings."
    ((app_gone)) || echo "The app folder is still there: $APP_DIR"
}

# --- optional: DNS store, syslog, SNMP ---------------------------------------
# Asked on a terminal only, and only for what is not set up yet. Secrets are read without echo, held in shell
# variables, written to root-only files, and never part of any command line, of this log or of the repository.
DNS_STORE_FILE=${DNS_STORE_FILE:-/etc/dnshived/dns-store.enable}
SYSLOG_DROPIN=${SYSLOG_DROPIN:-/etc/rsyslog.d/50-dnshived-forward.conf}
SNMP_CONF=${SNMP_CONF:-/etc/snmp/snmpd.conf}
DNS_STORE_DECLINED=${DNS_STORE_DECLINED:-$ETC_DIR/install-no-dns-store}
SYSLOG_DECLINED=${SYSLOG_DECLINED:-$ETC_DIR/install-no-syslog}
SNMP_DECLINED=${SNMP_DECLINED:-$ETC_DIR/install-no-snmp}
MARK_BEGIN="# BEGIN dnshived (managed by install.sh)"
MARK_END="# END dnshived"

valid_host() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; }
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (($1 >= 1 && $1 <= 65535)); }
valid_source() { [[ $1 =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]]; }
valid_community() { [[ $1 =~ ^[A-Za-z0-9._@%+-]{8,64}$ ]]; }
valid_snmp_user() { [[ $1 =~ ^[A-Za-z][A-Za-z0-9_-]{2,31}$ ]]; }
valid_snmp_pass() { [[ $1 =~ ^[^[:space:]\"\'#\\]{8,64}$ ]]; }

# replace_block FILE: the lines on stdin become the managed block of FILE, root-only, the old file kept once
replace_block() {
    local file=$1 tmp
    mkdir -p "$(dirname "$file")"
    [[ ! -f $file || -f $file.dnshived-orig ]] || cp -p "$file" "$file.dnshived-orig"
    tmp=$(umask 077; mktemp "$file.XXXXXX")
    if [[ -f $file ]]; then
        sed "/^$MARK_BEGIN\$/,/^$MARK_END\$/d" "$file" >"$tmp"
    fi
    { echo "$MARK_BEGIN"; cat; echo "$MARK_END"; } >>"$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$file"
}

enable_dns_store() {
    mkdir -p "$(dirname "$DNS_STORE_FILE")"
    : >"$DNS_STORE_FILE"
    chmod 644 "$DNS_STORE_FILE"
}

# write_syslog_forward HOST PORT PROTO: every message of a dnshived program goes to the syslog server
write_syslog_forward() {
    local host=$1 port=$2 proto=$3 at='@'
    valid_host "$host" && valid_port "$port" || die "not a valid syslog target"
    [[ $proto == tcp ]] && at='@@'
    mkdir -p "$(dirname "$SYSLOG_DROPIN")"
    (umask 022; printf '%s\n' "# written by install.sh: all dnshived logs to a syslog server" \
        "if \$programname startswith 'dnshived' then ${at}${host}:${port}" "& stop" >"$SYSLOG_DROPIN")
}

# write_snmp_v2c COMMUNITY SOURCE: read-only, from that address or network only
write_snmp_v2c() {
    valid_community "$1" && valid_source "$2" || die "not a valid SNMP community or source"
    printf 'rocommunity %s %s\n' "$1" "$2" | replace_block "$SNMP_CONF"
}

# write_snmp_v3 USER AUTHPASS PRIVPASS SOURCE: a read-only user with authentication and privacy (SHA, AES)
write_snmp_v3() {
    valid_snmp_user "$1" && valid_snmp_pass "$2" && valid_snmp_pass "$3" && valid_source "$4" || die "not a valid SNMPv3 user, password or source"
    { printf 'createUser %s SHA %s AES %s\n' "$1" "$2" "$3"; printf 'rouser %s priv\n' "$1"; } | replace_block "$SNMP_CONF"
}

ask_secret() {   # ask_secret PROMPT VAR: no echo; asked twice
    local a b
    read -r -s -p "$1: " a || die "no input"; echo
    read -r -s -p "Again: " b || die "no input"; echo
    [[ $a == "$b" ]] || return 1
    printf -v "$2" '%s' "$a"
}

ask_dns_store() {
    local force=${1-}
    if ! is_core; then
        [[ -z $force ]] || die "the DNS store runs on a core, and this node is not one"
        return 0
    fi
    if [[ -e $DNS_STORE_FILE ]]; then
        [[ -z $force ]] || echo "The DNS store is switched on already."
        return 0
    fi
    [[ -n $force || ! -e $DNS_STORE_DECLINED ]] || return 0
    echo
    echo "The DNS store is a database for bulk DNS data (zones, hosts, records), off by default."
    echo "Switching it on only starts the store; your records move at a separate, guarded step."
    if [[ -n $force ]] || no_yes "Switch the DNS store on for this core?"; then
        enable_dns_store
        rm -f "$DNS_STORE_DECLINED"
        dns_store_switched=1
        echo "Created $DNS_STORE_FILE."
    else
        declined "$DNS_STORE_DECLINED" --dns-store
    fi
}

restart_for_dns_store() {
    echo
    echo "The DNS store starts with a restart of dnshived. In a cluster, wait until it is stable before the next node."
    if ! yes_no "Restart dnshived now?"; then
        echo "Not restarted. When it suits you: systemctl restart dnshived"
        return 0
    fi
    systemctl restart dnshived || die "NOT RUNNING: dnshived; see: journalctl -u dnshived"
    sleep "${RESTART_SETTLE:-5}"
    systemctl is-active --quiet dnshived || die "NOT RUNNING: dnshived; see: journalctl -u dnshived"
    echo "dnshived restarted."
}

declined() {   # declined FILE OPTION: not asked again
    mkdir -p "$(dirname "$1")"
    : >"$1"
    echo "Not asked again. To set it up later: sudo $APP_DIR/install.sh $2"
}

# ask_syslog [force]: force is --syslog, which asks for the server even if it is set up or was declined
ask_syslog() {
    local host port proto force=${1-}
    [[ -n $force || (! -e $SYSLOG_DROPIN && ! -e $SYSLOG_DECLINED) ]] || return 0
    echo
    if [[ -z $force ]] && ! no_yes "Send all dnshived logs to a syslog server?"; then
        declined "$SYSLOG_DECLINED" --syslog
    else
        read -r -p "Syslog server (host name or address): " host || die "no input"
        read -r -p "Port [514]: " port || die "no input"; port=${port:-514}
        read -r -p "Protocol udp or tcp [udp]: " proto || die "no input"; proto=${proto:-udp}
        if valid_host "$host" && valid_port "$port" && [[ $proto == udp || $proto == tcp ]]; then
            command -v rsyslogd >/dev/null || {
                yes_no "rsyslog is not installed. Install it now?" || { echo "Skipped."; return 0; }
                if [[ $(family) == deb ]]; then apt-get install -y -q rsyslog; else dnf install -y rsyslog; fi
            }
            write_syslog_forward "$host" "$port" "$proto"
            rm -f "$SYSLOG_DECLINED"
            systemctl enable --now rsyslog >/dev/null 2>&1 || true
            systemctl restart rsyslog || echo "WARNING: rsyslog did not restart"
            echo "Logs of every dnshived program now also go to $host:$port ($proto)."
        else
            echo "Not a valid target; skipped. Run the installer again to retry."
        fi
    fi
}

ask_snmp() {
    local ver community source user auth priv force=${1-}
    if [[ -z $force ]]; then
        [[ ! -e $SNMP_DECLINED ]] || return 0
        ! grep -qs "^$MARK_BEGIN\$" "$SNMP_CONF" || return 0
    fi
    echo
    if [[ -z $force ]] && ! no_yes "Enable SNMP so a monitoring system can read this host (net-snmp, read only)?"; then
        declined "$SNMP_DECLINED" --snmp
        return 0
    fi
    read -r -p "SNMP version 2c or 3 [3]: " ver || die "no input"; ver=${ver:-3}
    read -r -p "Allowed source address or network, e.g. 192.0.2.0/24: " source || die "no input"
    valid_source "$source" || { echo "Not a valid source; skipped."; return 0; }
    command -v snmpd >/dev/null || {
        yes_no "snmpd is not installed. Install it now?" || { echo "Skipped."; return 0; }
        if [[ $(family) == deb ]]; then apt-get install -y -q snmpd; else dnf install -y net-snmp; fi
    }
    case $ver in
        2c)
            echo "A community is a shared password sent in clear text; version 3 is the safer choice."
            ask_secret "Community (8 to 64 of letters, digits . _ @ % + -)" community && valid_community "$community" || { echo "Not valid or not equal; skipped."; return 0; }
            write_snmp_v2c "$community" "$source"
            ;;
        3)
            read -r -p "SNMPv3 user name: " user || die "no input"
            valid_snmp_user "$user" || { echo "Not a valid user name; skipped."; return 0; }
            if grep -qs "^rouser $user priv\$" "$SNMP_CONF"; then
                echo "$user exists already, and net-snmp keeps the passwords it first got for a user. Run it again with a new user name; skipped."
                return 0
            fi
            ask_secret "Authentication password (8 to 64 characters, no blanks or quotes)" auth && valid_snmp_pass "$auth" || { echo "Not valid or not equal; skipped."; return 0; }
            ask_secret "Privacy password" priv && valid_snmp_pass "$priv" || { echo "Not valid or not equal; skipped."; return 0; }
            write_snmp_v3 "$user" "$auth" "$priv" "$source"
            ;;
        *) echo "Unknown version; skipped."; return 0 ;;
    esac
    unset community auth priv
    systemctl enable --now snmpd >/dev/null 2>&1 || true
    systemctl restart snmpd || echo "WARNING: snmpd did not restart"
    rm -f "$SNMP_DECLINED"
    echo "SNMP is on for $source. The host firewall is not changed: open UDP 161 yourself if needed."
}

optional_setup() {
    ((interactive)) || return 0
    step "Optional: DNS store, syslog, SNMP"
    dns_store_switched=0
    ask_dns_store
    ask_syslog
    ask_snmp
    if ((dns_store_switched)); then
        restart_for_dns_store
    fi
}

# --- run ---------------------------------------------------------------------
parse_args() {
    uninstall=0 purge=0 interactive=1 list=0 only= setup= want_version= want_branch=
    [[ -t 0 ]] || interactive=0
    while (($#)); do
        case $1 in
            --non-interactive) interactive=0 ;;
            --setup) [[ ${2-} == proxy ]] || die "$usage"; setup=$2; shift ;;
            --list) list=1 ;;
            --dns-store|--syslog|--snmp) [[ -z $only ]] || die "$usage"; only=${1#--} ;;
            --version) [[ ${2-} =~ ^v[0-9][0-9.]*([~-][0-9A-Za-z.]+)?$ ]] || die "$usage"; want_version=$2; shift ;;
            --branch) [[ ${2-} =~ ^[A-Za-z0-9._/-]+$ ]] || die "$usage"; want_branch=$2; shift ;;
            --uninstall) uninstall=1 ;;
            --purge) purge=1 ;;
            *) die "$usage" ;;
        esac
        shift
    done
    ((uninstall || !purge)) || die "$usage"
    [[ -z $want_version || -z $want_branch ]] || die "$usage"
    ((!list || (!uninstall && !purge && !${#want_version} && !${#want_branch}))) || die "$usage"
    [[ -z $only ]] || ((!uninstall && !list && !${#setup} && !${#want_version} && !${#want_branch})) || die "$usage"
}

install_or_update() {
    local have
    stay=0
    [[ -z $setup ]] || ((interactive)) || die "--setup needs a terminal"
    if [[ -n $only ]]; then
        ((interactive)) || die "--$only needs a terminal"
        load_proxy
        case $only in
            dns-store)
                dns_store_switched=0
                ask_dns_store force
                if ((dns_store_switched)); then restart_for_dns_store; fi
                ;;
            *) "ask_$only" force ;;
        esac
        return 0
    fi
    if ((list)); then
        load_proxy
        step "Versions"
        repo fetch --quiet --tags origin "+refs/heads/*:refs/remotes/origin/*" || die "cannot get the release list"
        list_versions "$(installed_version)"
        return 0
    fi
    if [[ -n ${DNSHIVED_SWITCHED-} ]]; then
        load_proxy
        have=$(installed_version)
    else
        setup_proxy
        load_proxy
        build_requirements
        refresh_installer
        have=$(installed_version)
        switch_release "$have"
    fi
    time_service
    if needs_install "$have"; then
        build_package
        if [[ -n $have ]]; then
            if configured && ((interactive)); then
                echo
                echo "In a cluster, update one node at a time and wait until the cluster is stable again."
                yes_no "Update this node now?" || die "NOT CHANGED"
            fi
            pre_update_copy
        fi
        install_package
    fi
    check_running
    optional_setup
    echo
    echo "RUNNING: dnshived $(installed_version)"
}

main() {
    args=("$@")
    parse_args "$@"
    [[ $EUID -eq 0 ]] || die "run with sudo: sudo ./install.sh"
    local src
    src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    [[ $src == "$APP_DIR" || -n ${DNSHIVED_SELF-} ]] || die "the repo must be cloned to $APP_DIR (found: $src)"
    family >/dev/null
    cd "$APP_DIR"

    # everything shown is also kept, readable by root only
    if [[ -z ${DNSHIVED_LOGGING-} ]]; then
        local rc
        (umask 077; : >>"$INSTALL_LOG") && chmod 600 "$INSTALL_LOG" || die "cannot write $INSTALL_LOG"
        echo "--- $(date '+%F %T') install.sh $*" >>"$INSTALL_LOG"
        set +e
        DNSHIVED_LOGGING=1 bash "$APP_DIR/install.sh" "$@" 2>&1 | tee -ia "$INSTALL_LOG"
        rc=${PIPESTATUS[0]}
        set -e
        ((rc == 0 && !uninstall && !list && !${#only})) && show_code
        return "$rc"
    fi

    if ((uninstall)); then
        load_proxy
        uninstall_all
    else
        install_or_update
    fi
}

# one compound command: bash has read it all before a release switch replaces this file
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
    exit
fi

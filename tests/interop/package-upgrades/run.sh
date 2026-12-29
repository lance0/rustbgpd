#!/usr/bin/env bash
# One disposable systemd host, two independent forwarding peers.
# Guest shell variables expand inside the container.
# shellcheck disable=SC2016
set -euo pipefail
assets=$(realpath "${1:?asset directory required}")
distro=${2:-debian12} old=${3:-0.90.4} new=${4:-0.90.5}
cd "$(dirname "$0")"
source peers.sh
source states.sh
out=$(mktemp -d "${TMPDIR:-/tmp}/package-upgrades.XXXXXXXX")
echo "$out"
exec >"$out/run.log" 2>&1
name=upgrade-${out##*.}; name=${name,,}; net=$name-net
cfg=/etc/rustbgpd/config.toml
case $distro in debian*|ubuntu) ext=deb;; *) ext=rpm;; esac
dx() { docker exec "$name" "$@"; }
ctl() { dx systemctl "$@" rustbgpd; }
cleanup() {
    local rc=$?
    set +e
    dx journalctl --no-pager -u rustbgpd >"$out/journal"
    states_stop
    peers_stop || rc=1
    docker rm -f "$name" || rc=1
    docker network rm "$net" || rc=1
    exit "$rc"
}
base=10.$((RANDOM%200+20)).$((RANDOM%256))
docker network create --subnet "$base.0/24" "$net"
trap cleanup EXIT
docker run -d --name "$name" --network "$net" --ip "$base.2" --privileged \
    --cgroupns=private --tmpfs /run --tmpfs /tmp "${IMAGE_PREFIX:-package-upgrades}-$distro" /usr/lib/systemd/systemd
dx timeout 40 sh -c 'until test -S /run/systemd/private; do sleep .1; done; systemctl is-system-running --wait' || dx systemctl --failed
for v in "$old" "$new"; do
    pkg=/var/tmp/$v.$ext
    docker cp "$assets/$v/"*."$ext" "$name:$pkg"
    if [[ $ext == deb ]]; then dx dpkg-deb --extract "$pkg" "/candidate-$v"
    else
        # Leap 15.6 rpm2cpio exits 1 even after writing the complete archive.
        # Verify the RPM independently and require cpio to read through its trailer.
        dx rpm -K --nosignature "$pkg"
        dx sh -ec 'mkdir "$1"; cd "$1"; rpm2cpio "$2" | cpio --quiet -id --no-absolute-filenames' _ "/candidate-$v" "$pkg"
    fi
done
package() {
    local action=install target=/var/tmp/$1.$ext
    case $1 in remove|purge) action=$1; target=rustbgpd;; esac
    case $distro in
        debian*|ubuntu)
            local extra=()
            if [[ $action == install ]]; then extra=(-o 'Dpkg::Options::=--force-confold'); fi
            dx apt-get -y --allow-downgrades "${extra[@]}" "$action" "$target";;
        suse) local extra=(); if [[ $action == install ]]; then extra=(--oldpackage); fi
            dx zypper -n --no-refresh --no-gpg-checks "$action" "${extra[@]}" "$target";;
        *) dx dnf --disablerepo='*' -y "$action" "$target";;
    esac
}
# Keep the extracted CLI available even after package removal.
snapshot() {
    echo "=== $1 ==="
    dx sh -c '
        getent passwd rustbgpd && id rustbgpd || exit 1
        systemctl show -p ActiveState -p UnitFileState -p MainPID -p DropInPaths rustbgpd
        find /etc/rustbgpd /var/lib/rustbgpd /etc/systemd/system/rustbgpd.service.d /usr/bin/rustbgpd /lib/systemd/system/rustbgpd.service -printf "%m %u:%g %p\n" 2>/dev/null
        cli=$(command -v rbgp || echo "$1")
        for mode in plain pre; do
            set --; if [ "$mode" = pre ]; then set -- --pre-upgrade /etc/rustbgpd/config.toml; fi
            timeout 20 "$cli" doctor --output /tmp/doctor.tar.gz "$@"; rc=$?
            echo "doctor $mode=$rc"
            case "$rc" in 0|2) ;; *) exit 1;; esac
            rm -f /tmp/doctor.tar.gz
        done' _ "/candidate-$new/usr/bin/rbgp" >"$out/$1" 2>&1
    case $1 in
        fresh|*-stopped|*-installed|removed|purged|reinstalled)
            grep -qx 'doctor plain=2' "$out/$1"
            grep -qx 'doctor pre=2' "$out/$1";;
        *) grep -qx 'doctor plain=0' "$out/$1"
           grep -qx 'doctor pre=0' "$out/$1";;
    esac
    if [[ $1 != fresh ]]; then
        dx test -f /var/lib/rustbgpd/sentinel
        dx grep -qx 'Environment=LAB=1' /etc/systemd/system/rustbgpd.service.d/lab.conf
        [[ $(dx id -u rustbgpd) == "$uid" ]]
    fi
}
strict() { dx runuser -u rustbgpd -- "$1/usr/bin/rustbgpd" --check --strict "$cfg"; }
unchanged() { dx sh -ec 'test "$(sha256sum < /saved)" = "$(sha256sum < "$1")"' _ "$1"; }
verify() {
    ctl is-active
    dx rbgp health | tee "$out/$1.health" | awk -v v="$2" '$1 == "Version:" && $2 == v { ok=1 } END { exit !ok }'
    peers_ready
    dx rbgp summary
    states_show restarted
    snapshot "$1"
}
prepare() {
    # The API-added test neighbor never returns. Wait for the bounded GR hold.
    local result deadline=$((SECONDS + 45))
    while (( SECONDS < deadline )); do
        if result=$(dx rbgp prepare-restart 2>&1); then echo "$result"; return; fi
        echo "$result"
        [[ $result == *'last start is not finished'* ]] || return 1
        sleep 1
    done
    return 1
}
transition() {
    local from=$1 to=$2 phase=$3 enablement=$4 root=/candidate-$2
    states_set
    states_show
    snapshot "before-$phase"
    strict "$root"
    dx runuser -u rustbgpd -- "$root/usr/bin/rbgp" doctor --pre-upgrade "$cfg" --output /tmp/pre.tar.gz >"$out/$phase.check"
    case $from in 0.88.0|0.89.1) ;; *) prepare;; esac
    peers_mark "$phase-stop"
    ctl stop
    [[ $(ctl is-active || :) == inactive ]]
    dx sh -ec 'test -z "$(find /etc/rustbgpd -name "*commit-confirm-locator.json")"; test ! -e /var/lib/rustbgpd/commit-confirm-journal.json'
    strict "$root"
    snapshot "$phase-stopped"
    package "$to"
    [[ $(ctl is-active || :) == inactive && $(ctl is-enabled || :) == "$enablement" ]]
    unchanged "$cfg"
    [[ $(dx stat -c %a:%U:%G "$cfg") == 600:rustbgpd:rustbgpd ]]
    strict ''
    snapshot "$phase-installed"
    ctl start
    verify "$phase" "$to"
    peers_mark "$phase-ready"
}
package "$old"
snapshot fresh
uid=$(dx id -u rustbgpd)
[[ $(dx stat -c %a:%U:%G "$cfg") == 640:root:rustbgpd ]]
[[ $(dx stat -c %a:%U:%G /etc/rustbgpd) == 750:rustbgpd:rustbgpd ]]
dx sh -ec 'mkdir -p /etc/systemd/system/rustbgpd.service.d; printf "[Service]\nEnvironment=LAB=1\n" >/etc/systemd/system/rustbgpd.service.d/lab.conf; systemctl daemon-reload'
{
    cat <<TOML
[global]
asn = 65000
listen_port = 179
router_id = "$base.2"
runtime_state_dir = "/var/lib/rustbgpd"
ebgp_requires_policy = true
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
[policy.definitions.lab]
default_action = "permit"
[policy]
import_chain = ["lab"]
export_chain = ["lab"]
TOML
    peers_config
    states_config
} | docker exec -i "$name" sh -c 'cat > /etc/rustbgpd/config.toml'
strict ''
peers_start
ctl enable --now
dx touch /var/lib/rustbgpd/sentinel
verify manual "$old"
dx rbgp neighbor "$base.8" add --remote-asn 65008 --description persisted
dx grep -q persisted "$cfg"
[[ $(dx stat -c %a:%U:%G "$cfg") == 600:rustbgpd:rustbgpd ]]
# A later hand edit, including comments that an API rewrite would discard.
dx sh -ec 'echo "# local change" >> /etc/rustbgpd/config.toml'
dx cp -p "$cfg" /saved
transition "$old" "$new" upgrade enabled
ctl disable
transition "$new" "$old" return disabled
# A live replacement must leave both the process and its old version alone.
pid=$(ctl show -P MainPID)
package "$new"
[[ $(ctl show -P MainPID) == "$pid" && $(ctl is-enabled || :) == disabled ]]
dx rustbgpd --version | grep -F "$new"
unchanged "$cfg"
verify live "$old"
ctl enable
peers_mark remove
package remove
snapshot removed
dx test ! -e /usr/bin/rustbgpd
dx test ! -e /etc/systemd/system/multi-user.target.wants/rustbgpd.service
if [[ $ext == deb ]]; then
    unchanged "$cfg"
    package purge
    snapshot purged
else
    unchanged "$cfg.rpmsave"
fi
dx test ! -e "$cfg"
package "$new"
snapshot reinstalled
[[ $(ctl is-enabled || :) == disabled && $(ctl is-active || :) == inactive ]]
if [[ $ext == rpm ]]; then dx mv "$cfg.rpmsave" "$cfg"; else dx cp -p /saved "$cfg"; fi
unchanged "$cfg"
ctl start
verify restored "$new"
peers_mark restored

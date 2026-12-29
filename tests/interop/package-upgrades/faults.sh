#!/usr/bin/env bash
# Usage: NEW=0.90.4 bash faults.sh /absolute/release/root debian12-systemd-image
set -euo pipefail
root=${1:?absolute asset root}; image=${2:?Debian 12 systemd image}; new=${NEW:-0.90.5}
old=0.89.1; cfg=/etc/rustbgpd/config.toml
[[ $root = /* ]]
id=
cleanup() { if [[ $id ]]; then docker rm -f "$id" >/dev/null; id=; fi; }
trap cleanup EXIT
x() { docker exec "$id" "$@"; }
as_user() { docker exec -u rustbgpd "$id" "$@"; }
boot() {
    x timeout 15 sh -c 'until systemctl show-environment >/dev/null 2>&1; do sleep 0.1; done'
    # A settled container can be degraded (e.g. no tty1). systemctl exits 1
    # in that state, so piping it to grep under pipefail also fails.
    local state
    state=$(x timeout 45 systemctl is-system-running --wait) || [[ $state == degraded ]]
}
observe() {
    local mode rc args
    echo "=== $fault: $1 ==="
    x dpkg-query -W rustbgpd; x dpkg --audit; x sha256sum -c /saved.sha
    x systemctl show -p FragmentPath -p MainPID -p ActiveState rustbgpd
    x bash -c 'type -a rbgp rustbgpd'; x /usr/bin/rustbgpd --version
    as_user "${2:-rbgp}" --version
    for mode in normal pre-upgrade; do
        args=(); if [[ $mode == pre-upgrade ]]; then args=(--pre-upgrade "${3:-$cfg}"); fi
        rc=0
        docker exec -u rustbgpd -w "$(as_user mktemp -d)" "$id" "${2:-rbgp}" doctor "${args[@]}" || rc=$?
        echo "doctor $mode exit=$rc"; [[ $rc == 0 || $rc == 2 ]]
    done
}
verify() {
    x systemctl is-active rustbgpd
    health=$(as_user rbgp health); echo "$health"; grep -qE "Version: +${1//./\\.}$" <<<"$health"
    x sha256sum -c /saved.sha
}
supervision() {
    local pid signal result
    verify "$new"
    pid=$(x systemctl show rustbgpd -P MainPID)
    x cp -p "$cfg" /valid.toml
    x sh -c 'echo "[invalid" >> /etc/rustbgpd/config.toml'
    # systemctl only acknowledges signal delivery. The daemon must keep
    # serving the previous configuration after rejecting the file.
    x systemctl reload rustbgpd
    x timeout 20 sh -c 'until rbgp config last-reload | grep -q rejected_no_effect; do sleep .2; done'
    [[ $(x systemctl show rustbgpd -P MainPID) == "$pid" ]]
    as_user rbgp health

    # Give the same bad file a full start window, independent of earlier starts.
    x systemctl reset-failed rustbgpd
    if x systemctl restart rustbgpd; then return 1; fi
    x timeout 50 sh -c 'until systemctl is-failed -q rustbgpd; do sleep .25; done'
    x journalctl --sync
    [[ $(x journalctl -q -o cat UNIT=rustbgpd.service EXIT_CODE=exited EXIT_STATUS=1 | wc -l) == 5 ]]
    x cp -p /valid.toml "$cfg"
    if x systemctl start rustbgpd; then return 1; fi
    x systemctl reset-failed rustbgpd
    x systemctl start rustbgpd
    verify "$new"

    for signal in STOP KILL; do
        pid=$(x systemctl show rustbgpd -P MainPID)
        result=signal
        if [[ $signal == STOP ]]; then result=watchdog; fi
        x kill "-$signal" "$pid"
        # Expand the PID and query systemd inside the guest.
        # shellcheck disable=SC2016
        x timeout 40 sh -c 'until [ "$(systemctl show rustbgpd -P MainPID)" != "$1" ] &&
            systemctl is-active -q rustbgpd; do sleep .2; done' _ "$pid"
        # The new start clears Result. Read PID 1's verdict from the journal.
        x journalctl --sync
        [[ -n $(x journalctl -q -o cat UNIT=rustbgpd.service "UNIT_RESULT=$result") ]]
        verify "$new"
        x curl -fsS http://127.0.0.1:9179/readyz
    done
}
for fault in supervision tarball duplicate disk power rollback; do
    echo "=== $fault: package=$new previous=$old tarball=0.88.0 ==="
    id=$(docker run -d --name "bs-package-$fault-$$" --privileged --cgroupns=private --network none \
        --tmpfs /run --tmpfs /run/lock --tmpfs /mnt:exec,size=384m \
        --mount "type=bind,src=$root/0.88.0/rustbgpd-linux-amd64.tar.gz,dst=/old.tgz,readonly" \
        --mount "type=bind,src=$root/$old/rustbgpd_${old}_amd64.deb,dst=/old.deb,readonly" \
        --mount "type=bind,src=$root/$new/rustbgpd_${new}_amd64.deb,dst=/new.deb,readonly" "$image")
    boot
    if [[ $fault == tarball ]]; then
        x bash -ec 'cd /tmp; tar xzf /old.tgz
            install rustbgpd rbgp rs-config-render birdwatcher-adapter /usr/local/bin/
            install -Dm644 share/man/man1/rbgp.1 /usr/local/share/man/man1/rbgp.1
            install -Dm644 share/man/man8/rustbgpd.8 /usr/local/share/man/man8/rustbgpd.8
            install -Dm644 share/completions/rbgp.bash /usr/share/bash-completion/completions/rbgp
            useradd -r -d /var/lib/rustbgpd -s /usr/sbin/nologin rustbgpd
            install -m644 share/systemd/rustbgpd*.service /etc/systemd/system/
            install -d -o rustbgpd -g rustbgpd /etc/rustbgpd
            rustbgpd --init-config edge >edge; install -m640 -g rustbgpd edge /etc/rustbgpd/config.toml'
    elif [[ $fault == duplicate || $fault == rollback || $fault == supervision ]]; then
        x dpkg -i /new.deb
    else
        x dpkg -i /old.deb
    fi
    if [[ $fault == supervision ]]; then
        # Keep the shipped restart policy and start limit. Shorten only
        # the watchdog interval and avoid writing a core in the lab.
        x mkdir -p /run/systemd/system/rustbgpd.service.d
        x sh -c 'printf "[Service]\nWatchdogSec=12s\nLimitCORE=0\n" >/run/systemd/system/rustbgpd.service.d/test.conf'
        x systemctl daemon-reload
    fi
    if [[ $fault == rollback ]]; then
        x dpkg-deb -x /old.deb /previous
        x install -m640 -g rustbgpd "/previous$cfg" /rollback.toml
        x sed -i '/^\[\[neighbors\]\]/a retain_pre_policy = true' "$cfg"
        as_user rustbgpd --check --strict "$cfg"
    fi
    # Keep the config locally modified so package installs must preserve it
    # even when a release changes the packaged example.
    x sh -c "echo '# local edit' >> $cfg"
    x sh -c "sha256sum $cfg >/saved.sha"
    x systemctl enable --now rustbgpd
    case $fault in
    supervision) supervision ;;
    tarball)
        x dpkg --force-confold -i /new.deb; x test -f "$cfg.dpkg-dist"
        observe shadowed; observe packaged-cli /usr/bin/rbgp; verify 0.88.0
        x bash -ec 'rm /etc/systemd/system/rustbgpd*.service /usr/local/bin/{rustbgpd,rbgp,rs-config-render,birdwatcher-adapter} /usr/local/share/man/man{1/rbgp.1,8/rustbgpd.8}
            systemctl daemon-reload; if systemctl is-enabled --quiet rustbgpd; then systemctl reenable rustbgpd; fi'
        x systemctl show -P FragmentPath rustbgpd | grep -E '^/(usr/)?lib/systemd/system/rustbgpd.service$'
        as_user rustbgpd --check --strict "$cfg"; x systemctl restart rustbgpd; verify "$new" ;;
    duplicate)
        x cp /lib/systemd/system/rustbgpd.service /etc/systemd/system/duplicate.service
        x systemctl daemon-reload
        rc=0; x systemctl start duplicate || rc=$?
        journal=$(x journalctl -u duplicate --no-pager); echo "$journal"
        observe collision; x systemctl stop duplicate; verify "$new"
        [[ $rc != 0 ]]; grep -q 'Address already in use' <<<"$journal" ;;
    disk)
        # Copy /usr/bin into a bounded mount; leave less than one daemon binary free.
        x cp -a /usr/bin/. /mnt/; x mount --bind /mnt /usr/bin
        free=$(x df -B1 --output=avail /mnt | tail -1)
        x fallocate -l "$((free - 40*1024*1024))" /mnt/filler; x df -h /usr/bin
        if unpack=$(x dpkg --unpack /new.deb 2>&1); then exit 1; fi
        echo "$unpack"; grep -qF 'No space left on device' <<<"$unpack"
        observe full; verify "$old"; x rm /mnt/filler; x dpkg --force-confold -i /new.deb
        x systemctl restart rustbgpd; verify "$new" ;;
    power)
        x dpkg --unpack /new.deb; docker kill "$id"; docker start "$id"; boot
        observe reboot; verify "$new"
        x dpkg-query -s rustbgpd | grep -x 'Status: install ok unpacked'
        x dpkg --force-confold --configure rustbgpd; x systemctl restart rustbgpd; verify "$new"
        x dpkg-query -s rustbgpd | grep -x 'Status: install ok installed' ;;
    rollback)
        observe current; observe target /previous/usr/bin/rbgp
        if check=$(as_user /previous/usr/bin/rustbgpd --check --strict "$cfg" 2>&1); then exit 1; fi
        echo "$check"; grep -qF "unknown field \`retain_pre_policy\`" <<<"$check"
        as_user /previous/usr/bin/rustbgpd --check --strict /rollback.toml; observe prepared rbgp /rollback.toml
        as_user rbgp prepare-restart; x systemctl stop rustbgpd; x test ! -e "$cfg.commit-confirm-locator.json"
        x dpkg --force-confold -i /old.deb
        if x systemctl start rustbgpd; then exit 1; fi
        x journalctl -u rustbgpd -n 12 --no-pager; observe rejected; x systemctl stop rustbgpd
        x cp -p /rollback.toml "$cfg"; x cmp "/previous$cfg" "$cfg"; x sh -c "sha256sum $cfg >/saved.sha"
        x systemctl start rustbgpd; verify "$old" ;;
    esac
    cleanup
done

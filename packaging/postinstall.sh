#!/bin/sh
set -e

# A tarball install places units in /etc/systemd/system, which systemd prefers
# over the package unit. Do not remove or rewrite anything here.
unit_dir=${RUSTBGPD_UNIT_DIR:-/etc/systemd/system}
warned=
for unit in rustbgpd.service rustbgpd@.service; do
    if [ -f "$unit_dir/$unit" ]; then
        warned="$warned $unit"
    fi
done
if [ -n "$warned" ]; then
    echo "warning: /etc/systemd/system holds$warned that overrides the package unit;" >&2
    echo "         remove the tarball unit files and /usr/local/bin binaries, then run" >&2
    echo "         systemctl daemon-reload. See docs/how-to/deployment.md," >&2
    echo "         'Switching from a tarball install to the package'." >&2
fi
if [ "${RUSTBGPD_POSTINSTALL_WARN_ONLY:-}" = 1 ]; then
    exit 0
fi

# Pick up the new/changed unit when installing onto a live system.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

# dpkg does not update ownership or mode of an existing directory on upgrade;
# bring an un-overridden /etc/rustbgpd from earlier releases (0750 root:rustbgpd)
# to 0750 rustbgpd:rustbgpd so runtime mutations and commit-confirmed journals
# work after apt/dpkg upgrade, matching RPM. Respect dpkg-statoverride if set.
if [ "$1" = "configure" ] && [ -d /etc/rustbgpd ]; then
    if ! command -v dpkg-statoverride >/dev/null 2>&1 || \
       ! dpkg-statoverride --list /etc/rustbgpd >/dev/null 2>&1; then
        chown rustbgpd:rustbgpd /etc/rustbgpd
        chmod 0750 /etc/rustbgpd
    fi
fi

# deb: `configure <old-version>` on upgrade; rpm: $1 counts installed
# versions, 2 or more on upgrade.
case "$1" in
    configure) upgrade=${2:+yes} ;;
    1) upgrade= ;;
    [0-9]*) upgrade=yes ;;
    *) exit 0 ;; # deb abort-upgrade, abort-remove, ...
esac

active=
if [ -n "$upgrade" ] && [ -d /run/systemd/system ]; then
    active=$(systemctl list-units --plain --no-legend --state=active \
        rustbgpd.service 'rustbgpd@*.service' 2>/dev/null | awk '{ print $1 }')
fi

if [ -n "$active" ]; then
    # Deliberate: the package never restarts a routing daemon.
    echo "rustbgpd upgraded, but these units were not restarted and still run the"
    echo "old binary; restart required to load the new binary. For each unit, check"
    echo "the config it runs, then restart that unit:"
    for unit in $active; do
        # The config is the last argument of the unit's ExecStart.
        config=$(systemctl show -P ExecStart "$unit" 2>/dev/null |
            sed -n 's/.*argv\[\]=\([^;]*\) ;.*/\1/p' | awk '{ print $NF }')
        echo "  $unit:"
        echo "    /usr/bin/rustbgpd --check --strict ${config:-<its config>}"
        echo "    systemctl restart $unit"
    done
    echo "Then check that 'rbgp health' on each unit's API (--addr for a template"
    echo "instance) reports the package version."
elif [ -n "$upgrade" ]; then
    echo "rustbgpd upgraded. It is not running; start it with: systemctl start rustbgpd"
else
    echo "rustbgpd installed. Edit /etc/rustbgpd/config.toml (ASN, router_id,"
    echo "neighbors), then: systemctl enable --now rustbgpd"
fi

exit 0

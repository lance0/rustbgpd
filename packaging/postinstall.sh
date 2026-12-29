#!/bin/sh
set -e

# A tarball install can leave a unit in /etc/systemd/system that systemd
# prefers over the package unit. Warn only when it starts the old binary; the
# file may be a deliberate `systemctl edit --full` copy.
for unit in rustbgpd.service rustbgpd@.service; do
    path="/etc/systemd/system/$unit"
    if [ -f "$path" ] && awk '/^ExecStart[ \t]*=/ { sub(/^[^=]*=[ \t]*[-@:+!]*/, ""); cmd = $1 }
        END { exit cmd != "/usr/local/bin/rustbgpd" }' "$path"; then
        echo "warning: $path from an earlier tarball install still starts /usr/local/bin/rustbgpd." >&2
        echo "         Remove it and run systemctl daemon-reload; see docs/how-to/deployment.md." >&2
    fi
done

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

# A prior deb version or multiple installed RPMs indicate replacement,
# not its direction. The same hook runs on rollback.
case "$1" in
    configure) replaced=${2:+yes} ;;
    1) replaced= ;;
    [0-9]*) replaced=yes ;;
    *) exit 0 ;; # deb abort-upgrade, abort-remove, ...
esac

active=
if [ -n "$replaced" ] && [ -d /run/systemd/system ]; then
    active=$(systemctl list-units --plain --no-legend --state=active \
        rustbgpd.service 'rustbgpd@*.service' 2>/dev/null | awk '{ print $1 }')
fi

if [ -n "$active" ]; then
    # Deliberate: the package never restarts a routing daemon.
    echo "rustbgpd package replaced. These units were not restarted;"
    echo "restart required to load the installed binary. For each unit, check"
    echo "the config it runs, then restart that unit:"
    for unit in $active; do
        # Check the same state directory as ExecStart. A mismatch with
        # the config would otherwise pass --check but prevent a restart.
        args=$(systemctl show -P ExecStart "$unit" 2>/dev/null |
            sed -n 's/.*argv\[\]=\([^;]*\) ;.*/\1/p')
        config=$(printf '%s\n' "$args" | awk '{ print $NF }')
        state=$(printf '%s\n' "$args" | awk '{ for (i=2; i<NF; i++) if ($i=="--runtime-state-dir") print $(i+1) }')
        user=$(systemctl show -P User "$unit" 2>/dev/null || true)
        case "$user" in
            ''|root) check_prefix= ;;
            *) check_prefix="sudo -u $user " ;;
        esac
        echo "  $unit:"
        echo "    ${check_prefix}/usr/bin/rustbgpd --check --strict ${state:+--runtime-state-dir $state }${config:-<its config>}"
        echo "    systemctl restart $unit"
        if [ -n "$state" ]; then
            echo "    ${check_prefix}/usr/bin/rbgp --addr unix://$state/grpc.sock health"
        else
            echo "    Run /usr/bin/rbgp health with --addr set to this unit's API address."
        fi
    done
    echo "If you changed the default socket, use that unit's API address instead."
    echo "Compare each health Version with /usr/bin/rustbgpd --version."
elif [ -n "$replaced" ]; then
    echo "rustbgpd package replaced. It is not running; start it with: systemctl start rustbgpd"
else
    echo "rustbgpd installed. Edit /etc/rustbgpd/config.toml (ASN, router_id,"
    echo "neighbors), then: systemctl enable --now rustbgpd"
fi

exit 0

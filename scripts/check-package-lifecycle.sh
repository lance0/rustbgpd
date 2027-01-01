#!/usr/bin/env bash
# Exercise the native package's maintainer scripts against a running systemd:
# install, start, upgrade, then purge/erase. Asserts that
#   - the daemon's log lines reach journald at their own priority,
#   - an upgrade prints the restart notice and leaves the running daemon
#     (same PID) alone,
#   - removal stops the daemon before its binary goes (ExecStopPost runs
#     cleanly), disables the unit and template instances, and keeps
#     /var/lib/rustbgpd.
#
# Usage (as root, on a host or container booted with systemd):
#   scripts/check-package-lifecycle.sh <old.deb|old.rpm> <new.deb|new.rpm>
#
# Both packages come from scripts/build-packages.sh; the old one only needs
# a lower version. The check changes the host's package and unit state.
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <old-package> <new-package>" >&2
    exit 2
fi
old=$1
new=$2

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

case "$old" in
    *.deb)
        pkg_type=deb
        pkg_install() { dpkg -i "$1"; }
        pkg_remove() { dpkg --purge rustbgpd; }
        ;;
    *.rpm)
        pkg_type=rpm
        pkg_install() { rpm -U --oldpackage "$1"; }
        pkg_remove() { rpm -e rustbgpd; }
        ;;
    *) fail "unknown package type: $old" ;;
esac

[ -d /run/systemd/system ] || fail "systemd is not running"
[ "$(id -u)" -eq 0 ] || fail "run as root"
wants=/etc/systemd/system/multi-user.target.wants
dropin=/etc/systemd/system/rustbgpd.service.d/lifecycle-check.conf
trap 'rm -f "$dropin"' EXIT

echo "== install $old"
out=$(pkg_install "$old" 2>&1) || { echo "$out"; fail "install failed"; }
echo "$out"
grep -q 'rustbgpd installed' <<<"$out" || fail "fresh install printed no install notice"

[ "$(stat -c '%a %U:%G' /etc/rustbgpd)" = "750 rustbgpd:rustbgpd" ] \
    || fail "/etc/rustbgpd permissions after install: $(stat -c '%a %U:%G' /etc/rustbgpd)"
if [ "$pkg_type" = "deb" ]; then
    [ -f /etc/needrestart/conf.d/rustbgpd.conf ] \
        || fail "/etc/needrestart/conf.d/rustbgpd.conf missing after install"
    [ "$(stat -c '%a' /etc/needrestart/conf.d/rustbgpd.conf)" = "644" ] \
        || fail "/etc/needrestart/conf.d/rustbgpd.conf permissions: $(stat -c '%a' /etc/needrestart/conf.d/rustbgpd.conf)"
else
    [ ! -e /etc/needrestart/conf.d/rustbgpd.conf ] \
        || fail "RPM installed /etc/needrestart/conf.d/rustbgpd.conf"
fi

# Debug lines give the priority check a level that journald would otherwise
# store at the default PRIORITY=6.
mkdir -p "$(dirname "$dropin")"
printf '[Service]\nEnvironment=RUST_LOG=debug\n' >"$dropin"
systemctl daemon-reload
# Type=notify: returns once the daemon reports ready.
systemctl enable --now rustbgpd.service
systemctl enable rustbgpd@lifecycle.service
pid=$(systemctl show -P MainPID rustbgpd.service)
[ "$pid" -gt 0 ] || fail "rustbgpd did not start"
invocation=$(systemctl show -P InvocationID rustbgpd.service)
[ -n "$invocation" ] || fail "rustbgpd has no invocation ID"

echo "== journald priority"
journalctl --sync
# This start only: an earlier install on the same host must not satisfy it.
unit_log() {
    journalctl --no-pager -q -o cat _SYSTEMD_INVOCATION_ID="$invocation" "$@"
}
[ -n "$(unit_log -p 7..7)" ] || fail "no daemon line stored at PRIORITY=7 (debug)"
[ -n "$(unit_log -p 6..6)" ] || fail "no daemon line stored at PRIORITY=6 (info)"
# grep reads the whole stream: an early exit could fail journalctl with
# SIGPIPE under pipefail and hide the match.
prefixed=$(unit_log | grep -c '^<[0-7]>' || true)
[ "$prefixed" -eq 0 ] || fail "journald kept a <N> prefix in $prefixed MESSAGE(s)"

echo "== upgrade to $new"
out=$(pkg_install "$new" 2>&1) || { echo "$out"; fail "upgrade failed"; }
echo "$out"
grep -q 'restart required' <<<"$out" || fail "upgrade printed no restart notice"
grep -qx '    systemctl restart rustbgpd.service' <<<"$out" \
    || fail "upgrade notice did not name the running unit"
grep -qF '/usr/bin/rustbgpd --version' <<<"$out" \
    || fail "restart notice did not tell operators how to check the installed binary version"
systemctl is-active --quiet rustbgpd.service || fail "upgrade stopped rustbgpd"
[ "$(systemctl show -P MainPID rustbgpd.service)" = "$pid" ] \
    || fail "upgrade restarted rustbgpd"
[ "$(stat -c '%a %U:%G' /etc/rustbgpd)" = "750 rustbgpd:rustbgpd" ] \
    || fail "/etc/rustbgpd permissions after upgrade: $(stat -c '%a %U:%G' /etc/rustbgpd)"

# Both fixtures contain the same binaries and hooks with different versions.
echo "== return to $old"
out=$(pkg_install "$old" 2>&1) || { echo "$out"; fail "return failed"; }
echo "$out"
if grep -q 'rustbgpd upgraded' <<<"$out"; then
    fail "return reported an upgrade"
fi
grep -q 'restart required' <<<"$out" || fail "return printed no restart notice"
[ "$(systemctl show -P MainPID rustbgpd.service)" = "$pid" ] || fail "return restarted rustbgpd"
pkg_install "$new"

echo "== remove"
pkg_remove
if systemctl is-active --quiet rustbgpd.service; then
    fail "rustbgpd still active after removal"
fi
if kill -0 "$pid" 2>/dev/null; then
    fail "daemon process $pid still running after removal"
fi
# With `-` on ExecStopPost, a missing binary records 203/EXEC without failing
# the unit; verify the release helper actually ran in this invocation's journal.
if systemctl is-failed --quiet rustbgpd.service; then
    fail "rustbgpd stop failed during removal"
fi
journalctl --sync
unit_log | grep -q 'no core-isolation receipt' \
    || fail "rustbgpd ExecStopPost release helper did not run cleanly during removal"
for link in "$wants/rustbgpd.service" "$wants/rustbgpd@lifecycle.service"; do
    if [ -e "$link" ] || [ -L "$link" ]; then
        fail "$link left enabled after removal"
    fi
done
[ ! -e /usr/bin/rustbgpd ] || fail "/usr/bin/rustbgpd left behind"
[ ! -e /etc/needrestart/conf.d/rustbgpd.conf ] \
    || fail "/etc/needrestart/conf.d/rustbgpd.conf left behind after removal"
for dir in /usr/share/rustbgpd /usr/share/doc/rustbgpd; do
    [ ! -e "$dir" ] || fail "$dir left behind after removal"
done
[ -d /var/lib/rustbgpd ] || fail "/var/lib/rustbgpd removed"

echo "PASS: package lifecycle"

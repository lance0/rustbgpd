#!/bin/sh
# The package post-install warning must fire only for regular tarball units.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
run() {
    RUSTBGPD_UNIT_DIR="$1" RUSTBGPD_POSTINSTALL_WARN_ONLY=1 \
        sh packaging/postinstall.sh 1 2>"$root/stderr"
}

mkdir "$root/empty"
run "$root/empty"
! grep -q warning "$root/stderr"

mkdir "$root/regular"
: >"$root/regular/rustbgpd.service"
run "$root/regular"
grep -q 'holds rustbgpd.service' "$root/stderr"

mkdir "$root/masked"
ln -s /dev/null "$root/masked/rustbgpd.service"
run "$root/masked"
! grep -q warning "$root/stderr"

mkdir "$root/dropin"
mkdir "$root/dropin/rustbgpd.service.d"
run "$root/dropin"
! grep -q warning "$root/stderr"

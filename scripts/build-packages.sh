#!/usr/bin/env bash
# Build the rustbgpd .deb and .rpm packages with nfpm.
#
# Usage: scripts/build-packages.sh <staging-dir> <deb-arch> <version> <out-dir> [nfpm-binary]
#
#   staging-dir  the release.yml tarball staging tree: rustbgpd, rbgp,
#                rs-config-render, birdwatcher-adapter at the top level;
#                man pages, completions and snapshot adapters under share/
#                (see "Package binaries" in .github/workflows/release.yml)
#   deb-arch     amd64 | arm64
#   version      package version, no leading v (e.g. 0.63.0 or 1.0.0-rc.1)
#   out-dir      where the .deb/.rpm land
#   nfpm-binary  path to nfpm (default: nfpm on PATH)
#
# The packaged systemd unit and config skeleton are the checked-in
# examples with their paths rewritten for a package install
# (/usr/local/bin -> /usr/bin, /tmp/rustbgpd -> /var/lib/rustbgpd).
# Each rewrite asserts its pattern first so a drifted example fails the
# build instead of silently shipping a broken file.
set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
    echo "usage: $0 <staging-dir> <deb-arch> <version> <out-dir> [nfpm-binary]" >&2
    exit 2
fi

staging=$1
arch=$2
version=$3
outdir=$4
nfpm=${5:-nfpm}

repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"

case "$arch" in
    amd64|arm64) ;;
    *) echo "error: deb-arch must be amd64 or arm64, got '$arch'" >&2; exit 2 ;;
esac

for f in rustbgpd rbgp rs-config-render birdwatcher-adapter \
         share/man/man1/rbgp.1 share/man/man8/rustbgpd.8 \
         share/completions/rbgp.bash share/completions/rbgp.zsh \
         share/completions/rbgp.fish \
         share/ribsnap/bird2-export-to-ribsnap.py \
         share/ribsnap/frr-advertised-to-ribsnap.py \
         share/ribsnap/gobgp-adjout-to-ribsnap.py; do
    if [ ! -s "$staging/$f" ]; then
        echo "error: $staging/$f missing or empty" >&2
        exit 1
    fi
done

pkgroot=$(mktemp -d)
trap 'rm -rf "$pkgroot"' EXIT

install -D -m 0755 "$staging/rustbgpd" "$pkgroot/usr/bin/rustbgpd"
install -D -m 0755 "$staging/rbgp" "$pkgroot/usr/bin/rbgp"
install -D -m 0755 "$staging/rs-config-render" "$pkgroot/usr/bin/rs-config-render"
install -D -m 0755 "$staging/birdwatcher-adapter" "$pkgroot/usr/bin/birdwatcher-adapter"

# systemd units: packages install binaries to /usr/bin; the examples point at
# /usr/local/bin (the tarball install path). Rewrite only that binary path.
mkdir -p "$pkgroot/lib/systemd/system"
for unit in rustbgpd.service 'rustbgpd@.service'; do
    source="examples/systemd/$unit"
    grep -q '^ExecStart=/usr/local/bin/rustbgpd ' "$source" || {
        echo "error: $source ExecStart no longer matches the expected /usr/local/bin path; update this script" >&2
        exit 1
    }
    grep -q '^ExecStopPost=-/usr/local/bin/rustbgpd ' "$source" || {
        echo "error: $source ExecStopPost no longer matches the expected -/usr/local/bin path; update this script" >&2
        exit 1
    }
    sed -e 's|^ExecStart=/usr/local/bin/rustbgpd |ExecStart=/usr/bin/rustbgpd |' \
        -e 's|^ExecStopPost=-/usr/local/bin/rustbgpd |ExecStopPost=-/usr/bin/rustbgpd |' \
        "$source" > "$pkgroot/lib/systemd/system/$unit"
done
grep -qxF 'ExecStart=/usr/bin/rustbgpd --runtime-state-dir /var/lib/rustbgpd/%i /var/lib/rustbgpd/%i/activation/current/config.toml' \
    "$pkgroot/lib/systemd/system/rustbgpd@.service" || {
    echo "error: packaged template changed the per-handle activation config path" >&2
    exit 1
}
grep -qxF 'ExecStopPost=-/usr/bin/rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i' \
    "$pkgroot/lib/systemd/system/rustbgpd@.service" || {
    echo "error: packaged template changed the per-handle core-isolation ExecStopPost" >&2
    exit 1
}

# Config skeleton: the minimal example with its dev-friendly /tmp state
# dir rewritten to the production path the systemd unit provides.
grep -q '^runtime_state_dir = "/tmp/rustbgpd"$' examples/minimal/config.toml || {
    echo "error: examples/minimal/config.toml runtime_state_dir no longer matches /tmp/rustbgpd; update this script" >&2
    exit 1
}
if grep -Eq '^\[global\.telemetry\.grpc_uds\]|^\[security\.grpc(\.roles)?\]|^principal[[:space:]]*=' \
        examples/minimal/config.toml; then
    echo "error: examples/minimal/config.toml must use the implicit owner-only gRPC UDS; update this script" >&2
    exit 1
fi
grep -q '^# For local development' examples/minimal/config.toml || {
    echo "error: examples/minimal/config.toml dev-paths comment paragraph moved; update this script" >&2
    exit 1
}
mkdir -p "$pkgroot/etc/rustbgpd"
# Swap the dev-paths comment paragraph for a package-accurate one, then
# point the runtime state at the production directory. The implicit gRPC UDS
# follows runtime_state_dir, so it needs no independent rewrite or drift fence.
# The paragraph ends at the blank line before [global]; the range ends there
# rather than on a closing comment line, which reflows without warning.
sed -e '/^# For local development/,/^$/c\
# Installed by the rustbgpd package. State lives in /var/lib/rustbgpd,\
# created and owned by the systemd unit (StateDirectory=rustbgpd).\
' \
    -e 's|/tmp/rustbgpd|/var/lib/rustbgpd|g' \
    examples/minimal/config.toml > "$pkgroot/etc/rustbgpd/config.toml"
if grep -q '/tmp/rustbgpd' "$pkgroot/etc/rustbgpd/config.toml"; then
    echo "error: dev path survived the config skeleton rewrite" >&2
    exit 1
fi
# A drifted range anchor deletes to end of file rather than failing, and the
# dev-path check above then passes because the path went with it. Assert the
# config body positively instead.
for required in '^\[global\]$' '^\[\[neighbors\]\]$' '^\[policy\]$' \
        '^runtime_state_dir = "/var/lib/rustbgpd"$'; do
    grep -Eq "$required" "$pkgroot/etc/rustbgpd/config.toml" || {
        echo "error: config skeleton rewrite consumed ${required}; update this script" >&2
        exit 1
    }
done

# Man pages (gzipped per packaging convention) + completions.
install -D -m 0644 "$staging/share/man/man1/rbgp.1" "$pkgroot/usr/share/man/man1/rbgp.1"
install -D -m 0644 "$staging/share/man/man8/rustbgpd.8" "$pkgroot/usr/share/man/man8/rustbgpd.8"
gzip -9 -n "$pkgroot/usr/share/man/man1/rbgp.1" "$pkgroot/usr/share/man/man8/rustbgpd.8"
mkdir -p "$pkgroot/usr/share/completions"
install -m 0644 "$staging"/share/completions/rbgp.bash \
    "$staging"/share/completions/rbgp.zsh \
    "$staging"/share/completions/rbgp.fish \
    "$pkgroot/usr/share/completions/"
install -Dm755 -t "$pkgroot/usr/share/rustbgpd/ribsnap" "$staging"/share/ribsnap/*.py

mkdir -p "$outdir"
# nfpm does not expand env vars in `contents.src`; resolve the
# ${ARCH}/${VERSION}/${PKGROOT} placeholders into a temp config.
config="$pkgroot/nfpm.resolved.yaml"
sed -e "s|\${ARCH}|$arch|g" -e "s|\${VERSION}|$version|g" \
    -e "s|\${PKGROOT}|$pkgroot|g" packaging/nfpm.yaml > "$config"
"$nfpm" package --config "$config" --packager deb --target "$outdir/"
"$nfpm" package --config "$config" --packager rpm --target "$outdir/"

# nfpm writes a prerelease version as 1.0.0~rc.1, which dpkg and rpm sort
# before 1.0.0. Keep the `~` inside the package only: GitHub renames release
# assets that contain it, and install.sh and the checksums need the tag's name.
if [[ "$version" == *-* ]]; then
    for package in "$outdir"/rustbgpd*~*.{deb,rpm}; do
        name=${package##*/}
        mv "$package" "$outdir/${name/\~/-}"
    done
fi

echo "built:"
ls -l "$outdir"/rustbgpd*"$version"*.{deb,rpm}

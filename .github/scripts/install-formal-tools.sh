#!/usr/bin/env bash
# Install the pinned tools of the formal checks for x86_64 Linux and print the
# directories to add to PATH. formal/tlc.sh downloads the TLA+ tools itself.
set -euo pipefail

[[ $# -ge 2 ]] || { echo "usage: $0 INSTALL_DIR java|lean|kani..." >&2; exit 2; }
mkdir -p "$1"
root=$(realpath "$1")
shift

# fetch URL: download an archive and compare it with its pin.
fetch() {
    local archive=${1##*/} sha256
    sha256=$("$(dirname -- "${BASH_SOURCE[0]}")/archive-pin.sh" "$archive")
    curl -sSfL --proto '=https' --connect-timeout 15 --retry 5 --retry-all-errors --retry-delay 5 \
        --max-time 600 -o "$root/$archive" "$1"
    printf '%s  %s\n' "$sha256" "$root/$archive" | sha256sum --check >&2
}

for tool in "$@"; do
    case $tool in
        java)
            archive=OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz
            fetch "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/$archive"
            ;;
        lean)
            # Without elan, nothing else would compare the version with the projects' pin.
            version=$(sort -u formal/*/lean-toolchain | sed 's/.*:v//')
            archive=lean-$version-linux.tar.zst
            fetch "https://github.com/leanprover/lean4/releases/download/v$version/$archive"
            ;;
        kani)
            version=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' formal/kani/check.py)
            archive=kani-$version-x86_64-unknown-linux-gnu.tar.gz
            fetch "https://github.com/model-checking/kani/releases/download/kani-$version/$archive"
            cargo install --locked --root "$root/kani" kani-verifier --version "=$version" >&2
            "$root/kani/bin/cargo-kani" setup --use-local-bundle "$root/$archive" >&2
            ;;
        *) echo "unknown tool: $tool" >&2; exit 2 ;;
    esac
    if [[ $tool != kani ]]; then
        mkdir "$root/$tool"
        tar -xf "$root/$archive" -C "$root/$tool" --strip-components=1
    fi
    rm "$root/$archive"
    echo "$root/$tool/bin"
done

#!/usr/bin/env bash
# Install the pinned cargo-nextest release binary.
#
# Usage:
#   scripts/install-nextest.sh --prepare-archive ARCHIVE
#   scripts/install-nextest.sh --install-archive ARCHIVE INSTALL_DIR
#   scripts/install-nextest.sh --self-test
#
# ARCHIVE is a local path; CI caches the verified archive between runs and
# passes the same path to both modes. The release digest is resolved from
# .github/pinned-archives.sha256, never typed twice.

set -euo pipefail

readonly NEXTEST_VERSION="0.9.152"
readonly NEXTEST_ASSET="cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
NEXTEST_SHA256="$("$(dirname -- "${BASH_SOURCE[0]}")/../.github/scripts/archive-pin.sh" "$NEXTEST_ASSET")"
readonly NEXTEST_SHA256
readonly NEXTEST_URL="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/${NEXTEST_ASSET}"
readonly NEXTEST_ATTEMPTS=3

verify_archive() {
    local sha256=${1:?sha256}
    local archive=${2:?archive}

    [[ -f "$archive" ]] || return 1
    if ! printf '%s  %s\n' "$sha256" "$archive" \
        | sha256sum --check --status; then
        echo "cargo-nextest archive checksum mismatch: ${archive}" >&2
        return 1
    fi
}

install_from_archive() (
    local version=${1:?version}
    local sha256=${2:?sha256}
    local archive=${3:?archive}
    local install_dir=${4:?install directory}
    local work_dir staged_target reported_version

    # This path is deliberately offline. Only prepare_archive may fetch the
    # release archive; install re-verifies the restored or fetched bytes
    # before tar sees any of them.
    verify_archive "$sha256" "$archive" || return 1

    work_dir=$(mktemp -d) || return 1
    trap 'rm -rf -- "$work_dir"' EXIT
    tar -xzf "$archive" -C "$work_dir" cargo-nextest || return 1
    [[ -f "$work_dir/cargo-nextest" ]] || {
        echo "cargo-nextest archive did not contain cargo-nextest" >&2
        return 1
    }
    chmod 0755 "$work_dir/cargo-nextest" || return 1
    reported_version=$("$work_dir/cargo-nextest" --version 2>&1) || return 1
    if [[ "$reported_version" != "cargo-nextest ${version}"* ]]; then
        echo "unexpected cargo-nextest version: ${reported_version}" >&2
        return 1
    fi

    mkdir -p "$install_dir"
    staged_target=$(mktemp "${install_dir}/.cargo-nextest.XXXXXX")
    trap 'rm -rf -- "$work_dir"; rm -f -- "$staged_target"' EXIT
    install -m 0755 "$work_dir/cargo-nextest" "$staged_target"
    mv -f -- "$staged_target" "$install_dir/cargo-nextest"

    reported_version=$("$install_dir/cargo-nextest" --version 2>&1) || return 1
    [[ "$reported_version" == "cargo-nextest ${version}"* ]] || {
        echo "installed cargo-nextest version check failed: ${reported_version}" >&2
        return 1
    }
    printf '%s\n' "$reported_version"
)

download_archive_once() {
    local url=${1:?url}
    local destination=${2:?destination}

    # Second retry layer under the caller's verified attempt loop: a brief
    # release-host 5xx is retried in place, bounded to a 30-second window.
    curl -fsSL \
        --connect-timeout 10 \
        --max-time 120 \
        --retry 2 --retry-all-errors --retry-delay 3 --retry-max-time 30 \
        --output "$destination" \
        "$url"
}

prepare_archive() {
    local sha256=${1:?sha256}
    local url=${2:?url}
    local archive=${3:?archive}
    local attempt staged_archive

    if verify_archive "$sha256" "$archive" 2>/dev/null; then
        echo "using verified cached cargo-nextest archive"
        return 0
    fi
    if [[ -e "$archive" ]]; then
        echo "::warning::discarding invalid cached cargo-nextest archive" >&2
        rm -f -- "$archive"
    fi

    mkdir -p "$(dirname "$archive")"
    for ((attempt = 1; attempt <= NEXTEST_ATTEMPTS; attempt++)); do
        staged_archive=$(mktemp "${archive}.download.XXXXXX")
        if download_archive_once "$url" "$staged_archive" \
            && verify_archive "$sha256" "$staged_archive"; then
            mv -f -- "$staged_archive" "$archive"
            echo "downloaded and verified cargo-nextest archive"
            return 0
        fi
        rm -f -- "$staged_archive"
        if ((attempt < NEXTEST_ATTEMPTS)); then
            echo "::warning::cargo-nextest download/verify attempt ${attempt}/${NEXTEST_ATTEMPTS} failed; retrying" >&2
            sleep $((attempt * 5))
        fi
    done

    echo "::error::cargo-nextest download/verification failed after ${NEXTEST_ATTEMPTS} attempts: ${url}" >&2
    return 1
}

fail_self_test() {
    echo "cargo-nextest installer self-test failed: $*" >&2
    return 1
}

self_test() (
    local fixture_dir checksum tampered

    [[ "$NEXTEST_VERSION" == "0.9.152" ]] || fail_self_test "version pin drifted"
    [[ "$NEXTEST_ASSET" == "cargo-nextest-0.9.152-x86_64-unknown-linux-gnu.tar.gz" ]] \
        || fail_self_test "archive name drifted"
    [[ "$NEXTEST_URL" == "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-x86_64-unknown-linux-gnu.tar.gz" ]] \
        || fail_self_test "release URL drifted"
    [[ "$NEXTEST_SHA256" =~ ^[0-9a-f]{64}$ ]] \
        || fail_self_test "pinned checksum is not a sha256 digest"

    fixture_dir=$(mktemp -d)
    trap 'rm -rf -- "$fixture_dir"' EXIT
    tampered="$fixture_dir/${NEXTEST_ASSET}"
    printf 'not the release archive' > "$tampered"
    if verify_archive "$NEXTEST_SHA256" "$tampered" 2>/dev/null; then
        fail_self_test "checksum verification accepted a tampered archive"
    fi
    if verify_archive "$NEXTEST_SHA256" "$fixture_dir/missing" 2>/dev/null; then
        fail_self_test "checksum verification accepted a missing archive"
    fi

    printf '%s\n' 'cargo-nextest installer self-test passed'
)

usage() {
    echo "usage: $0 --prepare-archive ARCHIVE | --install-archive ARCHIVE INSTALL_DIR | --self-test" >&2
    exit 2
}

case ${1:-} in
    --prepare-archive)
        [[ $# -eq 2 ]] || usage
        prepare_archive "$NEXTEST_SHA256" "$NEXTEST_URL" "$2"
        ;;
    --install-archive)
        [[ $# -eq 3 ]] || usage
        install_from_archive "$NEXTEST_VERSION" "$NEXTEST_SHA256" "$2" "$3"
        ;;
    --self-test)
        [[ $# -eq 1 ]] || usage
        self_test
        ;;
    *)
        usage
        ;;
esac

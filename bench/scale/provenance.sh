#!/usr/bin/env bash
# Shared byte-identity helpers for measured receipt inputs.

provenance_sha256_file() {
    local path=$1 digest
    [ -f "$path" ] && [ ! -L "$path" ] && [ -r "$path" ] || return 1
    digest=$(sha256sum -- "$path") || return 1
    digest=${digest%% *}
    [[ $digest =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$digest"
}

provenance_require_sha256() {
    local path=$1 expected=$2 actual
    [[ $expected =~ ^[0-9a-f]{64}$ ]] || return 1
    actual=$(provenance_sha256_file "$path") || return 1
    [ "$actual" = "$expected" ]
}

# Toolchain metadata is a memento: `rustc -Vv` is captured once, before any
# quiet interval or external compiler-open guard, and the artifact is passed
# into guarded invocations. A pinned artifact is read without invoking rustc.
provenance_toolchain_metadata_valid() {
    local metadata=${1:-}
    [[ $metadata == rustc\ * ]] || return 1
    [[ $metadata == *$'\n'host:\ * ]] || return 1
    [[ $metadata == *$'\n'release:\ * ]] || return 1
    [[ $metadata != *$'\r'* ]] || return 1
}

provenance_capture_toolchain_memento() {
    local memento=${1:-} metadata
    [ -n "$memento" ] || return 2
    metadata=$(command rustc -Vv) || return 1
    provenance_toolchain_metadata_valid "$metadata" || return 1
    printf '%s\n' "$metadata" >"$memento.tmp" || return 1
    mv -f -- "$memento.tmp" "$memento" || return 1
}

provenance_read_toolchain_memento() {
    local memento=${1:-} metadata
    [ -n "$memento" ] && [ -f "$memento" ] && [ ! -L "$memento" ] &&
        [ -r "$memento" ] || return 1
    metadata=$(<"$memento") || return 1
    provenance_toolchain_metadata_valid "$metadata" || return 1
    printf '%s\n' "$metadata"
}

# RUSTBGPD_TOOLCHAIN_MEMENTO names a pre-captured artifact and wins over the
# fallback. With it set, no rustc invocation is possible here; an unreadable or
# malformed artifact fails closed instead of silently capturing a new one.
provenance_pinned_toolchain() {
    local fallback=${1:-} explicit=${RUSTBGPD_TOOLCHAIN_MEMENTO:-}
    if [ -n "$explicit" ]; then
        provenance_read_toolchain_memento "$explicit"
        return
    fi
    [ -n "$fallback" ] || return 2
    provenance_capture_toolchain_memento "$fallback" || return 1
    provenance_read_toolchain_memento "$fallback"
}

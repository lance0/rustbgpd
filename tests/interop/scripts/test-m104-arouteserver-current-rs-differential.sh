#!/usr/bin/env bash
# M104 — current-daemon sibling of the immutable M90 ARouteServer filtering
# differential. The exact M90 site/config fixtures remain read-only; only the
# daemon boundary moves to BIRD 2.20.1, GoBGP 4.12.0, and the checked-out
# rustbgpd SHA. The unchanged 11-row corpus must finish at 74 passed / 0 failed.

set -euo pipefail

TOPO="m104-arouteserver-current-rs-differential"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SELF_TEST_MODE=${1:-}
pass=0
fail=0
if [ "$SELF_TEST_MODE" != "--self-test-offline-contract" ] \
    && [ "$SELF_TEST_MODE" != "--preflight-arouteserver-image" ] \
    && [ "$SELF_TEST_MODE" != "--preflight-arouteserver-1-27-image" ]; then
    # shellcheck source=/dev/null
    source "$SCRIPT_DIR/test-lib.sh"
fi

LAB_DIR="$SCRIPT_DIR/../m90-differential"
SITE_127_DIR="$SCRIPT_DIR/../m104-arouteserver-current-rs-differential/site-1.27"
SITE_ASPA_DIR="$SCRIPT_DIR/../m104-arouteserver-current-rs-differential/site-aspa"
MANIFEST="$LAB_DIR/announcements.json"
MANIFEST_ASPA="$SITE_ASPA_DIR/announcements.json"
POLICY_EXPLAIN_FRAGMENT="$LAB_DIR/policy-explain.toml"

BIRD="clab-${TOPO}-bird"
RTR="clab-${TOPO}-rtr"
RTR_ADDR=""

readonly M104_BASE_SHA="350eb813b7a2a71ccfae2084d033253e96419cea"
readonly ARS_MANIFEST_DIGEST="sha256:ba0e9c0b541c63acf0765a08fd2e09c2bba9dc64af1f5bbdce7819e8d1c34d66"
readonly ARS_IMAGE="pierky/arouteserver@$ARS_MANIFEST_DIGEST"
readonly ARS_CONFIG_DIGEST="sha256:4a08ef740f00a119f5897b0f834da9ff172a282c93d47fdff636c3b50c9aec93"
readonly ARS_VERSION="1.23.2"
readonly ARS_TAG_COMMIT="85f24252564822556bd93cb9eba1f73d1e8268ea"
readonly ARS_127_MANIFEST_DIGEST="sha256:1e65330ac82821004912d0fce2e2fcbe93ffd4ebbe100028c139c24e8c9142d8"
readonly ARS_127_IMAGE="pierky/arouteserver@$ARS_127_MANIFEST_DIGEST"
readonly ARS_127_CONFIG_DIGEST="sha256:f50b6ada96a9b5022201727ea6b6a4d54297bd180cb5b62f367730930065ef8c"
readonly ARS_127_VERSION="1.27.0"
readonly BIRD_IMAGE="bird:v2.20.1-m104"
readonly BIRD_VERSION="BIRD version 2.20.1"
readonly BIRD_TARGET_VERSION="2.16"
readonly GOBGP_IMAGE="gobgp:v4.12.0-m104"
readonly GOBGP_VERSION="gobgp version 4.12.0"
readonly GOBGPD_VERSION="gobgpd version 4.12.0"
readonly GOBGP_BINARY_SHA256="5b7f14a7c4f70ccb77f2e253ee95e002f30f2c94aa819b3251b9d34be618792c"
readonly GOBGPD_BINARY_SHA256="cb0cf8fcc7876f3194f5e20af976276581f8e2fad32b33e83039235b03efd898"

ARS_WORK=""
RENDER_DIR=""
SELF_TEST_WORK=""

require_equal() {
    local actual=${1:?} expected=${2:?} label=${3:?}
    if [ "$actual" != "$expected" ]; then
        echo "ERROR: $label: expected '$expected', got '$actual'" >&2
        return 1
    fi
}

require_file_sha() {
    local path=${1:?} expected=${2:?}
    require_equal "$(sha256sum "$path" | cut -d' ' -f1)" "$expected" \
        "$path SHA-256"
}

container_file_sha() {
    docker exec "${1:?}" sha256sum "${2:?}" | cut -d' ' -f1
}

validate_manifest() {
    local manifest=${1:?}
    jq -e '
        type == "array" and length == 11 and
        ([.[] | (.client + ":" + .prefix)] | length == (unique | length)) and
        ([.[] | select(.expect == "accept")] | length == 4) and
        ([.[] | select(.expect == "reject")] | length == 7) and
        all(.[];
            (.client | IN("member1", "member2", "member3")) and
            (.ip | type == "string") and
            (.prefix | type == "string") and
            (.bird_protocol | type == "string") and
            (.expect | IN("accept", "reject")) and
            (if .expect == "reject" then
                (.cause | type == "number") and
                (.policy | type == "string" and length > 0) and
                (.term | type == "string" and length > 0)
             else
                (has("cause") | not) and (has("policy") | not) and
                (has("term") | not)
             end)) and
        ([.[] | select(.client == "member2" and .expect == "reject") | .term]
          == ["reject-irrdb-prefix-filtered", "reject-irrdb-prefix-filtered"])
    ' "$manifest" >/dev/null
}

preflight_m104_inputs() {
    local expected_sha=${M104_EXPECTED_GIT_SHA:?M104_EXPECTED_GIT_SHA must name the checked-out source SHA}
    [[ "$expected_sha" =~ ^[0-9a-f]{40}$ ]] || {
        echo "ERROR: M104_EXPECTED_GIT_SHA must be a full lowercase SHA" >&2
        return 1
    }
    require_equal "$(git rev-parse HEAD)" "$expected_sha" "checked-out rustbgpd SHA"
    git merge-base --is-ancestor "$M104_BASE_SHA" "$expected_sha" || {
        echo "ERROR: M104 source does not contain the post-M103 boundary $M104_BASE_SHA" >&2
        return 1
    }

    require_file_sha "$LAB_DIR/general.yml" c47fed81ba4c7b3671d8c3f3a26955037e5cef67e7c7b7650dc9bf3ceaeb214d
    require_file_sha "$LAB_DIR/clients.yml" 08ceca5f9bafb13139538096a94595d075b7a7dae9342deb26d7f5adfc337e1e
    require_file_sha "$LAB_DIR/context.yml" f979b7b72f9385bf5e10258b967c22da0ec1bd5b214ad9f42197fcd104471eda
    require_file_sha "$LAB_DIR/context-sectioned.yml" f61c2a6d88aae1bb11c9ea95a4dd73abfb3c2f2577df69316f10d49e436b8790
    require_file_sha "$MANIFEST" e55a7faea278b962139a17fe5daf81026761b6eef57cb8bb7807005c12f8164a
    require_file_sha "$LAB_DIR/bogons.yml" 26e7c313a41fd7a854f73c656a77415fd9c2bb9057b625a7592bd436ee26dfe5
    require_file_sha "$LAB_DIR/arouteserver.yml" c3b85f1af54c437ae50b0d4e1502b3a6e95cb2c4b12c255ac1c90cfc9eec5b19
    require_file_sha "$LAB_DIR/bgpq4-stub.sh" cebb06da5c9adff5184652bca877ab7956f137c5d9cd425b7c449ad0e950bb84
    require_file_sha "$POLICY_EXPLAIN_FRAGMENT" 811634752dee124d80be1b0836c61f1a5f20af32b3c94c7fb48536573fd98030
    require_file_sha "$LAB_DIR/prove-context-ingestion.sh" 584194537db219c5b16dc691c6c89d4ab4ab539e436e86ed2e6022a1cea108a7
    require_file_sha "$SCRIPT_DIR/../configs/gobgp-m90-member1.toml" b7d897cb35aa657d469dbc7c35d9bdff2b346dc7169bcf820a331a06866f33e2
    require_file_sha "$SCRIPT_DIR/../configs/gobgp-m90-member2.toml" 1cfea7eee37eb764a5ab8f090d7f3f25d252ed18d8ff0b9b7f9dbf5e2defd329
    require_file_sha "$SCRIPT_DIR/../configs/gobgp-m90-member3.toml" 27e3955e743203ba352f177eb5e0899d061520bd14e7c0412a02007073c74f72
    validate_manifest "$MANIFEST"
}

require_sleeping_image() {
    local container=${1:?} expected_image=${2:?} expected_id=${3:?}
    require_equal "$(docker inspect -f '{{.Config.Image}}' "$container")" \
        "$expected_image" "$container configured image"
    require_equal "$(docker inspect -f '{{.Image}}' "$container")" \
        "$expected_id" "$container local image identity"
    require_equal "$(docker inspect -f '{{json .Config.Cmd}}' "$container")" \
        '["sleep","infinity"]' "$container sleeping command"
}

validate_arouteserver_image_identity() {
    local image_metadata=${1:?} manifest_metadata=${2:?}
    local expected_image=${3:-$ARS_IMAGE}
    local expected_manifest=${4:-$ARS_MANIFEST_DIGEST}
    local expected_config=${5:-$ARS_CONFIG_DIGEST}
    local config_digest descriptor_digest local_id repo_digests

    if ! jq -e '
        type == "array" and length == 1 and
        (.[0].Id | type == "string" and length > 0) and
        (.[0].RepoDigests | type == "array" and length > 0) and
        (.[0].Architecture == "amd64") and
        (if .[0] | has("Descriptor") then
            (.[0].Descriptor | type == "object") and
            (.[0].Descriptor.digest | type == "string" and length > 0)
         else true end)
    ' <<<"$image_metadata" >/dev/null; then
        echo "ERROR: ARouteServer local image metadata is missing or malformed" >&2
        return 1
    fi

    local_id=$(jq -er '.[0].Id' <<<"$image_metadata")
    repo_digests=$(jq -ec '.[0].RepoDigests' <<<"$image_metadata")
    descriptor_digest=$(jq -r '.[0].Descriptor.digest // empty' <<<"$image_metadata")
    if ! jq -e --arg expected "$expected_image" '
        . == [$expected]
    ' <<<"$repo_digests" >/dev/null; then
        echo "ERROR: ARouteServer RepoDigests do not identify only the pinned manifest" >&2
        return 1
    fi

    if ! jq -e '
        type == "object" and
        .schemaVersion == 2 and
        .mediaType == "application/vnd.docker.distribution.manifest.v2+json" and
        (.config | type == "object") and
        ((.config | keys | sort) == ["digest", "mediaType", "size"]) and
        .config.mediaType == "application/vnd.docker.container.image.v1+json" and
        (.config.digest | type == "string" and length > 0) and
        (.config.size | type == "number" and . > 0)
    ' <<<"$manifest_metadata" >/dev/null; then
        echo "ERROR: ARouteServer registry manifest metadata is missing or malformed" >&2
        return 1
    fi
    config_digest=$(jq -er '.config.digest' <<<"$manifest_metadata")
    require_equal "$config_digest" "$expected_config" \
        "ARouteServer registry config digest" || return 1

    case "$local_id" in
        "$expected_config") ;;
        "$expected_manifest")
            if [ -z "$descriptor_digest" ]; then
                echo "ERROR: ARouteServer containerd descriptor digest is missing" >&2
                return 1
            fi
            require_equal "$descriptor_digest" "$expected_manifest" \
                "ARouteServer containerd descriptor digest" || return 1
            ;;
        *)
            echo "ERROR: ARouteServer local image ID is neither pinned config nor manifest digest" >&2
            return 1
            ;;
    esac
    if [ -n "$descriptor_digest" ]; then
        require_equal "$descriptor_digest" "$expected_manifest" \
            "ARouteServer local descriptor digest" || return 1
    fi
}

preflight_arouteserver_image_identity() {
    local image_metadata manifest_metadata
    image_metadata=$(docker image inspect "$ARS_IMAGE")
    manifest_metadata=$("$SCRIPT_DIR/../../../.github/scripts/retry-docker-image.sh" \
        docker buildx imagetools inspect --raw "$ARS_IMAGE")
    validate_arouteserver_image_identity "$image_metadata" "$manifest_metadata" \
        "$ARS_IMAGE" "$ARS_MANIFEST_DIGEST" "$ARS_CONFIG_DIGEST"
}

preflight_arouteserver_127_image_identity() {
    local image_metadata manifest_metadata
    image_metadata=$(docker image inspect "$ARS_127_IMAGE")
    manifest_metadata=$("$SCRIPT_DIR/../../../.github/scripts/retry-docker-image.sh" \
        docker buildx imagetools inspect --raw "$ARS_127_IMAGE")
    validate_arouteserver_image_identity "$image_metadata" "$manifest_metadata" \
        "$ARS_127_IMAGE" "$ARS_127_MANIFEST_DIGEST" "$ARS_127_CONFIG_DIGEST"
}

preflight_runtime_identities() {
    local rust_id bird_id gobgp_id container config expected_config
    rust_id=$(docker image inspect -f '{{.Id}}' rustbgpd:dev)
    bird_id=$(docker image inspect -f '{{.Id}}' "$BIRD_IMAGE")
    gobgp_id=$(docker image inspect -f '{{.Id}}' "$GOBGP_IMAGE")

    preflight_arouteserver_image_identity
    require_equal "$(docker run --rm "$ARS_IMAGE" python3 -c \
        'import importlib.metadata; print(importlib.metadata.version("arouteserver"))')" \
        "$ARS_VERSION" "ARouteServer Python package version"

    require_sleeping_image "$RUSTBGPD" rustbgpd:dev "$rust_id"
    require_sleeping_image "$BIRD" "$BIRD_IMAGE" "$bird_id"
    require_equal "$(docker exec "$BIRD" bird --version 2>&1)" \
        "$BIRD_VERSION" "$BIRD runtime version"

    for container in member1 member2 member3; do
        container="clab-${TOPO}-${container}"
        require_sleeping_image "$container" "$GOBGP_IMAGE" "$gobgp_id"
        require_equal "$(docker exec "$container" gobgp --version)" \
            "$GOBGP_VERSION" "$container gobgp version"
        require_equal "$(docker exec "$container" gobgpd --version)" \
            "$GOBGPD_VERSION" "$container gobgpd version"
        require_equal "$(container_file_sha "$container" /usr/local/bin/gobgp)" \
            "$GOBGP_BINARY_SHA256" "$container gobgp binary SHA-256"
        require_equal "$(container_file_sha "$container" /usr/local/bin/gobgpd)" \
            "$GOBGPD_BINARY_SHA256" "$container gobgpd binary SHA-256"
    done
    for config in member1 member2 member3; do
        case "$config" in
            member1) expected_config=b7d897cb35aa657d469dbc7c35d9bdff2b346dc7169bcf820a331a06866f33e2 ;;
            member2) expected_config=1cfea7eee37eb764a5ab8f090d7f3f25d252ed18d8ff0b9b7f9dbf5e2defd329 ;;
            member3) expected_config=27e3955e743203ba352f177eb5e0899d061520bd14e7c0412a02007073c74f72 ;;
        esac
        require_equal "$(container_file_sha "clab-${TOPO}-${config}" /config/gobgp.toml)" \
            "$expected_config" "$config mounted M90 config SHA-256"
    done

    log "M104 identities: source=$(git rev-parse HEAD) rustbgpd=$rust_id BIRD=$bird_id GoBGP=$gobgp_id"
    log "ARouteServer manifest=sha256:ba0e9c0b541c63acf0765a08fd2e09c2bba9dc64af1f5bbdce7819e8d1c34d66 config=$ARS_CONFIG_DIGEST package=$ARS_VERSION tag_commit=$ARS_TAG_COMMIT"
}

rs_ctl() {
    docker exec "$RUSTBGPD" rbgp -s unix:///var/lib/rustbgpd/grpc.sock "$@" 2>/dev/null
}

member_container() { echo "clab-${TOPO}-${1:?}"; }

poll() {
    local tries=${1:?} pause=${2:?} label=${3:?}
    shift 3
    for i in $(seq 1 "$tries"); do
        if "$@" >/dev/null 2>&1; then
            ok "$label (attempt $i)"
            return 0
        fi
        sleep "$pause"
    done
    fail "$label — timed out after $((tries * pause))s"
    return 1
}

bird_route_all() {
    docker exec "$BIRD" birdc "show route ${1:?} all" 2>/dev/null
}

bird_filtered_route_all() {
    docker exec "$BIRD" birdc "show route ${1:?} filtered all" 2>/dev/null
}

bird_has_from() { bird_route_all "${1:?}" | grep -qF "[${2:?} "; }
bird_lacks_from() {
    local output status=0
    output=$(bird_route_all "${1:?}") || status=$?
    if [ "$status" -ne 0 ]; then
        # birdc reports a prefix with no route as exit 1 plus this exact
        # message; any other failure (bad container, daemon down, bad
        # command) must not count as an absent route.
        [[ "$status" -eq 1 && "$output" == *"Network not found"* ]] \
            || return "$status"
        return 0
    fi
    [[ "$output" != *"[${2:?} "* ]]
}

bird_filtered_has_tags() {
    local output cause=${3:?}
    output=$(bird_filtered_route_all "${1:?}")
    grep -qF "[${2:?} " <<<"$output" \
        && grep -Eq "\\(65520,[[:space:]]*0\\)" <<<"$output" \
        && grep -Eq "\\(65520,[[:space:]]*$cause\\)" <<<"$output" \
        && grep -Eq "\\(64496,[[:space:]]*65520,[[:space:]]*0\\)" <<<"$output" \
        && grep -Eq "\\(64496,[[:space:]]*65520,[[:space:]]*$cause\\)" <<<"$output" \
        && { [ "$cause" -ne 3 ] \
            || { grep -Eq "\\(64512,[[:space:]]*3\\)" <<<"$output" \
                && grep -Eq "\\(64496,[[:space:]]*65521,[[:space:]]*3\\)" <<<"$output"; }; }
}

rs_accepted_has() { rs_ctl rib received "${1:?}" | grep -F "${2:?}" >/dev/null; }
rs_accepted_lacks() {
    local output
    output=$(rs_ctl rib received "${1:?}") || return $?
    [[ "$output" != *"${2:?}"* ]]
}

rs_rejected_has() {
    rs_ctl rib received "${1:?}" --rejected -j \
        | jq -e --arg p "${2:?}" \
            '[.rejected_routes[] | select(.prefix == $p and .reason == "policy_reject")] | length > 0' \
        >/dev/null 2>&1
}
rs_rejected_lacks() {
    local output
    output=$(rs_ctl rib received "${1:?}" --rejected -j) || return $?
    jq -e --arg p "${2:?}" \
        '[.rejected_routes[] | select(.prefix == $p and .reason == "policy_reject")] | length == 0' \
        >/dev/null 2>&1 <<<"$output"
}

rs_established_count() {
    rs_ctl neighbor -j | jq '[.[] | select(.state == "Established")] | length' 2>/dev/null || echo 0
}

bird_established_count() {
    docker exec "$BIRD" birdc show protocols 2>/dev/null | grep -c Established || true
}

rs_sessions_up() { [ "$(rs_established_count)" -ge 3 ]; }
bird_sessions_up() { [ "$(bird_established_count)" -ge 3 ]; }

render_bird_config() {
    log "Rendering BIRD 2.16 target config with exact ARouteServer 1.23.2..."
    ARS_WORK=$(mktemp -d)
    cp "$LAB_DIR/general.yml" "$LAB_DIR/clients.yml" "$LAB_DIR/bogons.yml" \
        "$LAB_DIR/arouteserver.yml" "$LAB_DIR/bgpq4-stub.sh" "$ARS_WORK/"
    mkdir -p "$ARS_WORK/cache" "$ARS_WORK/out"
    chmod +x "$ARS_WORK/bgpq4-stub.sh"
    chmod -R a+rwX "$ARS_WORK"

    if docker run --rm -v "$ARS_WORK:/site" "$ARS_IMAGE" \
        arouteserver bird --cfg /site/arouteserver.yml \
        --target-version "$BIRD_TARGET_VERSION" \
        -o /site/out/bird.conf; then
        ok "ARouteServer BIRD 2.16 render completed"
    else
        fail "ARouteServer BIRD render failed"
        return 1
    fi
    if [ -s "$ARS_WORK/out/bird.conf" ]; then
        ok "bird.conf rendered and non-empty"
    else
        fail "bird.conf missing or empty after ARouteServer run"
        return 1
    fi
    docker cp "$ARS_WORK/out/bird.conf" "$BIRD":/etc/bird/bird.conf
    docker exec "$BIRD" bird -p -c /etc/bird/bird.conf >/dev/null 2>&1 || {
        echo "ERROR: exact BIRD 2.20.1 rejected the ARouteServer 2.16 target" >&2
        return 1
    }
    log "Exact BIRD 2.20.1 accepted the generated config with bird -p"
}

render_rustbgpd_config() {
    log "Rendering rustbgpd config from the immutable M90 context..."
    RENDER_DIR=$(mktemp -d)

    if cargo run --release -q -p rs-config-render -- \
        --context "$LAB_DIR/context.yml" --out-dir "$RENDER_DIR"; then
        ok "rs-config-render completed (exit 0)"
    else
        fail "rs-config-render failed"
        return 1
    fi
    cat "$POLICY_EXPLAIN_FRAGMENT" >>"$RENDER_DIR/config.toml"

    if jq -e \
        '.clients | length == 3 and ([.[].id] | sort == ["AS64500_1", "AS64501_1", "AS64502_1"]) and all(.[]; .max_prefixes_ipv4_unicast == 100 and .max_prefixes_ipv6_unicast == 12000)' \
        "$RENDER_DIR/render-receipt.json" >/dev/null 2>&1 \
        && [ "$(grep -c '^max_prefixes_ipv4_unicast = 100$' "$RENDER_DIR/config.toml")" -eq 3 ] \
        && [ "$(grep -c '^max_prefixes_ipv6_unicast = 12000$' "$RENDER_DIR/config.toml")" -eq 3 ]; then
        ok "render receipt and config carry all 3 exact 100/12000 limits"
    else
        fail "render receipt/config missing exact 3-member limits"
        return 1
    fi
    if jq -e '
        .schema == "rustbgpd.arouteserver-reject-communities.v1" and
        .peers == ["192.0.2.11", "192.0.2.12", "192.0.2.13"] and
        .std == {"dynamic":"65520:dyn_val","cause_map":{"3":"64512:3"}} and
        .lrg == {"dynamic":"64496:65520:dyn_val","cause_map":{"3":"64496:65521:3"}}
    ' "$RENDER_DIR/birdwatcher-reject-communities.json" >/dev/null; then
        ok "renderer artifact carries exact peers and reject communities"
    else
        fail "renderer reject-community artifact drifted"
        return 1
    fi
    if adapter_out=$(cargo test -q -p birdwatcher-adapter \
        arouteserver_translation_is_scoped_scrubbed_deduped_and_conservative 2>&1) \
        && grep -Eq 'test result: ok\. [1-9][0-9]* passed; 0 failed' <<<"$adapter_out"; then
        ok "adapter maps order-ambiguous reasons conservatively"
    else
        fail "adapter order-ambiguous fallback proof failed: $adapter_out"
        return 1
    fi

    docker cp "$RENDER_DIR/config.toml" "$RUSTBGPD":/etc/rustbgpd/config.toml
    docker cp "$RENDER_DIR/policy" "$RUSTBGPD":/etc/rustbgpd/policy
    docker cp "$RENDER_DIR/datasets" "$RUSTBGPD":/etc/rustbgpd/datasets

    if docker exec "$RUSTBGPD" /usr/local/bin/rustbgpd --check --strict \
        /etc/rustbgpd/config.toml >/dev/null 2>&1; then
        ok "rendered config passes rustbgpd --check --strict"
    else
        fail "rendered config fails rustbgpd --check --strict"
        return 1
    fi
    local rpol
    for rpol in rs-hygiene client-as64500-1 client-as64501-1 client-as64502-1; do
        if docker exec "$RUSTBGPD" rbgp policy check \
            "/etc/rustbgpd/policy/${rpol}.rpol" >/dev/null 2>&1; then
            ok "rbgp policy check ${rpol}.rpol"
        else
            fail "rbgp policy check ${rpol}.rpol failed"
        fi
    done
}

start_daemons() {
    log "Starting BIRD 2.20.1 after successful bird -p..."
    docker exec "$BIRD" sh -c \
        'mkdir -p /run/bird && (bird -d -c /etc/bird/bird.conf >>/tmp/bird.log 2>&1 &)'

    log "Starting rustbgpd..."
    docker exec -d "$RUSTBGPD" sh -c \
        '/usr/local/bin/rustbgpd /etc/rustbgpd/config.toml >>/var/log/rustbgpd.log 2>&1'
    local up=0
    for i in $(seq 1 20); do
        if rs_ctl global >/dev/null 2>&1; then
            ok "rustbgpd gRPC (UDS) ready (attempt $i)"
            up=1
            break
        fi
        sleep 1
    done
    if [ "$up" -ne 1 ]; then
        fail "rustbgpd gRPC (UDS) not reachable within 20s"
        return 1
    fi

    log "Starting exact GoBGP 4.12.0 members..."
    local member
    for member in member1 member2 member3; do
        docker exec -d "$(member_container "$member")" sh -c \
            'nohup gobgpd -f /config/gobgp.toml >/tmp/gobgpd.log 2>&1'
    done
    poll 45 2 "rustbgpd RS: 3 member sessions Established" rs_sessions_up
    poll 45 2 "BIRD RS: 3 member sessions Established" bird_sessions_up
}

inject_announcements() {
    local manifest=${1:-$MANIFEST}
    log "Injecting announcements from $(basename "$manifest")..."
    local entry client ip prefix aspath communities
    local -a args
    local detail
    while IFS= read -r entry; do
        client=$(jq -r '.client' <<<"$entry")
        ip=$(jq -r '.ip' <<<"$entry")
        prefix=$(jq -r '.prefix' <<<"$entry")
        aspath=$(jq -r '.aspath // empty' <<<"$entry")
        communities=$(jq -r '.communities // [] | join(",")' <<<"$entry")
        args=(global rib add -a ipv4 "$prefix" origin igp nexthop "$ip")
        detail=""
        if [ -n "$aspath" ]; then
            args+=(aspath "$aspath")
            detail="$detail aspath $aspath"
        fi
        if [ -n "$communities" ]; then
            args+=(community "$communities")
            detail="$detail community $communities"
        fi
        if docker exec "$(member_container "$client")" gobgp "${args[@]}"; then
            ok "$client injected $prefix${detail:+ (${detail# })}"
        else
            fail "$client failed to inject $prefix${detail:+ (${detail# })}"
        fi
    done < <(jq -c '.[]' "$manifest")
}

assert_accepts() {
    log "Asserting the four ACCEPT verdicts on both daemons..."
    local entry client ip prefix proto
    while IFS= read -r entry; do
        client=$(jq -r '.client' <<<"$entry")
        ip=$(jq -r '.ip' <<<"$entry")
        prefix=$(jq -r '.prefix' <<<"$entry")
        proto=$(jq -r '.bird_protocol' <<<"$entry")
        poll 15 2 "BIRD accepts $prefix from $client ($proto)" \
            bird_has_from "$prefix" "$proto"
        poll 15 2 "rustbgpd accepts $prefix from $client ($ip)" \
            rs_accepted_has "$ip" "$prefix"
        if rs_rejected_lacks "$ip" "$prefix"; then
            ok "rustbgpd rejected store clean of $prefix for $client"
        else
            fail "accepted $prefix from $client also sits in rejected store"
        fi
    done < <(jq -c '.[] | select(.expect == "accept")' "$MANIFEST")
}

assert_rejects() {
    log "Asserting the seven REJECT verdicts and exact current terms..."
    sleep 2
    local entry client ip prefix proto policy term cause explain
    while IFS= read -r entry; do
        client=$(jq -r '.client' <<<"$entry")
        ip=$(jq -r '.ip' <<<"$entry")
        prefix=$(jq -r '.prefix' <<<"$entry")
        proto=$(jq -r '.bird_protocol' <<<"$entry")
        policy=$(jq -r '.policy' <<<"$entry")
        term=$(jq -r '.term' <<<"$entry")
        cause=$(jq -r '.cause' <<<"$entry")

        poll 15 2 "rustbgpd retains rejected $prefix from $client (policy_reject)" \
            rs_rejected_has "$ip" "$prefix"
        if rs_accepted_lacks "$ip" "$prefix"; then
            ok "rustbgpd accepted view clean of $prefix for $client"
        else
            fail "rejected $prefix from $client leaked into accepted view"
        fi
        explain=$(rs_ctl policy explain --neighbor "$ip" --prefix "$prefix" --direction import || true)
        if grep -qF -- "$policy" <<<"$explain" && grep -qw -- "$term" <<<"$explain"; then
            ok "explain names $policy / $term for $prefix"
        else
            fail "explain does not name $policy / $term for $prefix"
        fi
        if bird_lacks_from "$prefix" "$proto"; then
            ok "BIRD rejects $prefix from $client (no path via $proto)"
        else
            fail "BIRD accepted $prefix from $client"
        fi
        if bird_filtered_has_tags "$prefix" "$proto" "$cause"; then
            ok "BIRD filtered route carries generic and cause $cause communities"
        else
            fail "BIRD filtered route lacks exact generic/cause $cause communities"
        fi
    done < <(jq -c '.[] | select(.expect == "reject")' "$MANIFEST")
}

assert_sessions_survived() {
    log "Post-verdict session survival..."
    if rs_sessions_up; then
        ok "rustbgpd still holds 3 Established member sessions"
    else
        fail "rustbgpd lost a member session"
    fi
    if bird_sessions_up; then
        ok "BIRD still holds 3 Established member sessions"
    else
        fail "BIRD lost a member session"
    fi
}

cleanup_workdirs() {
    [ -z "$ARS_WORK" ] || rm -rf "$ARS_WORK"
    [ -z "$RENDER_DIR" ] || rm -rf "$RENDER_DIR"
}

cleanup_m104() {
    local exit_code=$? topo_file
    cleanup_workdirs
    if [ "${CLEANUP:-0}" = "1" ]; then
        topo_file="$(_clab_topology_file)"
        containerlab destroy -t "$topo_file" --cleanup >/dev/null 2>&1 || true
    fi
    return "$exit_code"
}

reject_arouteserver_identity_fixture() {
    local label=${1:?} image_metadata=${2:?} manifest_metadata=${3:?}
    if validate_arouteserver_image_identity "$image_metadata" "$manifest_metadata" \
        >/dev/null 2>&1; then
        echo "ERROR: $label escaped ARouteServer identity validation" >&2
        return 1
    fi
}

self_test_offline_contract() {
    local ambiguous classic containerd manifest missing_config missing_descriptor missing_repo
    local changed short swapped wrong_config wrong_id wrong_manifest
    M104_EXPECTED_GIT_SHA=$(git rev-parse HEAD)
    export M104_EXPECTED_GIT_SHA
    preflight_m104_inputs
    SELF_TEST_WORK=$(mktemp -d)
    trap 'rm -rf "$SELF_TEST_WORK"' EXIT

    changed="$SELF_TEST_WORK/stale-term.json"
    jq 'map(if .term? == "reject-irrdb-prefix-filtered" then .term = "rest" else . end)' \
        "$MANIFEST" >"$changed"
    if validate_manifest "$changed"; then
        echo "ERROR: stale member2 IRR term escaped M104 manifest validation" >&2
        return 1
    fi
    if require_file_sha "$changed" e55a7faea278b962139a17fe5daf81026761b6eef57cb8bb7807005c12f8164a \
        >/dev/null 2>&1; then
        echo "ERROR: mutated M90 manifest escaped the immutable hash" >&2
        return 1
    fi

    short="$SELF_TEST_WORK/short.json"
    jq '.[0:10]' "$MANIFEST" >"$short"
    if validate_manifest "$short"; then
        echo "ERROR: shortened M90 corpus escaped exact cardinality validation" >&2
        return 1
    fi

    manifest=$(jq -cn --arg config "$ARS_CONFIG_DIGEST" '{
        schemaVersion: 2,
        mediaType: "application/vnd.docker.distribution.manifest.v2+json",
        config: {
            mediaType: "application/vnd.docker.container.image.v1+json",
            size: 8882,
            digest: $config
        },
        layers: []
    }')
    classic=$(jq -cn --arg id "$ARS_CONFIG_DIGEST" --arg image "$ARS_IMAGE" \
        '[{Id: $id, RepoDigests: [$image], Architecture: "amd64"}]')
    containerd=$(jq -cn --arg id "$ARS_MANIFEST_DIGEST" --arg image "$ARS_IMAGE" '{
        Id: $id,
        RepoDigests: [$image],
        Architecture: "amd64",
        Descriptor: {digest: $id}
    } | [.]')
    validate_arouteserver_image_identity "$classic" "$manifest"
    validate_arouteserver_image_identity "$containerd" "$manifest"

    swapped=$(jq -c --arg digest "$ARS_CONFIG_DIGEST" \
        '.[0].Descriptor = {digest: $digest}' <<<"$containerd")
    wrong_manifest=$(jq -c \
        '.[0].RepoDigests = ["pierky/arouteserver@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]' \
        <<<"$containerd")
    ambiguous=$(jq -c \
        '.[0].RepoDigests += ["pierky/arouteserver@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]' \
        <<<"$containerd")
    unrelated=$(jq -c --arg digest "$ARS_MANIFEST_DIGEST" \
        '.[0].RepoDigests += ["registry.example/unrelated@" + $digest]' \
        <<<"$containerd")
    missing_descriptor=$(jq -c '.[0] | del(.Descriptor) | [.]' <<<"$containerd")
    missing_repo=$(jq -c '.[0] | del(.RepoDigests) | [.]' <<<"$containerd")
    wrong_id=$(jq -c \
        '.[0].Id = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"' \
        <<<"$containerd")
    wrong_config=$(jq -c \
        '.config.digest = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"' \
        <<<"$manifest")
    missing_config=$(jq -c 'del(.config.digest)' <<<"$manifest")
    reject_arouteserver_identity_fixture swapped "$swapped" "$manifest"
    reject_arouteserver_identity_fixture wrong_manifest "$wrong_manifest" "$manifest"
    reject_arouteserver_identity_fixture ambiguous "$ambiguous" "$manifest"
    reject_arouteserver_identity_fixture unrelated "$unrelated" "$manifest"
    reject_arouteserver_identity_fixture missing_descriptor "$missing_descriptor" "$manifest"
    reject_arouteserver_identity_fixture missing_repo "$missing_repo" "$manifest"
    reject_arouteserver_identity_fixture wrong_id "$wrong_id" "$manifest"
    reject_arouteserver_identity_fixture wrong_config "$containerd" "$wrong_config"
    reject_arouteserver_identity_fixture missing_config "$containerd" "$missing_config"

    local manifest_127 classic_127 containerd_127
    manifest_127=$(jq -cn --arg config "$ARS_127_CONFIG_DIGEST" '{
        schemaVersion: 2,
        mediaType: "application/vnd.docker.distribution.manifest.v2+json",
        config: {
            mediaType: "application/vnd.docker.container.image.v1+json",
            size: 9433,
            digest: $config
        },
        layers: []
    }')
    classic_127=$(jq -cn --arg id "$ARS_127_CONFIG_DIGEST" --arg image "$ARS_127_IMAGE" \
        '[{Id: $id, RepoDigests: [$image], Architecture: "amd64"}]')
    containerd_127=$(jq -cn --arg id "$ARS_127_MANIFEST_DIGEST" --arg image "$ARS_127_IMAGE" '{
        Id: $id,
        RepoDigests: [$image],
        Architecture: "amd64",
        Descriptor: {digest: $id}
    } | [.]')
    validate_arouteserver_image_identity "$classic_127" "$manifest_127" \
        "$ARS_127_IMAGE" "$ARS_127_MANIFEST_DIGEST" "$ARS_127_CONFIG_DIGEST"
    validate_arouteserver_image_identity "$containerd_127" "$manifest_127" \
        "$ARS_127_IMAGE" "$ARS_127_MANIFEST_DIGEST" "$ARS_127_CONFIG_DIGEST"
    test -s "$SITE_127_DIR/general.yml"
    test -s "$SITE_127_DIR/clients.yml"
    test -s "$SITE_127_DIR/bgpq4-stub.sh"
    echo "M104 offline contract self-test passed"
}

preflight_m104_aspa_runtime_identities() {
    preflight_m104_127_runtime_identities
    local file rtr_script_sha rtr_records_sha ars_id
    for file in general.yml clients.yml bgpq4-stub.sh rpki_rtr_config.local \
        rtr-records.json announcements.json; do
        test -s "$SITE_ASPA_DIR/$file" || {
            echo "ERROR: missing M104 ASPA site file $SITE_ASPA_DIR/$file" >&2
            return 1
        }
    done
    ars_id=$(docker image inspect -f '{{.Id}}' "$ARS_127_IMAGE")
    require_sleeping_image "$RTR" "$ARS_127_IMAGE" "$ars_id"
    RTR_ADDR=$(resolve_ip "$RTR")
    [ -n "$RTR_ADDR" ] || {
        echo "ERROR: cannot resolve management IP for $RTR" >&2
        return 1
    }
    rtr_script_sha=$(sha256sum "$SCRIPT_DIR/rtr-v2-server.py" | cut -d' ' -f1)
    require_equal "$(container_file_sha "$RTR" /opt/rtr-v2-server.py)" \
        "$rtr_script_sha" "RTR server mounted script SHA-256"
    rtr_records_sha=$(sha256sum "$SITE_ASPA_DIR/rtr-records.json" | cut -d' ' -f1)
    require_equal "$(container_file_sha "$RTR" /opt/rtr-records.json)" \
        "$rtr_records_sha" "RTR server mounted records SHA-256"
    require_equal "$(docker exec "$RTR" python3 -c \
        'import sys; print(sys.version_info.major)')" 3 \
        "RTR server Python major version"
    log "M104 ASPA identities: source=$(git rev-parse HEAD) RTR=$ars_id addr=$RTR_ADDR:3323"
}

preflight_m104_127_runtime_identities() {
    local rust_id bird_id gobgp_id container config expected_config
    local expected_sha=${M104_EXPECTED_GIT_SHA:?M104_EXPECTED_GIT_SHA must name the checked-out source SHA}
    [[ "$expected_sha" =~ ^[0-9a-f]{40}$ ]] || {
        echo "ERROR: M104_EXPECTED_GIT_SHA must be a full lowercase SHA" >&2
        return 1
    }
    require_equal "$(git rev-parse HEAD)" "$expected_sha" "checked-out rustbgpd SHA"
    git merge-base --is-ancestor "$M104_BASE_SHA" "$expected_sha" || {
        echo "ERROR: M104 source does not contain the post-M103 boundary $M104_BASE_SHA" >&2
        return 1
    }
    test -s "$SITE_127_DIR/general.yml"
    test -s "$SITE_127_DIR/clients.yml"
    test -s "$SITE_127_DIR/bgpq4-stub.sh"

    rust_id=$(docker image inspect -f '{{.Id}}' rustbgpd:dev)
    bird_id=$(docker image inspect -f '{{.Id}}' "$BIRD_IMAGE")
    gobgp_id=$(docker image inspect -f '{{.Id}}' "$GOBGP_IMAGE")

    preflight_arouteserver_127_image_identity
    require_equal "$(docker run --rm "$ARS_127_IMAGE" python3 -c \
        'import importlib.metadata; print(importlib.metadata.version("arouteserver"))')" \
        "$ARS_127_VERSION" "ARouteServer 1.27 Python package version"

    require_sleeping_image "$RUSTBGPD" rustbgpd:dev "$rust_id"
    require_sleeping_image "$BIRD" "$BIRD_IMAGE" "$bird_id"
    require_equal "$(docker exec "$BIRD" bird --version 2>&1)" \
        "$BIRD_VERSION" "$BIRD runtime version"

    for container in member1 member2 member3; do
        container="clab-${TOPO}-${container}"
        require_sleeping_image "$container" "$GOBGP_IMAGE" "$gobgp_id"
        require_equal "$(docker exec "$container" gobgp --version)" \
            "$GOBGP_VERSION" "$container gobgp version"
        require_equal "$(docker exec "$container" gobgpd --version)" \
            "$GOBGPD_VERSION" "$container gobgpd version"
        require_equal "$(container_file_sha "$container" /usr/local/bin/gobgp)" \
            "$GOBGP_BINARY_SHA256" "$container gobgp binary SHA-256"
        require_equal "$(container_file_sha "$container" /usr/local/bin/gobgpd)" \
            "$GOBGPD_BINARY_SHA256" "$container gobgpd binary SHA-256"
    done
    for config in member1 member2 member3; do
        case "$config" in
            member1) expected_config=b7d897cb35aa657d469dbc7c35d9bdff2b346dc7169bcf820a331a06866f33e2 ;;
            member2) expected_config=1cfea7eee37eb764a5ab8f090d7f3f25d252ed18d8ff0b9b7f9dbf5e2defd329 ;;
            member3) expected_config=27e3955e743203ba352f177eb5e0899d061520bd14e7c0412a02007073c74f72 ;;
        esac
        require_equal "$(container_file_sha "clab-${TOPO}-${config}" /config/gobgp.toml)" \
            "$expected_config" "$config mounted M90 config SHA-256"
    done

    log "M104 1.27 identities: source=$(git rev-parse HEAD) rustbgpd=$rust_id BIRD=$bird_id GoBGP=$gobgp_id"
    log "ARouteServer 1.27 manifest=$ARS_127_MANIFEST_DIGEST config=$ARS_127_CONFIG_DIGEST package=$ARS_127_VERSION"
}

render_127_configs() {
    local drop_client_community=${1:-0}
    log "Rendering BIRD 2.16 target and template-context with exact ARouteServer 1.27.0..."
    ARS_WORK=$(mktemp -d)
    cp "$SITE_127_DIR/general.yml" "$SITE_127_DIR/clients.yml" \
        "$SITE_127_DIR/bgpq4-stub.sh" "$LAB_DIR/bogons.yml" \
        "$LAB_DIR/arouteserver.yml" "$ARS_WORK/"
    mkdir -p "$ARS_WORK/cache" "$ARS_WORK/out"
    chmod +x "$ARS_WORK/bgpq4-stub.sh"
    chmod -R a+rwX "$ARS_WORK"

    if docker run --rm -v "$ARS_WORK:/site" "$ARS_127_IMAGE" \
        arouteserver bird --cfg /site/arouteserver.yml \
        --target-version "$BIRD_TARGET_VERSION" \
        -o /site/out/bird.conf; then
        ok "ARouteServer 1.27 BIRD 2.16 render completed"
    else
        fail "ARouteServer 1.27 BIRD render failed"
        return 1
    fi
    if [ -s "$ARS_WORK/out/bird.conf" ]; then
        ok "1.27 bird.conf rendered and non-empty"
    else
        fail "1.27 bird.conf missing or empty after ARouteServer run"
        return 1
    fi
    docker cp "$ARS_WORK/out/bird.conf" "$BIRD":/etc/bird/bird.conf
    docker exec "$BIRD" bird -p -c /etc/bird/bird.conf >/dev/null 2>&1 || {
        echo "ERROR: exact BIRD 2.20.1 rejected the ARouteServer 1.27 config" >&2
        return 1
    }
    log "Exact BIRD 2.20.1 accepted the generated 1.27 config with bird -p"

    if docker run --rm -v "$ARS_WORK:/site" "$ARS_127_IMAGE" \
        arouteserver template-context --cfg /site/arouteserver.yml \
        -o /site/out/context-sectioned.yml; then
        ok "ARouteServer 1.27 template-context dump completed"
    else
        fail "ARouteServer 1.27 template-context dump failed"
        return 1
    fi

    RENDER_DIR=$(mktemp -d)
    if cargo run --release -q -p rs-config-render -- \
        --context "$ARS_WORK/out/context-sectioned.yml" --out-dir "$RENDER_DIR"; then
        ok "rs-config-render completed on 1.27 context"
    else
        fail "rs-config-render failed on 1.27 context"
        return 1
    fi
    cat "$POLICY_EXPLAIN_FRAGMENT" >>"$RENDER_DIR/config.toml"

    if [ "$drop_client_community" = "1" ]; then
        log "RED PROOF: removing rendered client blackhole communities from rustbgpd config.toml..."
        sed -i -E \
            -e 's/, "64500:666", "LC:64500:666:1"//g' \
            -e 's/"64501:666", "LC:64501:666:1"/"BLACKHOLE"/g' \
            "$RENDER_DIR/config.toml"
        if grep -qE '64500:666|64501:666' "$RENDER_DIR/config.toml"; then
            echo "ERROR: red-proof mutation failed to strip rendered client communities" >&2
            return 1
        fi
    fi

    docker cp "$RENDER_DIR/config.toml" "$RUSTBGPD":/etc/rustbgpd/config.toml
    docker cp "$RENDER_DIR/policy" "$RUSTBGPD":/etc/rustbgpd/policy
    docker cp "$RENDER_DIR/datasets" "$RUSTBGPD":/etc/rustbgpd/datasets

    if docker exec "$RUSTBGPD" /usr/local/bin/rustbgpd --check --strict \
        /etc/rustbgpd/config.toml >/dev/null 2>&1; then
        ok "1.27 rendered config passes rustbgpd --check --strict"
    else
        fail "1.27 rendered config fails rustbgpd --check --strict"
        return 1
    fi
    local rpol
    for rpol in rs-hygiene client-as64500-1 client-as64501-1 client-as64502-1; do
        if docker exec "$RUSTBGPD" rbgp policy check \
            "/etc/rustbgpd/policy/${rpol}.rpol" >/dev/null 2>&1; then
            ok "1.27 rbgp policy check ${rpol}.rpol"
        else
            fail "1.27 rbgp policy check ${rpol}.rpol failed"
        fi
    done
}

member_adj_in_communities() {
    local member=${1:?} rs_ip=${2:?} prefix=${3:?}
    docker exec "$(member_container "$member")" \
        gobgp neighbor "$rs_ip" adj-in -a ipv4 -j 2>/dev/null \
        | jq -ce --arg prefix "$prefix" '
            .[$prefix] |
            if type != "array" or length != 1 then error("missing path") else .[0] end |
            [
                (.attrs[]? | select(.type == 8) | .communities[]? | "\((. / 65536 | floor)):\(. % 65536)"),
                (.attrs[]? | select(.type == 32) | .value[]? | "LC:\(.ASN):\(.LocalData1):\(.LocalData2)"),
                (.attrs[]? | select(.type == 16) | .value[]? | "EC:\(. | tojson)")
            ] | sort
        '
}

member_has_route_from_both() {
    local member=${1:?} prefix=${2:?}
    member_adj_in_communities "$member" 192.0.2.9 "$prefix" >/dev/null 2>&1 \
        && member_adj_in_communities "$member" 192.0.2.10 "$prefix" >/dev/null 2>&1
}

assert_member_communities_match() {
    local member=${1:?} prefix=${2:?} expected_json=${3:?} label=${4:?}
    local rs_comms bird_comms
    poll 20 2 "$member receives $prefix from both rustbgpd and BIRD" \
        member_has_route_from_both "$member" "$prefix" || return 1
    rs_comms=$(member_adj_in_communities "$member" 192.0.2.9 "$prefix")
    bird_comms=$(member_adj_in_communities "$member" 192.0.2.10 "$prefix")
    if [ "$rs_comms" = "$expected_json" ]; then
        ok "$label: rustbgpd delivered exact communities $rs_comms"
    else
        fail "$label: rustbgpd communities mismatch: expected $expected_json, got $rs_comms (BIRD got $bird_comms)"
    fi
    if [ "$bird_comms" = "$expected_json" ]; then
        ok "$label: BIRD delivered exact communities $bird_comms"
    else
        fail "$label: BIRD communities mismatch: expected $expected_json, got $bird_comms (rustbgpd got $rs_comms)"
    fi
    if [ "$rs_comms" = "$bird_comms" ]; then
        ok "$label: rustbgpd and BIRD complete community sets match ($rs_comms)"
    else
        fail "$label: rustbgpd ($rs_comms) and BIRD ($bird_comms) community sets differ"
    fi
}

inject_127_announcements() {
    log "Injecting 1.27.0 blackhole and normal-route corpus..."
    if docker exec "$(member_container member1)" \
        gobgp global rib add -a ipv4 198.51.100.1/32 origin igp \
        nexthop 192.0.2.11 community 64496:666; then
        ok "member1 injected blackhole 198.51.100.1/32 (community 64496:666)"
    else
        fail "member1 failed to inject 198.51.100.1/32"
    fi
    if docker exec "$(member_container member1)" \
        gobgp global rib add -a ipv4 198.51.100.0/24 origin igp \
        nexthop 192.0.2.11; then
        ok "member1 injected normal 198.51.100.0/24 (no communities)"
    else
        fail "member1 failed to inject 198.51.100.0/24"
    fi
    if docker exec "$(member_container member3)" \
        gobgp global rib add -a ipv4 203.0.113.65/32 origin igp \
        nexthop 192.0.2.13 community 65535:666; then
        ok "member3 injected blackhole 203.0.113.65/32 (community 65535:666)"
    else
        fail "member3 failed to inject 203.0.113.65/32"
    fi
    if docker exec "$(member_container member3)" \
        gobgp global rib add -a ipv4 203.0.113.64/26 origin igp \
        nexthop 192.0.2.13; then
        ok "member3 injected normal 203.0.113.64/26 (no communities)"
    else
        fail "member3 failed to inject 203.0.113.64/26"
    fi
}

main_1_27() {
    local drop_client_community=${M104_RED_PROOF_DROP_CLIENT_COMMUNITY:-0}
    if [ "${1:-}" = "--red-proof-drop-client-community" ]; then
        drop_client_community=1
    fi
    log "M104 1.27.0 leg — ARouteServer 1.27 client_community blackhole differential"
    trap cleanup_m104 EXIT
    preflight_m104_127_runtime_identities
    render_127_configs "$drop_client_community"
    start_daemons
    inject_127_announcements

    # member1 (action: add): keeps 65535:666 and adds 64500:666 + LC:64500:666:1.
    assert_member_communities_match member1 203.0.113.65/32 \
        '["64500:666","65535:666","LC:64500:666:1"]' \
        "member1 (add) blackhole 203.0.113.65/32"
    # member2 (action: replace): strips 65535:666 (and site marker 64496:666), adds 64501:666 + LC:64501:666:1.
    assert_member_communities_match member2 198.51.100.1/32 \
        '["64501:666","LC:64501:666:1"]' \
        "member2 (replace) blackhole 198.51.100.1/32"
    assert_member_communities_match member2 203.0.113.65/32 \
        '["64501:666","LC:64501:666:1"]' \
        "member2 (replace) blackhole 203.0.113.65/32"
    # member3 (control, no client_community): receives only general 65535:666.
    assert_member_communities_match member3 198.51.100.1/32 \
        '["65535:666"]' \
        "member3 (control) blackhole 198.51.100.1/32"
    # Normal non-blackhole routes carry no blackhole or client communities on either daemon.
    assert_member_communities_match member1 203.0.113.64/26 \
        '[]' \
        "member1 normal 203.0.113.64/26"
    assert_member_communities_match member2 198.51.100.0/24 \
        '[]' \
        "member2 normal 198.51.100.0/24"
    assert_member_communities_match member3 198.51.100.0/24 \
        '[]' \
        "member3 normal 198.51.100.0/24"

    assert_sessions_survived

    require_equal "$pass" 46 "M104 1.27 positive ledger"
    require_equal "$fail" 0 "M104 1.27 failure ledger"
    print_summary
}

render_aspa_configs() {
    local red_proof=${1:-0}
    local rpol
    log "Rendering BIRD 2.16 target and template-context with exact ARouteServer 1.27.0 for ASPA..."
    ARS_WORK=$(mktemp -d)
    cp "$SITE_ASPA_DIR/general.yml" "$SITE_ASPA_DIR/clients.yml" \
        "$SITE_ASPA_DIR/bgpq4-stub.sh" \
        "$LAB_DIR/bogons.yml" "$LAB_DIR/arouteserver.yml" "$ARS_WORK/"
    sed "s/192.0.2.14/$RTR_ADDR/" "$SITE_ASPA_DIR/rpki_rtr_config.local" \
        >"$ARS_WORK/rpki_rtr_config.local"
    mkdir -p "$ARS_WORK/cache" "$ARS_WORK/out"
    chmod +x "$ARS_WORK/bgpq4-stub.sh"
    chmod -R a+rwX "$ARS_WORK"

    if docker run --rm -v "$ARS_WORK:/site" "$ARS_127_IMAGE" \
        arouteserver bird --cfg /site/arouteserver.yml \
        --target-version "$BIRD_TARGET_VERSION" \
        --local-files-dir /etc/bird \
        -o /site/out/bird.conf; then
        ok "ARouteServer 1.27 ASPA BIRD 2.16 render completed"
    else
        fail "ARouteServer 1.27 ASPA BIRD render failed"
        return 1
    fi
    if [ -s "$ARS_WORK/out/bird.conf" ] \
        && grep -qF 'aspa table ASPA;' "$ARS_WORK/out/bird.conf" \
        && grep -qF 'include "/etc/bird/rpki_rtr_config.local";' "$ARS_WORK/out/bird.conf" \
        && grep -qF 'aspa_check_upstream(ASPA)' "$ARS_WORK/out/bird.conf"; then
        ok "ASPA bird.conf has ASPA table, RTR include, and aspa_check_upstream"
    else
        fail "ASPA bird.conf missing expected ASPA/RTR rendering"
        return 1
    fi
    docker cp "$ARS_WORK/out/bird.conf" "$BIRD":/etc/bird/bird.conf
    docker cp "$ARS_WORK/rpki_rtr_config.local" "$BIRD":/etc/bird/rpki_rtr_config.local
    docker exec "$BIRD" bird -p -c /etc/bird/bird.conf >/dev/null 2>&1 || {
        echo "ERROR: exact BIRD 2.20.1 rejected the ARouteServer 1.27 ASPA config" >&2
        return 1
    }
    log "Exact BIRD 2.20.1 accepted the generated ASPA config with bird -p"

    if docker run --rm -v "$ARS_WORK:/site" "$ARS_127_IMAGE" \
        arouteserver template-context --cfg /site/arouteserver.yml \
        -o /site/out/context-sectioned.yml; then
        ok "ARouteServer 1.27 ASPA template-context dump completed"
    else
        fail "ARouteServer 1.27 ASPA template-context dump failed"
        return 1
    fi
    local context_path="$ARS_WORK/out/context-sectioned.yml"
    if [ "$red_proof" = "1" ]; then
        log "RED PROOF: setting client AS64500_1 reject_invalid=false in the rustbgpd context only..."
        context_path="$ARS_WORK/out/context-sectioned-red.yml"
        python3 - "$ARS_WORK/out/context-sectioned.yml" "$context_path" <<'PY'
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    text = handle.read()
marker = "\nclients\n-------\n"
head, tail = text.split(marker, 1)
old = (
    "      rpki_aspa_verification:\n"
    "        enabled: true\n"
    "        reject_invalid: true\n"
)
if old not in tail:
    raise SystemExit("AS64500_1 ASPA block not found in template context")
tail = tail.replace(
    old,
    old.replace("reject_invalid: true", "reject_invalid: false"),
    1,
)
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    handle.write(head + marker + tail)
PY
    fi

    RENDER_DIR=$(mktemp -d)
    if cargo run --release -q -p rs-config-render -- \
        --context "$context_path" \
        --out-dir "$RENDER_DIR" \
        --rtr-cache "$RTR_ADDR:3323"; then
        ok "rs-config-render completed on ASPA 1.27 context"
    else
        fail "rs-config-render failed on ASPA 1.27 context"
        return 1
    fi
    cat "$POLICY_EXPLAIN_FRAGMENT" >>"$RENDER_DIR/config.toml"
    if grep -qF "address = \"$RTR_ADDR:3323\"" "$RENDER_DIR/config.toml" \
        && [ "$(grep -c '^role = "route_server"$' "$RENDER_DIR/config.toml")" -eq 3 ] \
        && [ "$(grep -c 'route_server_client = true' "$RENDER_DIR/config.toml")" -eq 3 ]; then
        ok "rustbgpd ASPA config has RTR cache and route_server/upstream roles for all 3 clients"
    else
        fail "rustbgpd ASPA config missing RTR cache or route-server roles"
        return 1
    fi
    if [ "$red_proof" != "1" ] && ! grep -qF 'term reject-aspa-invalid' \
        "$RENDER_DIR/policy/client-as64500-1.rpol"; then
        fail "rustbgpd ASPA client policy lacks reject-aspa-invalid"
        return 1
    fi

    docker cp "$RENDER_DIR/config.toml" "$RUSTBGPD":/etc/rustbgpd/config.toml
    docker cp "$RENDER_DIR/policy" "$RUSTBGPD":/etc/rustbgpd/policy
    docker cp "$RENDER_DIR/datasets" "$RUSTBGPD":/etc/rustbgpd/datasets

    if docker exec "$RUSTBGPD" /usr/local/bin/rustbgpd --check --strict \
        /etc/rustbgpd/config.toml >/dev/null 2>&1; then
        ok "ASPA rendered config passes rustbgpd --check --strict"
    else
        fail "ASPA rendered config fails rustbgpd --check --strict"
        return 1
    fi
    for rpol in rs-hygiene client-as64500-1 client-as64501-1 client-as64502-1; do
        if docker exec "$RUSTBGPD" rbgp policy check \
            "/etc/rustbgpd/policy/${rpol}.rpol" >/dev/null 2>&1; then
            ok "ASPA rbgp policy check ${rpol}.rpol"
        else
            fail "ASPA rbgp policy check ${rpol}.rpol failed"
        fi
    done
}

rtr_server_listening() {
    docker exec "$RTR" sh -c 'cat /tmp/rtr-server-status.json 2>/dev/null' \
        | jq -e '.listening == true and .version == 2 and .aspa_count == 3' \
            >/dev/null 2>&1
}

start_rtr_server() {
    log "Starting RTR v2 server (ASPA records)..."
    docker exec -d "$RTR" env \
        RTR_RECORDS_JSON=/opt/rtr-records.json RTR_EXPIRE=600 \
        python3 /opt/rtr-v2-server.py
    poll 20 1 "RTR v2 server is listening with 3 ASPA records" rtr_server_listening
}

rs_aspa_loaded() {
    rs_ctl rpki caches -j | jq -e --arg addr "$RTR_ADDR:3323" \
        '.caches[] | select(.address == $addr) | .connected == true and (.accepted.aspa_count // 0) == 3' \
        >/dev/null 2>&1
}

bird_aspa_loaded() {
    docker exec "$BIRD" birdc "show route table ASPA" 2>/dev/null \
        | grep -qE '^64501[[:space:]]'
}

wait_aspa_ready() {
    poll 30 1 "rustbgpd ASPA cache connected with 3 records" rs_aspa_loaded
    poll 30 1 "BIRD ASPA table loaded from RTR v2" bird_aspa_loaded
}

assert_aspa_accepts() {
    log "Asserting ASPA ACCEPT verdicts on both daemons..."
    local entry client ip prefix proto
    while IFS= read -r entry; do
        client=$(jq -r '.client' <<<"$entry")
        ip=$(jq -r '.ip' <<<"$entry")
        prefix=$(jq -r '.prefix' <<<"$entry")
        proto=$(jq -r '.bird_protocol' <<<"$entry")
        poll 15 1 "BIRD accepts ASPA $prefix from $client ($proto)" \
            bird_has_from "$prefix" "$proto"
        poll 15 1 "rustbgpd accepts ASPA $prefix from $client ($ip)" \
            rs_accepted_has "$ip" "$prefix"
        if rs_rejected_lacks "$ip" "$prefix"; then
            ok "rustbgpd rejected store clean of accepted ASPA $prefix"
        else
            fail "accepted ASPA $prefix also sits in rustbgpd rejected store"
        fi
    done < <(jq -c '.[] | select(.expect == "accept")' "$MANIFEST_ASPA")
}

assert_aspa_rejects() {
    log "Asserting ASPA REJECT verdicts and policy terms on both daemons..."
    local entry client ip prefix proto policy term explain
    while IFS= read -r entry; do
        client=$(jq -r '.client' <<<"$entry")
        ip=$(jq -r '.ip' <<<"$entry")
        prefix=$(jq -r '.prefix' <<<"$entry")
        proto=$(jq -r '.bird_protocol' <<<"$entry")
        policy=$(jq -r '.policy' <<<"$entry")
        term=$(jq -r '.term' <<<"$entry")
        poll 15 1 "rustbgpd rejects ASPA $prefix from $client (policy_reject)" \
            rs_rejected_has "$ip" "$prefix"
        if rs_accepted_lacks "$ip" "$prefix"; then
            ok "rustbgpd accepted view clean of rejected ASPA $prefix"
        else
            fail "rejected ASPA $prefix leaked into rustbgpd accepted view"
        fi
        explain=$(rs_ctl policy explain --neighbor "$ip" --prefix "$prefix" --direction import || true)
        if grep -qF -- "$policy" <<<"$explain" && grep -qw -- "$term" <<<"$explain"; then
            ok "ASPA explain names $policy / $term for $prefix"
        else
            fail "ASPA explain does not name $policy / $term for $prefix"
        fi
        if bird_lacks_from "$prefix" "$proto"; then
            ok "BIRD rejects ASPA $prefix from $client (no path via $proto)"
        else
            fail "BIRD accepted ASPA $prefix from $client"
        fi
    done < <(jq -c '.[] | select(.expect == "reject")' "$MANIFEST_ASPA")
}

main_aspa() {
    local red_proof=${M104_ASPA_RED_PROOF:-0}
    if [ "${1:-}" = "--red-proof-aspa-reject" ]; then
        red_proof=1
    fi
    log "M104 ASPA leg — upstream-only ASPA verification differential"
    trap cleanup_m104 EXIT
    preflight_m104_aspa_runtime_identities
    render_aspa_configs "$red_proof"
    start_rtr_server
    start_daemons
    wait_aspa_ready
    inject_announcements "$MANIFEST_ASPA"
    assert_aspa_accepts
    assert_aspa_rejects
    assert_sessions_survived

    require_equal "$pass" 40 "M104 ASPA positive ledger"
    require_equal "$fail" 0 "M104 ASPA failure ledger"
    print_summary
}

main() {
    log "M104 current-daemon ARouteServer route-server differential"
    trap cleanup_m104 EXIT
    preflight_m104_inputs
    preflight_runtime_identities
    render_bird_config
    render_rustbgpd_config
    start_daemons
    inject_announcements
    assert_accepts
    assert_rejects
    assert_sessions_survived

    require_equal "$pass" 74 "M104 positive ledger"
    require_equal "$fail" 0 "M104 failure ledger"
    print_summary
}

case "$SELF_TEST_MODE" in
    --self-test-offline-contract) self_test_offline_contract ;;
    --preflight-arouteserver-image) preflight_arouteserver_image_identity ;;
    --preflight-arouteserver-1-27-image) preflight_arouteserver_127_image_identity ;;
    --leg-1-27) main_1_27 "${@:2}" ;;
    --leg-aspa) main_aspa "${@:2}" ;;
    --red-proof-aspa-reject) main_aspa "$@" ;;
    --red-proof-drop-client-community) main_1_27 "$@" ;;
    *)
        if [ "${M104_LEG:-1.23.2}" = "aspa" ] || [ "${M104_ASPA_RED_PROOF:-0}" = "1" ]; then
            main_aspa "$@"
        elif [ "${M104_LEG:-1.23.2}" = "1.27" ] || [ "${M104_RED_PROOF_DROP_CLIENT_COMMUNITY:-0}" = "1" ]; then
            main_1_27 "$@"
        else
            main "$@"
        fi
        ;;
esac

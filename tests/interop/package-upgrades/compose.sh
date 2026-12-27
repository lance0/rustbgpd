#!/usr/bin/env bash
# Usage: compose.sh ABSOLUTE_RELEASE_ASSET_ROOT (verified amd64 tarballs)
set -euo pipefail
root=${1:?asset root required}; cd "$(dirname "$0")/../../../examples/docker-compose"
p=pu26-compose-$$; box=$p-router; tmp=$(mktemp -d); image=ghcr.io/lance0/rustbgpd
state=/var/lib/rustbgpd; token=/run/rustbgpd/grpc-test-only-operator.token
c() { docker compose -p "$p" -f "$tmp/lab.json" "$@"; }
x() { docker exec "$box" "$@"; }
cli() { x rbgp "${server[@]}" "$@"; }
wait_for() { for _ in {1..100}; do if "$@"; then return; fi; sleep .3; done; return 1; }
routes() { cli rib 2>/dev/null | grep -F 192.168.1.0/24; }
reloaded() { docker logs "$box" 2>&1 | grep 'runtime config settlement settled.*"kind":"sighup"'; }
prepare() {
    # The example's added neighbor has no speaker. Let the returning-peer window close.
    local result
    for _ in {1..40}; do
        if result=$(cli prepare-restart 2>&1); then echo "$result"; return; fi
        echo "$result"
        [[ $result == *"last start is not finished"* ]] || return 1
        sleep 1
    done
    return 1
}
prep() { docker run --rm -i --network none --name "$p-prep" -u 0 -v "$tmp:/work" "$image:0.88.0" "$@"; }
cleanup() {
    if docker inspect "$box" >/dev/null 2>&1; then docker logs "$box"; docker rm -f "$box"; fi
    c down -v || :; prep rm -rf /work/etc /work/state; rm -rf "$tmp"
}
trap cleanup EXIT
for v in 0.88.0 0.89.1 0.90.4; do
    mkdir -p "$tmp/checks/$v"; tar xzf "$root/$v/rustbgpd-linux-amd64.tar.gz" -C "$tmp/checks/$v" rbgp rustbgpd
done
# Keep the quick-start network, FRR, token, tmpfs and named volume. Publish no ports.
docker compose -p "$p" config --format json | jq --arg box "$box" --arg tmp "$tmp/checks" '
  .services.rustbgpd |= (del(.build,.ports) | .image="ghcr.io/lance0/rustbgpd:${TAG}"
    | .container_name=$box | .read_only=true | .volumes += [$tmp+":/checks:ro"])' >"$tmp/lab.json"
export TAG=0.88.0
c up -d frr
for mode in compose run; do
    config=$state/config.toml; server=(-s http://127.0.0.1:50051)
    if [[ $mode == run ]]; then
        config=/etc/rustbgpd/config.toml; server=()
        prep install -d -o 999 -g 999 /work/etc /work/state
        prep rustbgpd --init-config edge | sed 's/65100/65001/;s/64500/65002/;
            s/^router_id = .*/router_id = "10.99.0.10"/;s/^address = .*/address = "10.99.0.20"/' >"$tmp/edge"
        prep install -o 999 -g 999 -m 600 /work/edge /work/etc/config.toml
    fi
    saved=; tags=(0.88.0 0.89.1 0.90.4 0.89.1 0.88.0)
    for i in "${!tags[@]}"; do
        TAG=${tags[i]}; next=${tags[i+1]:-$TAG}; echo "=== $mode $TAG -> $next ==="
        if [[ $mode == compose ]]; then c up -d --no-deps rustbgpd
        else
            docker run -d --name "$box" --network "${p}_bgp" --ip 10.99.0.10 --read-only \
                --stop-timeout 1920 --ulimit nofile=65536:524288 -v "$tmp/checks:/checks:ro" \
                -v "$tmp/etc:/etc/rustbgpd" -v "$tmp/state:$state" "$image:$TAG"
        fi
        wait_for routes
        docker inspect -f '{{.Config.Image}} {{.Config.User}} {{.HostConfig.ReadonlyRootfs}}' "$box" | grep -Fx "$image:$TAG 999:999 true"
        x stat -c '%u:%g %a %n' "$config" "$state"
        if ((i)); then docker logs "$box" 2>&1 | grep 'detected GR restart marker'; fi
        if [[ ! $saved ]]; then
            cli neighbor 10.99.0.30 add --remote-asn 65003
            saved=$(x sha256sum "$config")
        fi
        cli neighbor | grep -F 10.99.0.30
        [[ $(x sha256sum "$config") == "$saved" ]]; echo "$saved"
        docker kill -s HUP "$box"; wait_for reloaded
        docker logs "$box" 2>&1 | grep 'config reloaded'
        x /checks/"$next"/rustbgpd --check --strict "$config"
        cli doctor --output "$state/live-$i.tar.gz"
        x /checks/"$next"/rbgp "${server[@]}" doctor --pre-upgrade "$config" --output "$state/pre-$i.tar.gz"
        x test -s "$state/live-$i.tar.gz"; x test -s "$state/pre-$i.tar.gz"
        if [[ $TAG == 0.90.4 ]]; then prepare; fi
        if [[ $mode == compose ]]; then c stop rustbgpd; else docker stop "$box"; fi
        docker logs "$box" 2>&1
        [[ $(docker wait "$box") == 0 ]]
        docker run --rm --name "$p-offline" --network none --volumes-from "$box:ro" \
            --tmpfs /run/rustbgpd:uid=999,gid=999,mode=0700 "$image:$next" sh -ec '
            if test -f /run/rustbgpd-fixture/grpc-test-only-operator.token; then
                install -m 600 /run/rustbgpd-fixture/grpc-test-only-operator.token "$1"
            fi
            ls -la /var/lib/rustbgpd; test -s /var/lib/rustbgpd/gr-restart.toml
            ! ls -A "$(dirname "$2")" | grep -F .commit-confirm-locator.json || exit 1
            rustbgpd --check --strict "$2"' sh "$token" "$config"
        docker rm "$box"
    done
done

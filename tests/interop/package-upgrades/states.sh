# shellcheck shell=bash
# Sourced by the package driver. Absent test speakers must not delay GR End-of-RIB.
states_config() {
    : "${base:?}"
    cat <<EOF
[[neighbors]]
address = "$base.5"
remote_asn = 65005
graceful_restart = false

[[neighbors]]
address = "$base.6"
remote_asn = 65006
admin_down = true
graceful_restart = false

[[neighbors]]
address = "$base.7"
remote_asn = 65007
max_prefixes = 1
graceful_restart = false
EOF
}

states_stop() {
    : "${name:?}" "${out:?}"
    if docker container inspect "$name-states" >/dev/null 2>&1; then
        docker logs "$name-states" >>"$out/states-bird.log" 2>&1
        docker rm -f "$name-states" >/dev/null
    fi
}

states_set() {
    local peer
    : "${net:?}"
    # Require a fresh breach, not a latch left over from the previous run.
    dx rbgp -j neighbor "$base.7" | jq -e '.admin_state == "enabled"' >/dev/null || return 1
    cat >"$out/states-bird.conf" <<EOF
log stderr all;
router id $base.7;
protocol device {}
protocol static {
    ipv4;
    route 203.0.113.70/32 blackhole;
    route 203.0.113.71/32 blackhole;
}
protocol bgp dut {
    local $base.7 as 65007;
    neighbor $base.2 as 65000;
    connect delay time 1;
    connect retry time 2;
    ipv4 { import none; export all; };
}
EOF
    docker run -d --name "$name-states" --network "$net" --ip "$base.7" \
        -v "$out/states-bird.conf:/tmp/bird.conf:ro" bird:v2.20.1-m104 \
        bird -f -c /tmp/bird.conf -s /tmp/bird.ctl >/dev/null || return 1
    for _ in {1..60}; do
        peer=$(dx rbgp -j neighbor "$base.7") || return 1
        if jq -e '.admin_state == "max_prefix_latched" and .state == "Idle"' <<<"$peer" >/dev/null; then
            break
        fi
        sleep .25
    done
    # Leave no speaker to trip the limit again before the next startup snapshot.
    states_stop || return 1
    dx rbgp -j neighbor "$base.7" | jq -e 'if .admin_state != "max_prefix_latched"
        or .state != "Idle" then error("expected max-prefix shutdown: \(.)") else {address, last_error} end' || return 1
    dx rbgp neighbor "$base.5" disable || return 1
    dx rbgp -j neighbor "$base.5" | jq -e '.admin_state == "operator_disabled"' >/dev/null || return 1
    dx rbgp gshut --neighbor "$base.3" || return 1
    dx rbgp -j neighbor "$base.3" | jq -e '.graceful_shutdown_advertise_intent == true' >/dev/null
}

states_show() {
    local n
    for n in 3 5 6 7; do
        dx rbgp -j neighbor "$base.$n" | jq -ce --arg n "$n" --arg phase "${1:-held}" '
            {address, state, admin_state, graceful_shutdown_advertise_intent, last_error}
            | if $n == "6" and (.admin_state != "config_admin_down" or .state != "Idle")
              then error("expected configured admin_down: \(.)")
              elif $phase == "restarted" and $n != "6" and
                   (.admin_state != "enabled" or .graceful_shutdown_advertise_intent)
              then error("runtime hold survived restart: \(.)") else . end' || return 1
    done
}

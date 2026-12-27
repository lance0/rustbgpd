# shellcheck shell=bash
# Check the accepted default membership and its mandatory path attributes.
count_exact_default_rtc_rows() {
    local rr=${1:?}
    jq -er --arg rr "$rr" '
        [to_entries[]
         | select(.key == "default" or .key == "0:0:0/0")
         | .key as $prefix
         | .value[]?
         | select(
             .Family == 0
             and .nlri.prefix == $prefix
             and .best == false
             and .stale == false
             and .["peer-address"] == $rr
             and (.attrs | length) == 4
             and ([.attrs[]? | select(.type == 1 and .value == 0)] | length) == 1
             and ([.attrs[]? | select(.type == 2 and .as_paths == [])] | length) == 1
             and ([.attrs[]? | select(.type == 5 and .value == 100)] | length) == 1
             and ([.attrs[]? | select(
                 .type == 14
                 and .nexthop == $rr
                 and .afi == 1
                 and .safi == 132
                 and (.value | type) == "array"
                 and (.value | length) == 1
                 and .value[0].NLRI.prefix == $prefix
                 and .value[0].ID == 0
             )] | length) == 1
         )]
        | length
    '
}

wait_default_rtc_accepted() {
    local container=${1:?} rr=${2:?} label=${3:?} count json
    log "Waiting for $label to accept the RR's default RTC NLRI..."
    for i in $(seq 1 30); do
        if json=$(gobgp "$container" neighbor "$rr" adj-in -a rtc -j) \
            && count=$(count_exact_default_rtc_rows "$rr" <<<"$json") \
            && [ "$count" = 1 ]; then
            ok "$label accepted the RR's default RTC NLRI (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "$label never accepted the RR's default RTC NLRI"
    gobgp "$container" neighbor "$rr" adj-in -a rtc -j | jq . || true
    return 1
}

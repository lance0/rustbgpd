#!/usr/bin/env bash
# Source in a private test directory. Scrapes run in command substitutions,
# so their simulated cost must advance the parent loop's clock too.
echo 10000 > clock-tenths

date() {
    [[ $1 == +%s ]] || return 1
    echo $(( $(<clock-tenths) / 10 ))
}

sleep() {
    local ticks
    case $1 in
        0.2) ticks=2 ;;
        *) ticks=$((10 * $1)) ;;
    esac
    echo $(( $(<clock-tenths) + ticks )) > clock-tenths
}

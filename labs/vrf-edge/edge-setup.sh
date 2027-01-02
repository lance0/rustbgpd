#!/bin/sh
# Move each customer link into its VRF before starting rustbgpd.
set -eu

ip link add vrf-blue type vrf table 4101
ip link set vrf-blue up
ip link add vrf-red type vrf table 4102
ip link set vrf-red up

iface_for() {
    ip -o -4 addr show to "$1" | sed -n '1s/^[0-9]*: \([^@ ]*\).*/\1/p'
}

blue_dev=$(iface_for 10.213.0.1/24)
red_dev=$(iface_for 10.214.0.1/24)
if [ -z "$blue_dev" ] || [ -z "$red_dev" ]; then
    echo "edge-setup: cannot find the blue and red link interfaces" >&2
    exit 1
fi

ip link set "$blue_dev" master vrf-blue
ip link set "$red_dev" master vrf-red

# Without a route inside its VRF, Linux would fall back to the main table.
ip route add unreachable default metric 4278198272 table 4101
ip route add unreachable default metric 4278198272 table 4102

echo "edge-setup: $blue_dev -> vrf-blue (table 4101), $red_dev -> vrf-red (table 4102)"
exec rustbgpd /etc/rustbgpd/config.toml

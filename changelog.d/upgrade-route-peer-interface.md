### Upgrade notes

- The neighbor addresses in the JSON output of `rbgp rib vpn`, `rbgp rib
  labeled`, `rbgp rib rtc`, `rbgp rib bgpls` and `rbgp flowspec` now include
  the interface for link-local neighbors (`fe80::1%eth0`), also in advertised
  and unfiltered views. The same holds for `route_peer_address` when
  explaining a VPN or labeled route. Change scripts that read them as plain
  addresses.

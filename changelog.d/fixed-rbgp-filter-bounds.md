### Fixed

- `rbgp evpn` and `events evpn` accept route types 1 through 6.
  `rib bgpls --nlri-type` accepts 1 through 65535. Omit the option for all
  types. Invalid values and `neighbor --wide` with an action exit 64.
  `events watch` rejects non-unicast families before connecting (exit 1).

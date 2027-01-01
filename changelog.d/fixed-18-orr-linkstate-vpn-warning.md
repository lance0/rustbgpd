### Fixed

- Either BGP-LS family (`linkstate` or `linkstate_vpn`) now counts as a
  topology feed for ORR, so `--check --strict` passes with only one of them.
  Config checks reject a static `peer_address` ORR vantage equal to the
  reflector ID or otherwise invalid, including through a group.

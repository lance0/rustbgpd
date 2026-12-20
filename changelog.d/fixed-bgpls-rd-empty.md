### Fixed

- BGP-LS routes without a Route Distinguisher (SAFI 71) now return an empty
  `route_distinguisher` in `ListBgpLsRibRoutes` and `rbgp rib bgpls --json`,
  and show `-` in the BGP-LS text table, instead of eight zero bytes. BGP-LS
  VPN routes, including one whose Route Distinguisher really is zero, keep
  their eight bytes.

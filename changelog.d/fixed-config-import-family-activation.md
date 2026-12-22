### Fixed

- `rbgp config import` now resolves each neighbor's active address families
  in source order. FRR `neighbor <peer> activate` and `no neighbor ... activate`
  update the peer group and its current members as configured, peer-group
  binding applies the group's active set, IPv6 neighbor addresses are
  canonicalized before matching, and `!` separators or nested blocks no longer
  end the `router bgp` section. When rustbgpd's peer-group inheritance would
  re-add a family a member deactivated, the importer omits group `families`
  and writes each member's exact list. A GoBGP numbered IPv6 neighbor without
  `afi-safis` imports as IPv6-only instead of inheriting the omitted-family
  IPv4+IPv6 default, IPv4-mapped IPv6 neighbor addresses are normalized to
  plain IPv4 with a warning, and emitted sessions without IPv4 unicast set
  `disable_ipv4_unicast = true`.
- `rbgp config import` now warns when an FRR neighbor is left with no active
  address family, or when BIRD channels or GoBGP `afi-safis` name only
  unsupported families while `families` is omitted and rustbgpd would enable
  its default families.

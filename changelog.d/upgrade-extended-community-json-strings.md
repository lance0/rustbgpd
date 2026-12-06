### Upgrade notes

- Scripts that read `extended_communities`, `extended_communities_add` or
  `extended_communities_remove` from `rbgp` JSON now get strings such as
  `RT:65001:100` or `0x030c000000000008` instead of integers. The field
  types change in place in `rbgp-rib/1.1`, `rbgp-json/1.5`, the EVPN peer
  pages and `rbgp-ribdiff/1`, without a format version bump, because v1 has
  not been released. Decode them with the table in
  [Extended communities in JSON](../crates/cli/README.md#extended-communities-in-json),
  or read the gRPC API, which keeps raw `uint64` values. VPN and
  labeled-unicast rows already carried daemon-formatted strings, and
  RT-Constrain rows a `route_target` string; in `rbgp` JSON and in the gRPC
  `VpnRouteEntry`, `LabeledRouteEntry` and `RtcRouteEntry` alike, only route
  targets and route origins whose `RT:`/`RO:` text named a different
  encoding change: the four-octet-AS type (`0x02`) with an ASN up to 65535,
  and the non-transitive types `0x40`, `0x41` and `0x42`. They now print as
  `0x` plus 16 hex digits; for example `RT:65001:9` for
  `0x02020000fde90009` becomes `0x02020000fde90009`. Other values print as
  before, and VPN FlowSpec `route_targets` keep their `0.65000:777` form.
  The snapshot converters now write `rbgp-ribsnap/2`; snapshots that tools
  wrote with an `rbgp-ribsnap/1` header and integer extended communities
  still compare unchanged, and the "From another rustbgpd" recipe in the
  [route-table diff guide](../docs/how-to/ribdiff.md) passes the strings
  through with an `rbgp-ribsnap/2` header.

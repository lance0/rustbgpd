### Changed

- `GetPolicyStats` names the sessions a partial read skipped in
  `incomplete_peers`, one `peer_address` and `peer_interface` pair per
  neighbor, replacing the bare address list. Two link-local neighbors with
  the same address on different interfaces are now listed separately, and
  `rbgp policy stats --allow-partial` prints such a neighbor scoped, as
  `fe80::1%eth0`.
- `rbgp policy explain --direction import` JSON uses the same encoding as
  `--direction export`: `afi_safi` is `ipv4_unicast` or `ipv6_unicast`,
  standard communities are strings such as `"65001:100"` or `"NO_EXPORT"`,
  and an unset `set_local_pref`, `set_med` or `set_next_hop`, or an empty
  `as_path_prepend`, is omitted rather than printed as `null` or `[]`.
- The v1 stable surface now covers the `interface` selector of
  `DeleteNeighbor` and `GetNeighborState`, like the other neighbor RPCs, and
  the `neighbor-detail-v1` JSON floor requires `remote_asn_mode` beside
  `remote_asn`. `ExplainAdvertisedRouteResponse.update_group_id`, a
  process-local identifier, is explicitly unstable. See the
  [v1 stable contract](../docs/reference/v1-stable-contract.md).

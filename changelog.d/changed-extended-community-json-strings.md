### Changed

- `rbgp` JSON output prints extended communities as strings instead of raw
  64-bit integers, which JavaScript, Go generic decoding and jq before 1.7
  round above 2^53. Every output `rbgp` formats itself uses one lossless
  form: `OV_VALID`, `OV_NOT_FOUND` and `OV_INVALID`; `RT:`/`RO:` with an ASN or IPv4 address
  for the transitive route target and route origin encodings a policy `set`
  of the same text produces; otherwise `0x` and 16 hex digits, as in
  `0x030c000000000008` for VXLAN encapsulation. It applies to unicast, BGP-LS,
  EVPN, FlowSpec, VPN and labeled-unicast route rows, `rbgp-rib/1.1`
  records, the EVPN peer pages, policy and advertised-route explain
  modifications, `rbgp watch` events and `rbgp-ribdiff/1` reports.
  `rbgp diff snapshot` now writes `rbgp-ribsnap/2`, which carries the same
  strings; `rbgp diff` still reads `rbgp-ribsnap/1`. The daemon now formats
  the gRPC VPN and labeled-unicast `extended_communities` strings and the
  RT-Constrain `route_target` string in the same form, so those values parse
  back exactly too. See
  [Extended communities in JSON](../crates/cli/README.md#extended-communities-in-json).

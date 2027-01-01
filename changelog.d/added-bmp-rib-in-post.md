### Added

- Add per-collector BMP post-policy Adj-RIB-In monitoring with
  `monitor = ["rib_in_post"]` (RFC 7854, L=1, O=0). Accepted IPv4/IPv6
  unicast and VPNv4/VPNv6 routes stream after import policy with the
  peer's negotiated 4-octet-ASN and Add-Path receive framing; collectors
  get a chunked per-neighbor table with End-of-RIB on connect and Peer Up,
  live changes between the parts of that table, and a Peer Down that ends
  the view even while routes remain for graceful restart. Unless a collector
  selects `rib_in_pre`, the daemon skips raw pre-policy UPDATE mirroring,
  including any combination of `rib_in_post`, `rib_out_post` and `loc_rib`.
  Other stored families produce no output.
  **Operator-visible:** set `monitor = ["rib_in_post"]` (alone or with
  `rib_in_pre` / `rib_out_post` / `loc_rib`); see
  [BMP monitoring](../docs/cookbook/monitoring-feed.md) and
  [BMP configuration](../docs/reference/configuration.md#bmp).

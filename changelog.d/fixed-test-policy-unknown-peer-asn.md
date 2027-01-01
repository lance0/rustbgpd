### Fixed

- `TestPolicy` (`rbgp policy test`) no longer synthesizes `peer.asn = 0` for a
  neighbor whose remote AS is not known yet (for example, an unestablished
  `remote_asn = "external"` or `remote_asn = "internal"` peer). `peer.asn` is
  now absent during the dry run, and the response notes in `diagnostics` (and
  `rbgp policy test` output) that the neighbor's remote AS is not known yet.

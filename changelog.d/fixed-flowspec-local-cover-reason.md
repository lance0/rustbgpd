### Fixed

- An eBGP FlowSpec rule whose best-match cover is a locally injected unicast
  route without a leftmost `AS_SEQUENCE` ASN now reports
  `local_covering_unicast` in received-route validation diagnostics instead of
  `originator_mismatch` or an unrelated path error.

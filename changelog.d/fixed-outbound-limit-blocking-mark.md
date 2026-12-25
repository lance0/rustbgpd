### Fixed

- `bgp_outbound_prefix_blocking`, `rbgp neighbor` and the
  `BgpOutboundPrefixBlocking` alert no longer show an outbound prefix limit as
  blocking after a complete resync that withheld nothing. This happened when a
  withheld route went away while the client was exactly at its limit. Until the
  next complete resync, the family
  [can still show as blocking](../docs/reference/known-issues.md);
  `rbgp neighbor ADDRESS refresh-out` ends it.

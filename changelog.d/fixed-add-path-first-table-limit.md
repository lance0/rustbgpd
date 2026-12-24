### Fixed

- Raising or removing an outbound prefix limit while an Add-Path client receives
  its [initial table in pages](../docs/reference/rib-lifecycle.md#session-comes-up)
  no longer sends the whole table again in one turn. If the limit withheld
  routes, the scan starts over and skips unchanged paths the client has.
  `bgp_rib_paced_fallback_total` counts that restart as `prefix_limit`.

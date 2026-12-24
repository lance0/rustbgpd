### Fixed

- Raising or removing an outbound prefix limit while an Add-Path client is
  still receiving its [first table in batches](../docs/reference/rib-lifecycle.md#session-comes-up)
  no longer sends the whole table again at once. If the limit withheld routes,
  the scan of the table starts over and skips unchanged paths the client
  already has.
  `bgp_rib_paced_fallback_total` counts that restart as `cause="prefix_limit"`.

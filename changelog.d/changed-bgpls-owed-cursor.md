### Changed

- A BGP-LS or BGP-LS VPN receiver that fell behind now catches up in steps of
  at most 1,024 changes, as far as its send queue has room. Before, the RIB
  sent it the whole family in one turn.
  `bgp_rib_outbound_owed_drain_step_seconds` counts these steps under
  `scope="cursor"` instead of `"whole"`. Route Refresh and operator replay keep
  their existing ordering.

### Changed

- When a BGP-LS or BGP-LS VPN receiver falls behind, the RIB now sends
  outstanding changes in steps of at most 1,024 keys within the receiver's
  row credit. It no longer sends the whole family in one turn to catch up.
  `bgp_rib_outbound_owed_drain_step_seconds` counts these steps under
  `scope="cursor"` instead of `"whole"`. Route Refresh and operator replay keep
  their existing ordering.

### Fixed

- Peer joins, reconnects and export policy reloads no longer scan the IDs of
  every retired policy and update group. Group IDs are never reassigned, and
  `bgp_update_group_keys` still counts IDs allocated since process start.

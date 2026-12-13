### Fixed

- A joining peer can reuse its initial routing table when an export-policy
  change defers or refuses the move to that table. Previously, the peer
  could wait for the daemon to discard and rebuild the same table.

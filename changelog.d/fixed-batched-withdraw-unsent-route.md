### Fixed

- An export-policy change for an update group no longer sends a client a
  withdrawal for a route it never received because the route did not fit into
  that client's UPDATE messages. The extra withdrawal did not affect routing.

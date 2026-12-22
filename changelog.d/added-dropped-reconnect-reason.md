### Added

- `bgp_inbound_connections_dropped_total` has a new
  `reason="session_state_unknown"`. It counts a new connection from a neighbor
  that is dropped because the neighbor's existing session did not answer a
  state query in time and may still be Established: on accept, when the new
  connection's OPEN arrives, or after the existing session goes idle. Before,
  such a drop was only logged. The peer retries, as before. See
  [the metric reference](../docs/reference/operations.md).

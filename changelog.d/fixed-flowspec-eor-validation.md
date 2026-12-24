### Fixed

- **FlowSpec End-of-RIB during planned restarts with RFC 9117 validation**:
  with `[flowspec] validation = "rfc9117"`, IPv4 and IPv6 FlowSpec (SAFI 133)
  End-of-RIB toward Graceful Restart helpers now waits for the same address
  family's unicast selection, unicast route sources, and pending RFC 9117 rule
  validation (bounded by the restart-marker window), preventing helpers from
  sweeping stale FlowSpec rules before validated rules are announced.

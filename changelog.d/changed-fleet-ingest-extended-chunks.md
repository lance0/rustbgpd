### Changed

- An RFC 8654 Extended Message carrying more than 1,536 unicast routes is
  now sent to the RIB in chunks of at most 1,536 routes, each charged its
  actual routes against the fleet-wide bound on queued route input and each
  waiting its own turn. Another peer's messages are admitted between the
  chunks, and the session's later messages still follow them. Before, each
  message was charged at most 1,536 routes and sent whole, so ten Extended
  Messages of about 16,000 routes could queue about 164,000 routes ahead of
  an unrelated peer's UPDATE. Standard UPDATEs are unchanged. See
  [ADR-0078](../docs/adr/0078-inbound-rib-backpressure.md).

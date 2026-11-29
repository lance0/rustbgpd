### Changed

- Unicast route input of more than 1,536 routes in one UPDATE, such as an
  RFC 8654 Extended Message, is now sent to the RIB in chunks of about
  1,536 routes, each charged its actual routes against the fleet-wide bound
  on queued route input and each waiting its own turn. Every route of one
  prefix stays in one chunk, and chunks of one UPDATE that reach the RIB
  back to back share one distribution pass, up to 16,384 routes. Another
  peer's messages are admitted between
  the chunks, and the session's later messages still follow them. Before,
  each message was charged at most 1,536 routes and sent whole, so ten
  Extended Messages of about 16,000 routes could queue about 164,000 routes
  ahead of an unrelated peer's UPDATE. Every message is now charged its
  actual routes, capped at the bound, including input that is not split
  (other families, FlowSpec or EVPN input, one prefix's many Add-Path
  paths). A full standard UPDATE of /24s is below the chunk size and is not
  split. See
  [ADR-0078](../docs/adr/0078-inbound-rib-backpressure.md).

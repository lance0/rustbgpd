### Fixed

- `rbgp` reports a client certificate that the daemon refuses (unknown CA,
  expired, revoked) as `TLS error: … server rejected the client certificate`. It
  used to say `connection to the daemon lost before the reply was complete`, and
  for a change also `outcome unknown`, although the request never reached the
  daemon. The exit code stays 1. `rbgp doctor` now names the TLS error too,
  instead of `connected via TLS` followed by one failure per RPC.
- `rustbgpd-mcp` always reports a refused client certificate as final. It used to
  call part of them temporary, which asks the agent to repeat the call.

### Fixed

- A log reader that stops reading no longer stops the daemon. Each log line
  was written to stdout by the thread that logged it, so once the pipe was
  full, gRPC, the probes and BGP keepalives hung and sessions dropped at their
  hold time. One thread now writes all lines, from a queue of up to 8 MiB.
  When the queue is full, new lines, `grpc_authz` audit records included, are
  dropped and counted in the new `bgp_log_lines_dropped_total` metric, and one
  WARN line reports the number once the reader has caught up. Lines lost to a
  closed reader are counted too, with one message on stderr and not one per
  line. After startup, warnings and panic messages on stderr no longer wait
  for its reader.
  [Details](../docs/reference/operations.md#grpc-audit-and-resource-guardrails).

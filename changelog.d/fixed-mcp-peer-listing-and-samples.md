### Fixed

- `rustbgpd-mcp`: `rbgp_list_peers` reports `routes_advertised` across every
  advertised family the daemon reports, instead of IPv4 and IPv6 unicast only.
  A page-token failure after a daemon restart is reported as a retryable read
  whose state changed, not as bad caller input. `rbgp_explain_export` reports
  the resynchronizing `FAILED_PRECONDITION` as retryable instead of final. The
  MCP guide now states the `rbgp_test_policy` sample defaults and truncation
  meaning, the `rbgp_list_peers` `rib_status` caveat, the `last_error_unix_ms`
  comparison, and which `rbgp_explain_import` outcomes carry no timestamp or
  generation.

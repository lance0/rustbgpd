### Upgrade notes

- The neighbor addresses in `rbgp policy compare --json` and in the results of
  the MCP tools `rbgp_test_policy`, `rbgp_get_policy_stats`,
  `rbgp_list_route_events` and `rbgp_list_session_events` now include the
  interface for link-local neighbors (`fe80::9%eth0`). Change scripts that
  read them as plain addresses.

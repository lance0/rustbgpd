### Upgrade notes

- The neighbor addresses in `rbgp policy compare --json` and in the results of
  the MCP tools `rbgp_test_policy`, `rbgp_get_policy_stats`,
  `rbgp_list_route_events` and `rbgp_list_session_events` now include the
  interface for link-local neighbors (`fe80::9%eth0`). Change scripts that
  read them as plain addresses.
- If your own gRPC client calls `ComparePolicy` with `direction = "import"`,
  check that the response also says `import`. v0.89.1 and older ignore the
  field and compare the export policy. `rbgp` makes this check itself.

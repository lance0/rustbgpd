### Upgrade notes

- The neighbor addresses in `rbgp evpn` JSON output and in the result of the
  MCP tool `rbgp_explain_evpn_route` now include the interface for link-local
  neighbors (`fe80::1%eth0`). Change scripts that read them as plain
  addresses.

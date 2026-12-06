### Upgrade notes

- On v0.61.0 through v0.84.x, an export-policy reload could leave an IPv4-
  or IPv6-unicast client with an outbound maximum, served through a shared
  update group, holding a dead route or missing an allowed one. v0.85.0
  stops new damage but does not rewrite a table that is already wrong. For
  a client without graceful restart, the session reset from restarting into
  v0.85.0 or later repairs the table, as does
  `rbgp neighbor <addr> reset` on an affected release; `refresh-out` does
  not. See
  [Repair after v0.61–v0.84 export-policy reloads](../docs/reference/configuration.md#repair-after-v061v084-export-policy-reloads)
  to check a client, including one with graceful restart.

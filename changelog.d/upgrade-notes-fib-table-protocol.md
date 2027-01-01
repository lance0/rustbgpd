### Upgrade notes

- Upgrade the daemon before setting a custom FIB protocol. Older servers
  ignore the new RPC field. Include the number on each full table upsert;
  omission resets it to 186. Default-only receipts stay at v5. Custom
  tables and outstanding custom routes need v6. Version 0.90.4 rejects the
  new TOML field and quarantines the entire v6 receipt, leaving even default
  routes in the kernel without an owner. Before downgrading, stop normally,
  check that both families drained under every number used, then remove
  `protocol`. If rows remain, recover with the current daemon, configuration
  and receipts first. See [FIB recovery](../docs/reference/configuration.md#fib_tables).

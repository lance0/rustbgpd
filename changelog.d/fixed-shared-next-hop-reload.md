### Fixed

- A [unicast export-policy reload](../docs/reference/rib-lifecycle.md#policy-or-config-change)
  that changes only the next hop can now move a group of clients together
  instead of scanning the table for each one. Clients receive no repeat
  announcements for unchanged next hops. Conflicting sets of changed routes
  or route-server control rules can still require per-client work.

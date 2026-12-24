### Changed

- A [unicast export-policy reload](../docs/reference/rib-lifecycle.md#policy-or-config-change)
  that changes only the next hop can now move a group of clients together
  instead of scanning the table for each one. Clients receive no repeat
  announcements for unchanged next hops. If the change affects different routes
  at different clients, or clients use route-server control communities, the
  RIB can still scan the table once per client.

### Changed

- Clients that join a published update group together now share the work for
  routes that change meanwhile. Before, the RIB worked out each page of
  changed routes again for every client, so steady changes could hold back
  the first table and End-of-RIB of a large group. A client can now receive a
  route that it already has once more, unchanged. Many small messages that
  change prefixes all over the table can still delay a large group. See the
  [RIB lifecycle reference](../docs/reference/rib-lifecycle.md).

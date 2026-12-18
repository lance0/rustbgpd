### Fixed

- Clients rejoining a route server together can keep sharing the initial
  table scan through a burst of route changes. Previously, even when every
  client was reading, a full repair queue could make each client scan the
  table again. If the shared log also fills, recovery still runs per client.

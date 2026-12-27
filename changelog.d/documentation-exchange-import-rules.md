### Documentation

- The route-server pages now state several filter rules of rendered servers:
  the AS_PATH length limit, private ASNs, blackhole requests and more specific
  routes in IXP Manager mode; `allow_longer_prefixes` and blackhole requests
  without prefix enforcement in ARouteServer mode; and that `NO_ADVERTISE` is
  always enforced. They also explain that
  [sessions of one AS receive each other's routes](../docs/cookbook/route-server.md#members-with-several-sessions)
  and
  [when new rules reach existing routes](../docs/cookbook/ixp-filter-pipeline.md#when-new-rules-reach-existing-routes).

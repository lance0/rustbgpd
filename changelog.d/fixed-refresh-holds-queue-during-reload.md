### Fixed

- While an export-policy reload waits for a large table build, a client's
  ROUTE-REFRESH, a forced resend to it (`rbgp neighbor PEER refresh-out` or a
  graceful-shutdown toggle) or its session end no longer keeps other
  neighbors' updates waiting until the build is done. A session end followed
  by another neighbor's IPv4 or IPv6 unicast End-of-RIB no longer does
  either, except while a planned restart may still defer route selection. Up
  to eight such messages can wait
  [beside the queue](../docs/reference/rib-lifecycle.md#session-ends).
  They keep their order, and a refresh is answered under the new policy.

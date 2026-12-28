### Documentation

- The [route reflector recipe](../docs/cookbook/route-reflector.md#cutover-and-rollback)
  explains how to replace a reflector pair without losing routes between
  clients, and how to go back. The
  [day-2 runbook](../docs/cookbook/rr-pair-day2.md#draining-an-rr-for-maintenance)
  separates a long outage from a short restart.
- The [OpenBGPD notes](../docs/cookbook/route-server-migration.md#openbgpd) map
  `max-prefix` to the limits on received prefixes and name the differences in
  best-path choice and the OTC attribute.
- The [API reference](../docs/reference/api.md#configservice) says where to take
  a candidate configuration from and what to do about a stale snapshot token. The
  [Python example](../examples/python-client/README.md#watch-events-from-python)
  shows how to tell whether an event stream is open.

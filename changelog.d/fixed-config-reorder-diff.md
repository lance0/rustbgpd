### Fixed

- Reordering `[[evpn_instances]]`, `[[evpn_ip_vrfs]]`, or `[[fib_tables]]`
  entries no longer appears as a configuration change in reload diffs or
  transaction classification; only the contents of these tables matter. A
  SIGHUP that also edits a neighbor, peer group or policy is no longer refused
  because rows of these tables moved.
- Loading an invalid configuration now reports the same first error on every
  load, instead of sometimes naming a different invalid policy, peer group,
  neighbor set, dataset, or gRPC role.

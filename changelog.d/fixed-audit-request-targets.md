### Fixed

- The `grpc_authz` audit record of every mutating call that reaches its handler
  now names what the call acts on in `request_summary`, also when the call
  fails: the neighbor, policy, chain, peer group, FIB table, route, FlowSpec
  rule or Ethernet segment. It used to be empty for all neighbor and policy
  changes and for most other ones. Free text such as a shutdown reason is not
  logged. The [log queries](../docs/reference/operations.md) include one for a
  single neighbor.

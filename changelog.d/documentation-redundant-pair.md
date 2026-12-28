### Documentation

- The [reflector](../docs/cookbook/rr-pair-day2.md) and
  [route server](../docs/cookbook/paired-route-servers.md) runbooks show
  how to check each host against its own candidate and compare path choices
  after a staged change or a one-sided rollback.
  The route server comparison now names every member at capture conversion
  and comparison so that a member with zero exports stays in scope.
  The [FlowSpec restart procedure](../docs/reference/operations.md#restart-one-of-two-flowspec-controllers)
  covers withdrawal and replay on one controller at a time.

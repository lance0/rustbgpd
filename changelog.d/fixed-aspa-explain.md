### Fixed

- `rbgp rib --explain` and `rbgp rib lookup` now show `valid` and `unknown`
  as well as `invalid` for the winner and each candidate. An absent verdict
  stays absent. The [route-server recipe](../docs/cookbook/route-server.md#mark-then-reject-aspa-invalid-paths)
  shows how to observe ASPA before enabling rejection.

### Changed

- When several members of an update group withdraw their own routes in one
  distribution pass, each of them now takes the group's shared withdrawals
  minus its own instead of walking every change in the pass on its own. The
  per-member walk, the per-change admission check and the hashed dedupe of
  every withdrawal are gone for those members; what remains for each is one
  ordered copy of the other members' withdrawals. The withdrawals each
  member receives are unchanged.

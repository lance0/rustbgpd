### Changed

- When several members of an update group withdraw their own routes in one
  distribution pass, each of them now receives the group's shared
  withdrawals minus its own, instead of walking every change in the pass on
  its own. The RIB turn that other peers' UPDATEs wait behind no longer
  grows with the number of withdrawing members times the size of the pass.
  The withdrawals each member receives are unchanged.

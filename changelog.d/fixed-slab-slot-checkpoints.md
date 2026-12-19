### Fixed

- Sparse route-slab walks now checkpoint every allocated slot instead of only
  live routes during: private and grouped route refresh, private dirty resync,
  grouped advertised-view and prefix-limit inventory, regroup baselines, policy
  transition inventories, dataset reevaluation, first route-server indexing,
  grouped join replay, RS-control tag inventory and warm MRT snapshot
  count/clone. Checkpoints now count vacant slots as well as live rows after
  withdrawals; dense tables keep the same logical route work. Operator query
  walks are unchanged.

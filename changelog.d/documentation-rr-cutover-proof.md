### Documentation

- Added the FRR stale-time setting to
  [route-reflector maintenance](../docs/cookbook/rr-pair-day2.md#draining-an-rr-for-maintenance)
  and the switchover-loss note for early cutover with different cluster IDs to
  [route-reflector cutover](../docs/cookbook/route-reflector.md#cutover-and-rollback),
  and mapped `GRACEFUL_SHUTDOWN` in the
  [OpenBGPD migration guide](../docs/cookbook/route-server-migration.md#openbgpd).
- Added a runnable reflector cutover and rollback lab
  (`tests/interop/redundant-pair/rr_cutover.py`) covering all four cluster-ID
  and inter-pair-session combinations with FRR 10.7.1 and BIRD 2.20.1 clients.

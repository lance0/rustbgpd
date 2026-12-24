### Fixed
- After a planned restart, End-of-RIB toward a Graceful Restart helper with
  `conditional_advertisements` now waits until each condition has been applied,
  normally `settle_time` after the neighbors are back, at most until the
  restart window ends. The helper could delete the routes under the condition
  before rustbgpd sent them again. Other neighbors are not affected.
  [Details](../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors).

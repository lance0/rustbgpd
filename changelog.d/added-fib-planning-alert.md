### Added

- `bgp_fib_consecutive_planning_failures` and the example Prometheus alert
  `BgpFibPlanningStalled` warn after three consecutive general FIB planning
  failures. Withdrawn routes can remain installed until planning recovers.
  The alert does not change forwarding or `/dp-readyz`.

### Fixed

- `SoftResetIn` returns `FAILED_PRECONDITION` when the peer cannot refresh
  (not Established, or Route Refresh not negotiated) and `DEADLINE_EXCEEDED`
  when a family was accepted but its reply was lost; other failures stay
  `INTERNAL`.
- A config transaction that adds or removes a BFD-enabled dynamic range, or
  changes its prefix, now plans `REJECTED` with the BFD restart reason
  instead of planning committable and failing during apply.

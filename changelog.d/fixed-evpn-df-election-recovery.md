### Fixed

- **Ethernet Segments no longer lose routes when settings change during their
  start.** If a drain or another setting was changed and changed back while
  the daemon was busy with another segment, the segment could advertise no
  Type 1 or Type 4 routes, or only some, and could forward BUM frames without
  telling its peers. An interface change during the first election could leave
  member VNIs without their Type 1 route. The daemon now checks for missing
  routes after every settings change and before every election.

### Fixed

- Cut peak transient memory during bulk EVPN runtime redefines by making
  `DecomposedPlan` materialize step candidates lazily one at a time instead of
  holding all R full-model candidate clones in memory simultaneously (end-to-end
  apply still materializes and diffs one candidate per step).
- Compared unchanged Ethernet Segments by ESI rather than declaration order in
  the EVPN runtime plan decomposer so bulk redefines with unchanged segments
  declared in non-ascending ESI order succeed instead of failing on a spurious
  trailing no-op step.

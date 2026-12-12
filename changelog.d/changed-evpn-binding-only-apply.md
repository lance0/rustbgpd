### Changed

- `ApplyEvpnRuntime` reports a binding-only or `[evpn_core_isolation]`-only
  change as `COMMITTED` with the EVPN model generation unchanged, and sets
  `plan.bindings_changed` in the plan summary. Its dry run keeps the shape or
  step message and appends what would be updated.

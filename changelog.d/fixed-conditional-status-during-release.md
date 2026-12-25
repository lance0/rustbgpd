### Fixed
- `rbgp policy conditional-advertisements` now answers at once while the first
  table after a planned restart is being sent. Since v0.84.0 it waited for the
  end of that and could time out after 2 seconds.

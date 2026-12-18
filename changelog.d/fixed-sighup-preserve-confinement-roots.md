### Fixed

- SIGHUP reloads now preserve the previously resolved candidate-source
  confinement roots for configured policy root paths that did not change in the
  config text, logging a warning if the on-disk target moved instead of
  following a nested root swapped for a symlink.
  **Operator-visible:** a no-change or automated SIGHUP no longer widens
  below-`operator_only` candidate confinement to a symlink target swapped into a
  policy directory between reloads; editing the config to name a new or changed
  root path still adopts it on SIGHUP. See the
  [reload matrix](../docs/reference/reload-matrix.md).

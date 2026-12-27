### Fixed

- Reload [policy events](../docs/reference/api.md#watch-unified-events) now
  count neighbors that stopped using a policy or neighbor set, including
  removed neighbors. Each neighbor counts once per definition, even if both
  import and export used it before and after the reload. Reloads on the
  [sequential route](../docs/reference/reload-matrix.md#sighup-reload-routes)
  still count the neighbors each step updated.

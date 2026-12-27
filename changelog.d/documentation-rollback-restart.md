### Documentation

- The [rollback procedure](../docs/how-to/deployment.md#rollback) now prepares
  the running daemon before a planned stop so plain Graceful Restart neighbors
  can retain routes. The upgrade checklist explains which neighbor holds and
  drains a restart clears. The reference explains when `retain_pre_policy`
  resets a session and why a green `doctor --pre-upgrade` still needs the
  target's strict config check.

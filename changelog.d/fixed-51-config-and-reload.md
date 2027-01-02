### Fixed

- When they can read the file, local text commands warn before the first
  rewrite drops comments and sets `0600`. Migration and dry runs enforce
  startup size limits before and after normalization.
- Reload errors name settings and positions without exposing secrets.
  SIGHUP refusals make both diffs exit 1 without predicting edits or resets.
- `config history` counts interface peers and records callers on more edits.
- Failed reloads preserve conditional advertisements and take back outbound
  prefix limits of neighbors not added; a session above its limit keeps its
  routes but gets no new ones. Failed changes and rollbacks preserve disabled
  dynamic members and prefix countdowns. Saved drains, refreshes and export
  retries survive temporary static deletion until the first matching rollback
  reconnect, not permanent removal or failed replacement.
- Logs and `--release-core-isolation` explain receipt recovery.

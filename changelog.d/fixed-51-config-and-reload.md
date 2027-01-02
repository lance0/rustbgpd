### Fixed

- When they can read the file, local text commands warn that the first
  rewrite drops comments and sets `0600`. Errors
  identify paths and permissions. Offline migrations and dry runs enforce
  startup size limits before and after normalization.
- Reload errors identify settings and positions without exposing secrets.
  `config effective` shows inherited and overridden `role` and
  `remove_private_as`.
- For SIGHUP refusals both diffs exit 1 without predicting edits or resets.
  Previews distinguish TCP-AO rotations from restart-only EVPN changes,
  dynamic ranges from sessions and pinned timers from resets.
- `config history` counts interface peers, marks the newest row ineligible for
  rollback and records callers on more edits.
- Failed reloads preserve conditional advertisements. Replacement sessions no
  longer inherit failed outbound prefix limits. Live sessions retain them
  until restart (`bucket="prefix_limit.activate"`).
- Failed changes and rollbacks preserve disabled dynamic members and prefix
  countdowns. Saved drains, refreshes and export retries survive temporary
  static deletion until the first matching rollback reconnect, not permanent
  removal or failed replacement.
- Startup refuses state-file pipes. Logs and `--release-core-isolation`
  explain receipt recovery.

### Fixed

- Plans suggest reload for the daemon's own file and name policy-only edits.
  They no longer predict sequential resets for unchanged peers or splits and
  local resyncs between identical policies across a dataset refresh or error.
- Projections include registered dynamic and interface-only peers, dynamic
  readmission, bound conditional advertisements and unknown capacity after a
  rebuild. Respelling IPv6 cannot bypass confirmed-apply checks against
  raising or removing outbound limits.
- Plan and apply fail unchanged on temporary storage sync errors. Startup
  syncs the unconfirmed candidate's backup name before removing the
  original, so a power loss between them cannot lose both. Leftover
  `commit-confirm-v3-prior.toml` no longer blocks apply.
- History rollback checks for pending confirmation before reading an entry or
  its sources. If journal cleanup fails after restore, `rbgp config status`
  requires recovery. Neither status nor `doctor --pre-upgrade` adds retry or
  confirm commands to fenced advice.

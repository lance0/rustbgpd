### Security

- Candidate policy imports over the API now continue past a path outside
  confinement when a later admitted policy root has the same relative import;
  on-disk loads still refuse the escaping first hit. Parents derived from
  `.rpol` and dataset paths no longer become exact-file roots unless they
  resolve to a directory.
- Protected config and credential files keep file identities recorded when the
  config was accepted and as credential paths resolve for each candidate load.
  A protected file moved aside by rename stays refused under its new name, an
  unreadable protected path with a recorded identity no longer blocks unrelated
  candidate source reads, and an unreadable protected path without a recorded
  identity still fails closed.

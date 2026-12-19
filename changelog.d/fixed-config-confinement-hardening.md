### Security

- Candidate policy imports over the API now continue past a path outside
  confinement or a protected path when a later admitted policy root has the
  same relative import; on-disk imports resolve as before. Parents derived
  from `.rpol` and dataset paths no longer become exact-file roots unless they
  resolve to a directory, and an unchanged SIGHUP keeps a root that was
  unresolved at acceptance unresolved even if a directory or symlink appears
  there later.
- Credential file identities are recorded when the config was accepted and
  carried unchanged across API commits, keeping the set bounded by the
  credentials; a candidate load also records the identity of the credential
  target it resolves. A protected credential moved aside by rename stays
  refused under its new name, while the running config file relies on its
  accepted and capped superseded open descriptors. An unreadable protected
  credential path with a recorded identity no longer blocks unrelated
  candidate source reads; an unrecorded path, including the running config
  path, or a multi-link source still fails closed.

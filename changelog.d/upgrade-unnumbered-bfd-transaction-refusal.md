### Upgrade notes

- Config transactions (`ApplyConfigTransaction`) that add, edit, or remove
  `bfd` (or change BFD peer-group membership) on an interface-only neighbor are
  now rejected as unsupported instead of committing silently without updating
  the live BFD session. Apply interface-only neighbor BFD changes via SIGHUP
  reload ([reload matrix](../docs/reference/reload-matrix.md)).

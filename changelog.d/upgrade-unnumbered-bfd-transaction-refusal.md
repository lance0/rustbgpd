### Upgrade notes

- Config transactions (`ApplyConfigTransaction`) that add, edit, or remove
  `bfd` (or change BFD peer-group membership) on an interface-only neighbor are
  now rejected as unsupported instead of committing silently without updating
  the live BFD session. Apply interface-only neighbor BFD changes via SIGHUP
  reload. On SIGHUP, a compound reload that combines an interface-only neighbor
  BFD edit with a TCP-AO keyring rotation or a listener MD5/GTSM change is now
  rejected with the BFD compound-reload reason (matching addressed neighbors)
  and must be reloaded separately
  ([reload matrix](../docs/reference/reload-matrix.md)).

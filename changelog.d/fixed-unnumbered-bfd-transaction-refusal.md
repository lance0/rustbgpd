### Fixed

- Config transactions (`ApplyConfigTransaction` and the gNMI Set bridge) now
  refuse BFD membership additions, edits, removals, and BFD peer-group
  reassignments on interface-only (`interface = "..."`) neighbors, matching
  addressed neighbors. Previously, `bfd_member_attachments_changed` inspected
  addressed neighbors only, so transactions persisted the edit without updating
  or removing the bound BFD session. Apply interface-only BFD changes via
  SIGHUP reload ([reload matrix](../docs/reference/reload-matrix.md)).

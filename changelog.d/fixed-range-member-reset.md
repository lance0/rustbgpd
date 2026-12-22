### Fixed

- A config transaction that changes a peer group's session settings, and a
  `discard_path_attributes` change to the group, now reset the group's live
  dynamic members by the `[[dynamic_neighbors]]` ranges configured now. Before,
  only members whose accepting range was still configured unchanged were reset;
  a member of a range that had since been narrowed or split kept its old
  settings, and nothing reported it.
  **Operator-visible:** these changes reset sessions that stayed up before. A
  member that no range would accept into its group again now stays up. If some
  range still uses the group, the transaction reply counts and names these
  members, and other paths log a warning; if none does, nothing reports them.
  The outcome of an aborted or expired confirmed transaction names them too,
  and any member whose reset could not be confirmed, instead of reporting a
  clean rollback. See
  [which dynamic members are reset](../docs/reference/reload-matrix.md#which-dynamic-members-are-reset).

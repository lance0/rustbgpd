### Fixed

- A config transaction no longer passes silently over a live dynamic neighbor
  whose peer group no `[[dynamic_neighbors]]` range uses any more. Such a
  neighbor keeps its old policy and session settings until its session ends,
  because it might not be accepted again after a reset.
  **Operator-visible:** the reply now gives the number of such neighbors and
  names up to ten with what each kept: `policy`, `session settings`, or
  `policy and session settings`. The
  outcome of an aborted or expired confirmed transaction names those that do not
  run the restored config. A reload that leaves a neighbor on its old settings
  lists it in `rbgp config last-reload` as unapplied
  `neighbors.left_running`. See
  [which dynamic members are reset](../docs/reference/reload-matrix.md#which-dynamic-members-are-reset).

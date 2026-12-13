### Fixed

- Core isolation now bounds each link admin-state write by the same timeout as
  its link reads and re-reads the link whenever the write has no definite
  kernel answer, including a lost reply or an ended connection. A link it took
  down stays recorded and a member whose take-down was never confirmed is
  taken down again on the next poll.

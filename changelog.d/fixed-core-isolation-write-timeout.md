### Fixed

- Core isolation now bounds each link admin-state write by the same timeout as
  its link reads. If the write's reply is lost, the daemon re-reads the link
  before deciding whether to keep or drop the receipt, so a link it took down
  stays recorded and can be raised later.

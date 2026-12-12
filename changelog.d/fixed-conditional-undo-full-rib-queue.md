### Fixed

- When a reload or policy edit failed while the RIB's queue was full, undoing
  its conditional advertisements gave up after 5 seconds and the daemon exited
  with status 70. The undo now waits until the queue has room. A reload that
  changes a dataset used by a `condition_policy` had the same problem and
  now waits too. Health checks and neighbor queries still get an answer
  meanwhile.

### Fixed

- An export-policy edit or a reload over a full RIB queue could make the daemon
  exit with status 70: a session had to wait for room in the queue before it
  confirmed the policy, and one holding routes refused to take its earlier
  policy back. An edit that changes an export policy now waits up to 500 ms for
  room first and is rejected with no effect if none comes; retry it once the RIB
  catches up. A session answers without waiting for the RIB and never refuses a
  rollback. A neighbor edit that changes a policy and a prefix limit together is
  no longer left half applied when routes become held between the two steps.

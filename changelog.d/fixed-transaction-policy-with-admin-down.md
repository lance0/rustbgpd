### Fixed

- A config transaction that changes a peer group's policy together with its
  `admin_down`, `admin_down_reason` or `max_prefix_restart_seconds` now
  applies all of them. Before, it saved the new values but applied only the
  policy, so members that should stop stayed up until the setting changed
  again. Such a transaction now rebuilds the group's static members and resets
  its dynamic members, as for any other session setting.
- A config transaction plan now rejects an MD5 or GTSM change that the running
  listener would have to follow, including a static neighbor added or removed
  with either. Before, the plan was committable and the apply refused it.

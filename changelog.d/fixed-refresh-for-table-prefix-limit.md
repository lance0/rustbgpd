### Fixed

- With `retain_pre_policy` and `max_prefix_action = "shutdown"`, and without
  `[rpki] local_revalidation`, a neighbor over its prefix limit no longer gets
  extra routes in for a short time after an RPKI or ASPA change. This happened
  once per change if the change was answered by a route refresh because the
  session could not use the routes it keeps.

### Fixed

- With `retain_pre_policy` and `max_prefix_action = "shutdown"`, a neighbor over
  its prefix limit no longer gets extra routes in for a short time long after an
  RPKI or ASPA change. This could happen once for each change answered by a
  route refresh. If a limit can close the session, rustbgpd now checks the
  routes it keeps as soon as it asks the neighbor for them.
- When `retain_pre_policy` has just been turned on, an RPKI or ASPA change during
  the route refresh that follows no longer closes a session that is within its
  prefix limit once that refresh has ended.
- With the same settings, a neighbor no longer gets extra routes in over its
  prefix limit when an RPKI or ASPA table changed after all its routes of a
  family had gone. The first route it announced could be judged with the older
  table, or the change queued routes after a route refresh had finished.

### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, a new
  import policy no longer closes a session that is still working through an RPKI
  or ASPA change. The peer has to send its routes again for the new policy, and
  the routes accepted so far could count against the limit before it had. They
  now have until the five minutes that began with the RPKI or ASPA change are
  over.

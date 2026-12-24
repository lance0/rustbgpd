### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, a new
  import policy no longer closes a session that is still working through an RPKI
  or ASPA change. The peer has to send its routes again for the new policy, and
  the routes accepted so far could count against the limit before it had. Routes
  above the limit now have whatever is left of the five minutes that began with
  the RPKI or ASPA change.

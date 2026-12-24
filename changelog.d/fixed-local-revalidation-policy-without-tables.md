### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, a new
  import policy that uses neither RPKI nor ASPA no longer closes a session that
  is still working through an RPKI or ASPA change. Such a policy drops the
  routes kept for that work, and the routes accepted so far then counted against
  the limit before the peer had sent its routes again. They now have until then,
  or until the five minutes that began with the RPKI or ASPA change are over.

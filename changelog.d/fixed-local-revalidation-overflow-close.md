### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, an RPKI
  or ASPA change that takes the session's retained rejected routes over their
  bound of 65,536 no longer closes the session because of a path that waits for
  room under the Add-Path receive limit. The peer is asked to send the path
  again, and the session closes only if that path is over the limit then.

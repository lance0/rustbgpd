### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, changing
  a dataset that the import policy uses while a session is still working through
  an RPKI or ASPA change no longer closes the session although its routes fit
  the limit. Routes that the new contents reject counted against the limit until
  the peer sent its routes again. The same happened if the RPKI or ASPA change
  came after a dataset or policy change, before the peer had sent its routes
  again for that one. The session now also evaluates the routes it keeps with
  the new contents or policy, and closes only if the result is over the limit.

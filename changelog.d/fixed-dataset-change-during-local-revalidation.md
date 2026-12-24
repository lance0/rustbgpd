### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, a policy
  dataset that changes while a session is still working through an RPKI or ASPA
  change no longer closes the session although its routes fit the limit. The
  routes that the new contents refuse counted until the peer had sent its routes
  again. The session now also evaluates the routes it keeps with the new contents,
  and closes only if the result is over the limit.

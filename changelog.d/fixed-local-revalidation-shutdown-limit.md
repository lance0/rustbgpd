### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, an RPKI
  or ASPA change that swaps which routes are accepted no longer closes a session
  whose new result is within its accepted-prefix or path limits. The
  allowance is the same as for `retain_pre_policy`: until the kept routes have
  been evaluated again, about five minutes at most.

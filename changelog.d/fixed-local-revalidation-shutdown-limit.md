### Fixed

- With `[rpki] local_revalidation` and `max_prefix_action = "shutdown"`, an RPKI
  or ASPA change that swaps which routes are accepted no longer closes a session
  whose new result is within its accepted-prefix or path limits. The limits
  allow for the previously accepted routes until the kept routes have been
  evaluated again, for at most five minutes.

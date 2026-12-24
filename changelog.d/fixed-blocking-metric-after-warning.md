### Fixed

- `bgp_max_prefix_blocking` and `rbgp neighbor` no longer show an accepted-prefix
  limit as not blocking when `max_prefix_action` goes from `"block"` to
  `"warning"` and back while it still withholds a route. This happened with
  `retain_pre_policy` when a received-prefix limit had left out other routes of
  the family.

### Changed

- Adding `max_prefixes_received_ipv4_unicast` or
  `max_prefixes_received_ipv6_unicast` to an established session now counts the
  rejected routes kept by `[rpki] local_revalidation` or `retain_pre_policy`
  right away. With `max_prefix_action = "shutdown"`, a limit below the number of
  prefixes received therefore closes the session at the change, with or without
  Route Refresh. Before, a rejected route counted only once the peer announced
  it again.

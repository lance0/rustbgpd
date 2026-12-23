### Fixed

- `rustbgpd --diff` now lists a peer group's `slow_peer_threshold_pct`,
  `slow_peer_duration` and `slow_peer_isolation` changes. A reload that
  changes one of them together with an in-place setting, such as a prefix
  limit, now leaves accepted dynamic members on both old values until they
  reconnect, as for every other session setting. Before, it applied the
  in-place setting alone.

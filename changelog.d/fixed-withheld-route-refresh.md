### Fixed

- With `retain_pre_policy`, changing `max_prefix_action` from `"block"`
  no longer loses withheld routes if the peer exceeded its received-prefix
  limit before re-evaluation. The daemon requests a refresh or resets a
  peer without Route Refresh.

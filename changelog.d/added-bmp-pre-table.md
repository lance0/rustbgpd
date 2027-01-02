### Added

- With `retain_pre_policy`, BMP `rib_in_pre` replays IPv4/IPv6 unicast,
  including rejected routes, on connect and on Peer Down/Peer Up after a
  dropped mirror. Each complete family ends with End-of-RIB. Without
  retention, collectors get live updates only.

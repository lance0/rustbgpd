### Fixed

- `bgp_peer_admin_enabled` follows an `admin_down` edit of an
  [interface-only neighbor](../docs/reference/configuration.md#interface-only-neighbors)
  made while it has no peer address, and the release of a max-prefix shutdown
  there when a config transaction is rolled back. It kept the old value until
  the next binding, so `BgpSessionNotEstablished` could keep firing for a
  neighbor taken down on purpose.

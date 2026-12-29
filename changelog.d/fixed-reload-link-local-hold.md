### Fixed

- A sequential reload now keeps a static neighbor's link-local address
  reserved until all of its new settings are in force. Before, a router
  discovered on another interface during the reload could bind the same
  address although the new MD5 or TTL security setting forbids sharing it.

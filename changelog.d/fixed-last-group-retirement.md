### Fixed

- When the last client leaves an update group, the RIB now releases
  per-client best paths and VPN routes in pages. Unrelated unicast updates
  can run between pages instead of waiting for the whole table to be freed.

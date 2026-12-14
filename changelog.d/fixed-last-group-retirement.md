### Fixed

- When the last client in an update group disconnects, the RIB now frees
  per-client best paths and VPN routes in pages. Unrelated unicast updates
  can run between pages. If the client was behind, the RIB still clears
  the group's pending withdrawals in one pass before freeing the table.

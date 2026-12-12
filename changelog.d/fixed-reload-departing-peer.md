### Fixed

- Export-policy reloads and rollbacks keep building the shared routing
  table in pages when a peer disconnects, as long as another eligible
  session remains. A reconnect gets its own policy check.

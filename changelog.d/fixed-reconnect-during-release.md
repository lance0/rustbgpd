### Fixed

- After a planned restart, a grouped unicast client that connects or
  reconnects while routes are being released can now share the lists of
  sent routes. With a million IPv4 and a million IPv6 routes, a reconnect
  halfway through the second family could exhaust the client's 64 MiB
  record and cause the daemon to resend both tables in one step. The
  client now gets the pages it missed without that resend, if another client
  that shares the lists stayed connected.

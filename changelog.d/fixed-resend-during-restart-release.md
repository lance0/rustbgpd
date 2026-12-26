### Fixed

- After a planned restart, a resend asked for with
  `rbgp neighbor ADDRESS refresh-out`, by a graceful shutdown toggle or by a
  client that sends its prefix filter (ORF) could wait until the end of the
  [restart window](../docs/reference/configuration.md#planned-restart-window).
  A session collision of a restarting neighbor can let rustbgpd send the routes
  of an address family before the wait for that neighbor is over. The resend
  waited if it was asked for in the last steps of that, or if another restarting
  neighbor connected before it was finished. A client with a table of its own,
  such as one with Add-Path send, ORR or an export policy that reads the client,
  could also miss the routes of that address family for the same time. The
  resend now runs as soon as those steps end.

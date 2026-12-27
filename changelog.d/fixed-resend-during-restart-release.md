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
  could also miss the routes of that address family for the same time.
  **Operator-visible:** the resend now runs as soon as the address family is
  sent. Clients are served one after another and keep the routes they have until
  then. If 150 clients with 100,000 routes each wait for a resend, the last one
  has it after about 26 seconds, and updates and probes are handled in between.
  One long step is left: if another restarting neighbor connects while they
  wait, the RIB is busy for about 7.6 seconds at that size.

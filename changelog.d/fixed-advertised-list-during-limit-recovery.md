### Fixed

- The advertised-route list could show no routes for a client that still held
  all of them. The most common case was a client that left its update group
  while its outbound queue was full. The others were a first outbound prefix
  limit set during a resync, on a client that also has VPN routes or changed
  groups. The unicast and paged VPN lists now answer that a resync is in
  progress, and neighbor output marks the sent-prefix count as pending.
  Unicast export explain also refuses when the daemon has no record of what
  the client was sent.

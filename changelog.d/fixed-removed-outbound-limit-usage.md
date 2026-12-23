### Fixed

- Removing `max_prefixes_out_ipv4_unicast` or `max_prefixes_out_ipv6_unicast`,
  or undoing a tighter value, no longer makes a client in an update group look
  as if it already has the routes the limit withheld. Until the client's send
  queue accepted the resend, its usage, advertised routes, counts, metrics and
  BMP statistics included them, and setting the old limit again was refused.
  They now show what the client was sent, and the limit can be set again.

### Fixed

- A FlowSpec rule learned from a peer no longer disappears from clients for the
  rest of a planned-restart hold. If the hold on startup route selection
  started after clients already had the rule, and the peer then sent it again
  or its session dropped with its rules kept by Graceful Restart, rustbgpd
  withdrew the rule from every client. It came back only when the hold ended:
  at most the restart window (`gr_restart_time`, 120 seconds by default). The
  rule now stays while its source has it, for IPv4 and IPv6 FlowSpec. A rule
  that the peer withdraws still leaves at once, and so does one that a client
  may no longer have: for example, because the export policy denies it now, it
  gained NO_ADVERTISE, or it became long-lived stale and the client is an
  external neighbor without long-lived Graceful Restart. Inside a hold or the
  End-of-RIB grace window, a returning client also loses its old copy of an
  injected rule that it may no longer have.

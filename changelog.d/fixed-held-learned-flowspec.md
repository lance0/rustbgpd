### Fixed

- A FlowSpec rule learned from a peer no longer disappears from clients for
  the rest of a planned-restart hold. If the hold on startup route selection
  started after clients already had the rule, and the peer then sent it again
  or its session dropped with its rules kept by Graceful Restart, rustbgpd
  withdrew the rule from every client. It came back only when the hold ended:
  at most the restart window (`gr_restart_time`, 120 seconds by default). The
  rule now stays while its source has it, for IPv4, IPv6 and VPN FlowSpec. A
  rule that the peer withdraws still leaves at once.

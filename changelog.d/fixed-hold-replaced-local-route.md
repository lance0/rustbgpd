### Fixed

- An API-injected RTBH, `/32` or `/128` route, or FlowSpec rule no longer
  stays at a slow client after it was removed, until startup route selection
  ends. After a planned Graceful Restart, a client whose send queue was full
  could miss the removal (a delete or a lease expiry) just before a returning
  neighbor started that wait. If another route or rule had the same prefix or
  match, the client then kept the removed one for the whole wait, at most the
  restart window (`gr_restart_time`, 120 seconds by default). The client now
  gets the withdrawal as soon as its queue drains. Unicast needed a client in
  an update group; FlowSpec, IPv4, IPv6 and VPN, affected every client.
  Releases 0.88.0 and 0.89.0 have this defect, and earlier releases may too.

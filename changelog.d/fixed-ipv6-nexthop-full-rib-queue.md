### Fixed

- Giving an eBGP neighbor its first `local_ipv6_nexthop` while the RIB's queue is
  full no longer makes the daemon exit with status 70 after 500 ms. The edit now
  succeeds at once, can be undone while the queue is still full, and the
  neighbor receives its IPv6 routes once the RIB catches up.

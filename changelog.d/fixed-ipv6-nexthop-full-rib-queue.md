### Fixed

- Giving an eBGP neighbor its first `local_ipv6_nexthop` while the RIB's queue is
  full no longer makes the daemon exit with status 70 after 500 ms. The edit now
  succeeds without waiting for the RIB, can be undone while the queue is still
  full, and the neighbor receives its IPv6 routes once the RIB catches up. A
  peer-group edit that does this for several neighbors starts their IPv6 tables
  one after another, so other neighbors' updates are not held up behind all of
  them. This wait adds two minutes at most to the edit, even if the RIB is stuck.

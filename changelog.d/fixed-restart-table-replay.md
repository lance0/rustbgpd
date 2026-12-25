### Fixed

- After a planned restart, a client could receive many routes twice. This
  happened when the client was still receiving its first IPv6 routes while the
  IPv4 startup hold ended, or the other way around. The daemon could then send
  the entire IPv4 table twice, and again the IPv6 routes that the client
  already had. Now the client receives only rows that it lacks and rows that
  changed. It can still receive the table twice if its queue is full while more
  than about 5,000 routes change, or if changes arrive faster than the daemon
  can send them to it.

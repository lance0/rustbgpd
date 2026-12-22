### Fixed

- A SIGHUP that rebuilds many neighbors, such as one that changes the MD5
  password on all of them, no longer slows down with the square of the
  neighbor count. After the peer manager had rebuilt the sessions, the daemon
  searched the whole neighbor list twice for each neighbor to record the
  result. With 5,000 neighbors, its own part of such a reload took about
  0.78 s and now takes about 0.05 s.

### Fixed

- On a slow dual-stack session, a busy IPv6 backlog could take every free
  slot ahead of a refused IPv4 End-of-RIB, delaying IPv4 withdrawals too.
  Pending changes in other private families now wait for the marker retry.

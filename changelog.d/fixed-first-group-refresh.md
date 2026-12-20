### Fixed

- Repeated large route refreshes from one peer can no longer keep a new
  peer waiting indefinitely for its group's first routing table. After a
  second repair-log overflow, the daemon builds that table in one turn.

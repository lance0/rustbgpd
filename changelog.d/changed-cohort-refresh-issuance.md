### Changed

- After a grouped export-policy commit, the daemon spreads import Route
  Refresh requests across peers instead of sending the next request as soon
  as the previous peer acknowledges. Requests for one peer's families stay
  in order. If a request fails, rollback accounts for requests already sent
  and for retries armed on other original sessions in the same batch.
  If the peer is replaced before its request is sent, the new session
  imports its initial routes under the installed policy without forcing
  a fleet rollback.
- After a clean export-policy commit, up to eight peer sessions at a time
  feed changed exports to their writers. A full writer gives another peer
  a turn immediately. If the last write stalls with room still available,
  the session yields its slot after 25 ms without a completed write.
  With send hold disabled, the existing admission deadline still ends a
  stalled session. A peer whose writer has drained can wait for its turn
  without being disconnected. The commit acknowledges installation, not
  wire delivery.

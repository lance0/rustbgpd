### Changed

- After a grouped export-policy commit, the daemon spreads import Route
  Refresh requests across peers instead of sending the next request as soon
  as the previous peer acknowledges. Requests for one peer's families stay
  in order. If a request fails, rollback accounts for requests already sent
  and for retries armed on other original sessions in the same batch.
  If the peer is replaced before its request is sent, the new session
  imports its initial routes under the installed policy without forcing
  a fleet rollback.
- Deferred import Route Refresh issuance also pauses while the shared RIB
  intake holds more than its close mark of charged routes, counted from
  unfinished fleet rows and from the primary channel's queued envelopes at
  their least charge, and reopens at the intake's resume mark. A pause
  starts no request. It may last at most five seconds in total for one
  settlement; after that the remaining wave runs at the ordinary width and
  `bgp_rib_paced_fallback_total{job="clean_transition",cause="lag"}` records
  the fallback once, so a continuously busy intake bounds the delay instead
  of stalling settlement. The 500 ms request bound, the per-window cap and
  per-peer request order are unchanged.
- After a clean export-policy commit, up to eight peer sessions at a time
  feed changed exports to their writers. A full writer gives another peer
  a turn immediately. If the last write stalls with room still available,
  the session yields its slot after 25 ms without a completed write.
  With send hold disabled, the existing admission deadline still ends a
  stalled session. A peer whose writer has drained can wait for its turn
  without being disconnected. The commit acknowledges installation, not
  wire delivery.

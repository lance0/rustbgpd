### Fixed

- On Linux, sessions that negotiate zero hold time use TCP keepalive to
  detect a lost idle path in about 120 seconds. Stalled writes remain subject
  to `send_hold_time`. Non-zero hold times and `min_hold_time` are unchanged.
- On an ordinary close, rustbgpd stops draining queued updates after 250 ms
  and sends the closing NOTIFICATION. A write still pending after 450 ms is
  abandoned without appending to a possibly partial frame, even when
  `send_hold_time = 0`.

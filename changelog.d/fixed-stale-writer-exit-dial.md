### Fixed

- After a stop and quick start, the daemon no longer reports a new connection
  attempt as failed because the previous connection's writer ended late. The
  late exit is ignored while the session is in `Connect` or `Active` with no
  connection installed, including after the new dial was refused or after a
  Cease/8 teardown, so `last_error`, the failure count and the retry timer keep
  the new attempt's own result. A connection reset right after accept is
  counted once instead of twice, and keeps its reason in `last_error` even
  when only the writer reports it; the double count had made the next retry
  wait longer than configured. An RFC 9687 send-hold expiry that is ignored this
  way is still counted in `bgp_send_hold_expirations_total`.

### Fixed

- BLACKHOLE discard status now keeps reporting an unconfirmed install as
  `failed/install_unknown` after the prefix is withdrawn and a kernel dump
  fails, while the active count continues to exclude that uncertain row.
  Receipt authority is verified before the first delete of a removal batch, so
  a receipt that disappears or changes outside the daemon no longer lets a
  withdrawal mutate the kernel first. Shutdown cleanup now performs one
  marker-verifying kernel read for both IPv4 and IPv6 under one deadline
  covering any in-flight request, the read, and deletes; a failed or timed-out
  read or exhausted deadline leaves uncleaned rows in the ownership receipt.

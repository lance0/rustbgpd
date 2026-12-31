### Fixed

- Export read-back reports `PENDING` (`outbound_resync`) instead of
  `COMMITTED` for grouped local unicast routes not yet delivered to the
  peer's writer; VPN export explain now refuses while the advertised VPN
  listing refuses, including dirty, closed, or regrouped members and owed
  withdrawals.
  **Operator-visible:** controllers no longer read unsent export state as
  committed.

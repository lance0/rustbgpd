### Fixed

- The [overview dashboard](../docs/how-to/grafana.md) now keeps totals,
  policy rankings and peer paths separate when you select several daemons.
  Both dashboards distinguish event rates from counts on mixed panels.
  The EVPN dashboard explains why a scan can count the same filtered
  route again.
  The BMP drops panel now includes Loc-RIB losses. The replay counter's
  help text explains that the first connection counts, even with an empty
  Peer Up cache.
- The high prefix limit alert now asks you to compare the 30-day peak
  with current usage. The CLI may have no suggestion after a withdrawal.

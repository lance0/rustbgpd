### Added

- `rbgp doctor` warns when an inbound prefix limit is more than ten times the
  count it is enforced against (`peers.high_prefix_limits`), for a session
  that has been up for at least 5 minutes, so a large route leak could stay
  under it. The new read-only `rbgp neighbor prefix-limits` lists every limit
  with its count, ratio and, where one applies, a suggested lower value, in text
  and JSON, and `--clients-yml` prints the suggestions as arouteserver
  `clients.yml` entries. The example alert `BgpMaxPrefixLimitTooHigh` runs the
  same test on the 30-day peak. See
  [the operations guide](../docs/reference/operations.md#prefix-limits-far-above-real-use).
  **Operator-visible:** the doctor check is a warning and does not change the
  exit status.

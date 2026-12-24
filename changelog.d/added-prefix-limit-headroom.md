### Added

- `rbgp doctor` warns when an inbound prefix limit is more than ten times the
  count it is enforced against (`peers.high_prefix_limits`), so a large route
  leak could stay under it. It checks sessions that have been up for at least 5
  minutes, skips counts below 10 and treats counts below 100 as 100. The new
  read-only `rbgp neighbor prefix-limits` lists every inbound limit, in text and
  JSON, with its count and ratio while the session is up and, where one applies,
  a suggested lower value. `--clients-yml` prints the suggestions as
  arouteserver `clients.yml` entries. The example alert
  `BgpMaxPrefixLimitTooHigh` runs the same test on the 30-day peak. See [the
  operations
  guide](../docs/reference/operations.md#prefix-limits-far-above-real-use).
  **Operator-visible:** the doctor check is a warning and does not change the
  exit status.

### Changed

- Linux `[[fib_tables]]` uses less memory for large installs and paged
  listings. Completed batches release memory during the install. The listing
  order stays the same, but the first page after a change can take longer.
  Pages read the latest snapshot, so changes can repeat or skip rows.
- Small updates can read and record just the changed prefixes, also in a table
  with `max_routes` while the change stays within the limit. Keep
  `fib-owned.json.delta` with `fib-owned.json` in the [state
  directory](../docs/reference/configuration.md#kernel-route-records).

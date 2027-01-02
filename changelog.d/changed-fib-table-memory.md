### Changed

- Linux `[[fib_tables]]` frees completed batches during large installs and
  uses less memory for paging; order stays unchanged. The first page after
  edits can take longer, and pages use current snapshots: rows can repeat or
  disappear.
- Small updates can read and record only changed prefixes, even within
  `max_routes`. Keep `fib-owned.json.delta` beside `fib-owned.json` in the
  [state directory](../docs/reference/configuration.md#kernel-route-records).

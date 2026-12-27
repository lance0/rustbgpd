### Fixed

- After refusing a malformed or oversized incremental update from an RPKI
  cache, rustbgpd now asks that cache for a full table after the retry
  interval. Before, it asked for the same update again and missed every later
  change until the held data expired. The held data stays in use meanwhile.
  An answer in another protocol version is refused in the same way, also when
  it is the first one after a reconnect.
- A cache that sends Cache Reset, changes its session or has no data yet, and
  then closes the next RTR v2 connection, no longer moves rustbgpd to RTR v1
  for an hour. The v1 table replaced the cache's ASPA records. While v2 data is
  held, only an Unsupported Protocol Version error lowers the version now.
- An RTR Error Report with code 10 (Transport Failure) no longer flushes the
  cache's data. On RTR v2, a full table that contains a withdrawal is refused
  with Error Report code 0. Both follow draft-ietf-sidrops-8210bis-32; the
  [conformance page](../docs/reference/aspa-conformance.md#changes-in-8210bis-32)
  lists its other changes.

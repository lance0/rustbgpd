### Fixed

- After refusing an incremental update from an RPKI cache, for example a
  malformed one or one in another protocol version, the daemon asks for a full
  table at the next retry. Before, it repeated the same request and missed later
  changes until its data expired. The held data stays in use meanwhile, except
  that a corrupt Prefix PDU still clears the cache's data.
- A reset or restart of an RTR v2 cache no longer costs you its ASPA records.
  Before, if the next connection closed early, the daemon used RTR v1, which has
  no ASPA, for at least an hour. While it holds a v2 epoch, only an Unsupported
  Protocol Version error now makes it use v1.
- A Transport Failure error (code 10) from a cache no longer clears that cache's
  data. On RTR v2, a full table that contains a withdrawal is now refused with
  Error Report code 0. See
  [RTR behavior](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
- If a cache sends an unrequested Cache Response or End of Data, or a duplicate
  Cache Response, whose session ID conflicts with the held one, the daemon now
  closes the connection and clears that cache's data.
- Connections to RPKI caches use TCP keepalives. The daemon removes expired data
  before the first query on a connection, and keeps asking for a full table
  after a No Data Available error.

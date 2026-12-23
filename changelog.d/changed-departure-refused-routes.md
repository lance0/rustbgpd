### Changed

- When a neighbor with many routes goes away, the RIB forgets which of them
  each client was refused as it withdraws them. Before, the last step read
  every refused route of every client in one turn, also those that stay. If
  the pages cannot look up the large clients' records, the departure counts
  one `ineligible_shape` fallback; after the last page, each turn reads all
  records of one large client and up to about 1,024 entries from other
  clients.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).

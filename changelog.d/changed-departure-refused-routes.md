### Changed

- The RIB keeps a record of each route that could not be sent to a client.
  When a neighbor with many routes goes away, it now clears the records of
  those routes while it withdraws them. Before, one long last step read every
  record of every client, also for routes that stay. When that is not possible,
  the departure counts one `ineligible_shape` in
  `bgp_rib_paced_fallback_total`, and the records are cleared afterward in
  steps, each with all records of at most one large client.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).

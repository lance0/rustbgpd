### Fixed

- When one RPKI cache transfer changes both VRPs and ASPA records, routes are
  now checked against both new tables in one step. Before, a neighbor could
  briefly receive routes that export policy denied both before and after the
  change, or lose routes that it permitted both times.
- An RPKI or ASPA change now also reaches routes from a neighbor whose session
  is busy. Before, if the session did not answer within 100 ms (500 ms with
  `[rpki] local_revalidation`), an invalid route could stay accepted, or a valid
  one rejected, until the next change. The session now checks its kept routes or
  sends a Route Refresh when it has time. It also sends a Route Refresh that an
  earlier policy or dataset change still needs.
  `bgp_validation_import_refreshes_total` still counts the first attempt as
  `failed` or `skipped_state_unknown`.
